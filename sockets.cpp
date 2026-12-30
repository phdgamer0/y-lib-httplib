// Socket: BSD sockets (TCP and UDP, IPv4, IPv6 and Unix-domain) and TLS clients. A call looks blocking: inside a task (when other tasks exist) it
// parks the task until the socket is ready, so the other tasks keep running (conc.hpp: concWaitFdFor); outside a task it blocks, unless a timeout
// or non-blocking mode is set. Failures are SocketError (an IOError whose `code` is the errno); a call that runs out of time is TimeoutError.
#include "util.hpp"
#include "conc.hpp"
#include "sockutil.hpp"
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
using sock_t = SOCKET;
#define CLOSESOCK closesocket
#define POLLFN WSAPoll
using pollfd_t = WSAPOLLFD;
static std::string errText(int e) {
	if (e == WSAESHUTDOWN) // what send reports after shutdown(): the text of the other systems
		return "Broken pipe";
	char b[256];
	DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)e, 0, b, sizeof b, nullptr);
	while (n && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == ' '))
		n--;
	return n ? std::string(b, n) : "error " + std::to_string(e);
}
static std::string lastError() { return errText(WSAGetLastError()); }
static bool wouldBlock() { return WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAETIMEDOUT; }
static bool inProgress() { return WSAGetLastError() == WSAEWOULDBLOCK; }
static bool interrupted() { return false; }
static bool invalid(sock_t s) { return s == INVALID_SOCKET; }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
using sock_t = int;
#define CLOSESOCK ::close
#define POLLFN ::poll
using pollfd_t = pollfd;
static std::string errText(int e) { return strerror(e); }
static std::string lastError() { return strerror(errno); }
static bool wouldBlock() { return errno == EAGAIN || errno == EWOULDBLOCK; }
static bool inProgress() { return errno == EINPROGRESS; }
static bool interrupted() { return errno == EINTR; }
static bool invalid(sock_t s) { return s < 0; }
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
using namespace ymmlib;

// Windows needs WSAStartup before the first socket and WSACleanup after the last one; elsewhere nothing happens
struct Winsock {
#ifdef _WIN32
	inline static std::atomic<int> liveUsers{0};
#endif
	Winsock() {
#ifdef _WIN32
		if (liveUsers++ == 0) {
			WSADATA wsa;
			WSAStartup(MAKEWORD(2, 2), &wsa);
		}
#endif
	}
	~Winsock() {
#ifdef _WIN32
		if (--liveUsers == 0)
			WSACleanup();
#endif
	}
};

struct Sock {
	sock_t fd;
	int family, type;
	double timeout = -1; // seconds; < 0: wait for ever
	bool blocking = true;
	std::string unixPath; // the file a Unix socket made by bind(): removed when the socket is closed
	std::string rbuf;     // bytes read ahead by read_line, handed out by every read first
	SSL_CTX *tlsCtx = nullptr;
	SSL *ssl = nullptr; // a TLS socket (connect_tls): the descriptor is non-blocking, the waiting is done here
	Winsock ws; // one reference to the system's socket layer for the life of the socket
	Sock(sock_t f, int fam, int t) : fd(f), family(fam), type(t) {}
	~Sock() {
		if (ssl) {
			SSL_shutdown(ssl); // best effort: one close_notify, no waiting
			SSL_free(ssl);
		}
		if (tlsCtx)
			SSL_CTX_free(tlsCtx);
	}
};
static Class *sockClass = nullptr, *addrClass = nullptr, *dgramClass = nullptr;

#ifdef _WIN32
static int lastCode() { return WSAGetLastError(); }
#else
static int lastCode() { return errno; }
#endif
// a SocketError (an IOError): `code` is the system's error number (errno), 0 when there is none
[[noreturn]] static void sockFail(const std::string &msg, int code, int line, int col) {
	SocketError e(msg, line, col);
	e.code = code;
	throw e;
}
[[noreturn]] static void fail(Args &a, const std::string &fn, const std::string &what) {
	int code = lastCode();
	if (wouldBlock())
		throw TimeoutError(fn + ": " + what + ": nothing arrived in time (or the call would block)", a.line, a.col);
	sockFail(fn + ": " + what + ": " + lastError(), code, a.line, a.col);
}
// the effective timeout of a call that takes `timeout?`: the argument when it was given (restored at the end of the call), else the socket's
static thread_local double g_callTimeout = -2;
struct CallTimeout {
	CallTimeout(Args &a, size_t i, const std::string &fn) {
		if (a.has(i)) {
			if (a.f(i) < 0)
				throw ValueError(fn + ": timeout must not be negative", a.line, a.col);
			g_callTimeout = a.f(i);
		}
	}
	~CallTimeout() { g_callTimeout = -2; }
};
static double effTimeout(const struct Sock *);
// wait until the socket can be read (POLLIN) or written (POLLOUT); false on timeout. timeout < 0 waits for ever.
// Inside a task with other tasks alive the task parks and the others run (a cancel or a deadline is raised from here)
static bool waitFor(sock_t fd, short events, double timeout, int line = 0, int col = 0) {
	int hr = concWaitFdFor((int)fd, (events & POLLOUT) != 0, timeout, line, col);
	if (hr >= 0)
		return hr == 1;
	for (;;) {
		pollfd_t p{};
		p.fd = fd;
		p.events = events;
		int ms = timeout < 0 ? -1 : (int)(timeout * 1000 + 0.5);
		int r = POLLFN(&p, 1, ms);
		if (r < 0 && interrupted())
			continue;
		return r > 0;
	}
}
static double effTimeout(const Sock *s) { return g_callTimeout != -2 ? g_callTimeout : s->timeout; }
// before a call that would wait: with a timeout, or inside a task that has company, wait for it here (the other tasks run) and raise TimeoutError when the time runs out
static void ready(Args &a, const Sock *s, short events, const std::string &fn, const char *what) {
	double t = effTimeout(s);
	if (s->blocking && (t >= 0 || concCanYield()) && !waitFor(s->fd, events, t, a.line, a.col))
		throw TimeoutError(fn + ": " + what + ": nothing arrived within " + secondsText(t) + " s", a.line, a.col);
}

// getaddrinfo without holding up the other tasks: inside a task that has company the lookup runs on a helper thread and the task waits for
// a byte on a pipe; otherwise it is the plain call
struct GaiState {
	std::string host, serv;
	bool hasHost = false;
	addrinfo hints{};
	addrinfo *res = nullptr;
	int rc = 0;
	int fds[2] = {-1, -1};
	~GaiState() {
		if (fds[0] >= 0) sockutil::close(fds[0]);
		if (fds[1] >= 0) sockutil::close(fds[1]);
		if (res) freeaddrinfo(res);
	}
};
static int lookup(const char *host, const char *serv, const addrinfo *hints, addrinfo **res, int line, int col) {
	if (concCanYield()) {
		auto st = std::make_shared<GaiState>();
		st->hasHost = host != nullptr;
		if (host) st->host = host;
		st->serv = serv ? serv : "";
		st->hints = *hints;
		if (sockutil::pair(st->fds)) {
			std::thread([st] {
				st->rc = getaddrinfo(st->hasHost ? st->host.c_str() : nullptr, st->serv.empty() ? nullptr : st->serv.c_str(), &st->hints, &st->res);
				sockutil::send(st->fds[1]);
			}).detach();
			waitFor(st->fds[0], POLLIN, -1, line, col); // a cancel is raised from here; the thread finishes on its own and the state dies with it
			int rc = st->rc;
			*res = st->res;
			st->res = nullptr; // the caller frees it
			return rc;
		}
	}
	return getaddrinfo(host, serv, hints, res);
}

static std::string hostOf(const sockaddr_storage &ss, int &port) {
	char host[INET6_ADDRSTRLEN] = "";
	port = 0;
	if (ss.ss_family == AF_INET) {
		auto *in = reinterpret_cast<const sockaddr_in *>(&ss);
		inet_ntop(AF_INET, &in->sin_addr, host, sizeof host);
		port = ntohs(in->sin_port);
	} else if (ss.ss_family == AF_INET6) {
		auto *in = reinterpret_cast<const sockaddr_in6 *>(&ss);
		inet_ntop(AF_INET6, &in->sin6_addr, host, sizeof host);
		port = ntohs(in->sin6_port);
	}
	else if (ss.ss_family == AF_UNIX)
		return reinterpret_cast<const sockaddr_un *>(&ss)->sun_path;
	return host;
}
static std::string hostOfAddr(const sockaddr_storage &ss) {
	int port;
	return hostOf(ss, port);
}
static std::string addrText(const sockaddr_storage &ss) { // for error texts: host:port, or the path of a Unix socket
	int port = 0;
	std::string h = hostOf(ss, port);
	if (ss.ss_family != AF_INET && ss.ss_family != AF_INET6)
		return h;
	return h + ":" + std::to_string(port) + (port == 0 ? " (no port given)" : "");
}
static Value addressValue(const std::string &host, int port) {
	Value v = addrClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["host"] = Value::String(host);
	f["port"] = Value::Int(port);
	return v;
}
static Value addressValue(const sockaddr_storage &ss) {
	int port;
	std::string h = hostOf(ss, port);
	return addressValue(h, port);
}
// host and port -> an address of the socket's family; names are looked up
static void makeAddr(Args &a, const std::string &fn, const Sock *s, const std::string &host, long long port, sockaddr_storage &out, socklen_t &len) {
	out = sockaddr_storage{};
	if (s->family == AF_UNIX) {
		auto *un = reinterpret_cast<sockaddr_un *>(&out);
		if (host.empty() || host.size() >= sizeof un->sun_path)
			throw ValueError(fn + ": a Unix socket address is a path of 1 to " + std::to_string(sizeof un->sun_path - 1) + " characters", a.line, a.col);
		un->sun_family = AF_UNIX;
		memcpy(un->sun_path, host.c_str(), host.size() + 1);
		len = (socklen_t)sizeof(sockaddr_un);
		return;
	}
	if (port < 0 || port > 65535)
		throw ValueError(fn + ": port must be from 0 to 65535, got " + std::to_string(port), a.line, a.col);
	addrinfo hints{}, *res = nullptr;
	hints.ai_family = s->family;
	hints.ai_socktype = s->type;
	hints.ai_flags = host.empty() ? AI_PASSIVE : 0;
	int rc = lookup(host.empty() ? nullptr : host.c_str(), std::to_string(port).c_str(), &hints, &res, a.line, a.col);
	if (rc != 0 || !res)
		sockFail(fn + ": cannot find the address '" + host + "': " + gai_strerror(rc), rc, a.line, a.col);
	memcpy(&out, res->ai_addr, res->ai_addrlen);
	len = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);
}
// argument i is an Address, or a host (str) with the port at i + 1 (default 0)
static void targetOf(Args &a, const Sock *s, size_t i, const std::string &fn, sockaddr_storage &out, socklen_t &len, bool portFollows = true) {
	if (a.v(i).type == ValueType::INSTANCE) {
		auto &f = static_cast<InstanceObject *>(a.v(i).ref.get())->fields;
		makeAddr(a, fn, s, f["host"].asString(), f["port"].asInt(), out, len);
	} else
		makeAddr(a, fn, s, a.v(i).asString(), portFollows && a.has(i + 1) ? a.i(i + 1) : 0, out, len);
}
static long long sizeArg(Args &a, size_t i, const std::string &fn) {
	if (a.i(i) < 1 || a.i(i) > (1 << 26))
		throw ValueError(fn + ": size must be from 1 to 67108864, got " + std::to_string(a.i(i)), a.line, a.col);
	return a.i(i);
}
static void setBlocking(Args &a, Sock *s, bool on, const std::string &fn) {
#ifdef _WIN32
	u_long mode = on ? 0 : 1;
	if (ioctlsocket(s->fd, FIONBIO, &mode) != 0)
#else
	int flags = fcntl(s->fd, F_GETFL, 0);
	if (flags < 0 || fcntl(s->fd, F_SETFL, on ? flags & ~O_NONBLOCK : flags | O_NONBLOCK) != 0)
#endif
		fail(a, fn, "cannot change the mode");
}
static Sock *rawSock(Args &a, const std::string &fn, int family, int type, int protocol) {
	Winsock guard; // keeps the system layer up across the creation (the Sock takes its own reference)
	sock_t fd = ::socket(family, type, protocol);
	if (invalid(fd))
		sockFail(fn + ": cannot create the socket: " + lastError(), lastCode(), a.line, a.col);
#ifdef SO_NOSIGPIPE
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char *>(&one), sizeof one);
#endif
	return new Sock(fd, family, type);
}
static Value newSock(Args &a, const std::string &fn, int family, int type, int protocol) { return sockClass->make(rawSock(a, fn, family, type, protocol)); }
// connect with the socket's timeout; false: error (see lastError). A non-blocking socket returns when it is under way
static bool connectTo(Sock *s, const sockaddr *addr, socklen_t len, std::string &why, bool &timedOut, int &code, int line = 0, int col = 0) {
	timedOut = false;
	code = 0;
	if (s->type == SOCK_STREAM)
		sockutil::loopback_fast_refuse((int)s->fd, addr);
	const double tmo = effTimeout(s);
	if ((tmo < 0 && !concCanYield()) || !s->blocking) {
		if (::connect(s->fd, addr, len) == 0 || (!s->blocking && inProgress()))
			return true;
		code = lastCode();
		why = lastError();
		return false;
	}
#ifdef _WIN32
	u_long mode = 1;
	ioctlsocket(s->fd, FIONBIO, &mode);
#else
	int flags = fcntl(s->fd, F_GETFL, 0);
	fcntl(s->fd, F_SETFL, flags | O_NONBLOCK);
#endif
	bool ok = ::connect(s->fd, addr, len) == 0;
	if (!ok && inProgress()) {
		if (!waitFor(s->fd, POLLOUT, tmo, line, col)) {
			timedOut = true;
			why = "timed out";
		} else {
			int err = 0;
			socklen_t el = sizeof err;
			getsockopt(s->fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &el);
			ok = err == 0;
			if (!ok) {
				why = errText(err);
				code = err;
			}
		}
	} else if (!ok) {
		code = lastCode();
		why = lastError();
	}
#ifdef _WIN32
	mode = 0;
	ioctlsocket(s->fd, FIONBIO, &mode);
#else
	fcntl(s->fd, F_SETFL, flags);
#endif
	return ok;
}

static int emptyWait(int ms) { // nothing to poll: only wait (poll on Windows refuses an empty list)
	if (ms > 0)
		std::this_thread::sleep_for(std::chrono::milliseconds(ms));
	return 0;
}
static std::vector<std::pair<std::string, long long>> optionTable() {
	std::vector<std::pair<std::string, long long>> o;
	auto add = [&](const char *n, int level, int opt) { o.push_back({n, ((long long)level << 16) | (long long)opt}); };
	add("REUSE_ADDR", SOL_SOCKET, SO_REUSEADDR);
#ifdef SO_REUSEPORT
	add("REUSE_PORT", SOL_SOCKET, SO_REUSEPORT);
#endif
	add("BROADCAST", SOL_SOCKET, SO_BROADCAST);
	add("KEEP_ALIVE", SOL_SOCKET, SO_KEEPALIVE);
	add("OOB_INLINE", SOL_SOCKET, SO_OOBINLINE);
	add("RCV_BUF", SOL_SOCKET, SO_RCVBUF);
	add("SND_BUF", SOL_SOCKET, SO_SNDBUF);
	add("ERROR", SOL_SOCKET, SO_ERROR);
	add("TYPE", SOL_SOCKET, SO_TYPE);
	add("TCP_NODELAY", IPPROTO_TCP, TCP_NODELAY);
#ifdef TCP_KEEPIDLE
	add("TCP_KEEP_IDLE", IPPROTO_TCP, TCP_KEEPIDLE);
#endif
#ifdef TCP_KEEPINTVL
	add("TCP_KEEP_INTERVAL", IPPROTO_TCP, TCP_KEEPINTVL);
#endif
#ifdef TCP_KEEPCNT
	add("TCP_KEEP_COUNT", IPPROTO_TCP, TCP_KEEPCNT);
#endif
	add("IP_TTL", IPPROTO_IP, IP_TTL);
	add("IP_MULTICAST_TTL", IPPROTO_IP, IP_MULTICAST_TTL);
	add("IP_MULTICAST_LOOP", IPPROTO_IP, IP_MULTICAST_LOOP);
	add("IPV6_V6ONLY", IPPROTO_IPV6, IPV6_V6ONLY);
	add("IPV6_MULTICAST_HOPS", IPPROTO_IPV6, IPV6_MULTICAST_HOPS);
	return o;
}
static bool membership(Args &a, Sock *s, bool join, const std::string &fn) {
	std::string group = a.s(0), iface = a.has(1) ? a.s(1) : "";
	if (s->family == AF_INET) {
		ip_mreq req{};
		if (inet_pton(AF_INET, group.c_str(), &req.imr_multiaddr) != 1)
			throw ValueError(fn + ": '" + group + "' is not an IPv4 multicast group address", a.line, a.col);
		if (iface.empty())
			req.imr_interface.s_addr = htonl(INADDR_ANY);
		else if (inet_pton(AF_INET, iface.c_str(), &req.imr_interface) != 1)
			throw ValueError(fn + ": the interface must be a local IPv4 address, got '" + iface + "'", a.line, a.col);
		return setsockopt(s->fd, IPPROTO_IP, join ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, reinterpret_cast<const char *>(&req), sizeof req) == 0;
	}
	if (s->family == AF_INET6) {
		ipv6_mreq req{};
		if (inet_pton(AF_INET6, group.c_str(), &req.ipv6mr_multiaddr) != 1)
			throw ValueError(fn + ": '" + group + "' is not an IPv6 multicast group address", a.line, a.col);
		req.ipv6mr_interface = 0;
#ifndef _WIN32
		if (!iface.empty() && !(req.ipv6mr_interface = if_nametoindex(iface.c_str())))
			throw ValueError(fn + ": no network interface called '" + iface + "'", a.line, a.col);
#else
		if (!iface.empty())
			throw ValueError(fn + ": an IPv6 interface name is not supported on Windows", a.line, a.col);
#endif
		return setsockopt(s->fd, IPPROTO_IPV6, join ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, reinterpret_cast<const char *>(&req), sizeof req) == 0;
	}
	throw ValueError(fn + ": multicast needs an IPv4 or IPv6 socket", a.line, a.col);
}


// ---- TLS (connect_tls) and the read / write layer every call goes through
static std::string sslText() {
	unsigned long e = ERR_peek_last_error();
	char b[256] = "";
	if (e)
		ERR_error_string_n(e, b, sizeof b);
	ERR_clear_error();
	return b;
}
static void setNonBlockingFd(sock_t fd, bool on) {
#ifdef _WIN32
	u_long mode = on ? 1 : 0;
	ioctlsocket(fd, FIONBIO, &mode);
#else
	int flags = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
#endif
}
static void tlsWait(Args &a, Sock *s, short events, const std::string &fn, const char *what) {
	if (!s->blocking)
		throw TimeoutError(fn + ": " + what + ": nothing arrived in time (or the call would block)", a.line, a.col);
	double t = effTimeout(s);
	if (!waitFor(s->fd, events, t, a.line, a.col))
		throw TimeoutError(fn + ": " + what + ": nothing arrived within " + secondsText(t) + " s", a.line, a.col);
}
[[noreturn]] static void tlsFail(Args &a, const std::string &fn, const std::string &what, int rc, Sock *s) {
	int e = SSL_get_error(s->ssl, rc);
	int code = e == SSL_ERROR_SYSCALL ? lastCode() : 0;
	std::string t = sslText();
	sockFail(fn + ": " + what + ": " + (e == SSL_ERROR_SYSCALL && t.empty() ? lastError() : t.empty() ? "TLS error " + std::to_string(e) : t), code, a.line, a.col);
}
static size_t tlsRead(Args &a, Sock *s, char *buf, size_t n, const std::string &fn) {
	for (;;) {
		ERR_clear_error();
		int r = SSL_read(s->ssl, buf, (int)std::min<size_t>(n, 1 << 30));
		if (r > 0)
			return (size_t)r;
		int e = SSL_get_error(s->ssl, r);
		if (e == SSL_ERROR_ZERO_RETURN)
			return 0;
		if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
			tlsWait(a, s, e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN, fn, "cannot receive");
			continue;
		}
		if (e == SSL_ERROR_SYSCALL && r == 0 && ERR_peek_last_error() == 0)
			return 0; // the peer closed without a close_notify
		tlsFail(a, fn, "cannot receive", r, s);
	}
}
static void tlsWrite(Args &a, Sock *s, const char *d, size_t n, const std::string &fn) {
	size_t off = 0;
	while (off < n) {
		ERR_clear_error();
		int r = SSL_write(s->ssl, d + off, (int)std::min<size_t>(n - off, 1 << 30));
		if (r > 0) {
			off += (size_t)r;
			continue;
		}
		int e = SSL_get_error(s->ssl, r);
		if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
			tlsWait(a, s, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, fn, "cannot send");
			continue;
		}
		tlsFail(a, fn, "cannot send", r, s);
	}
}
// one receive from the socket itself (never from the read-ahead buffer); 0: the other side closed
static size_t ioRecvRaw(Args &a, Sock *s, char *buf, size_t n, int flags, const std::string &fn) {
	if (s->ssl)
		return tlsRead(a, s, buf, n, fn);
	ready(a, s, POLLIN, fn, "cannot receive");
	auto r = ::recv(s->fd, buf, n, flags);
	if (r < 0)
		fail(a, fn, "cannot receive");
	return (size_t)r;
}
// what read_line read ahead comes first
static size_t ioRecv(Args &a, Sock *s, char *buf, size_t n, int flags, const std::string &fn) {
	if (!s->rbuf.empty()) {
		size_t k = std::min(n, s->rbuf.size());
		memcpy(buf, s->rbuf.data(), k);
		if (!(flags & MSG_PEEK))
			s->rbuf.erase(0, k);
		return k;
	}
	return ioRecvRaw(a, s, buf, n, flags, fn);
}
// one send: how many bytes the system took (a TLS socket always takes all)
static size_t ioSend(Args &a, Sock *s, const char *d, size_t n, int flags, const std::string &fn) {
	if (s->ssl) {
		tlsWrite(a, s, d, n, fn);
		return n;
	}
	ready(a, s, POLLOUT, fn, "cannot send");
	auto r = ::send(s->fd, d, n, flags | MSG_NOSIGNAL);
	if (r < 0)
		fail(a, fn, "cannot send");
	return (size_t)r;
}
static bool isIpText(const std::string &h) {
	unsigned char buf[sizeof(in6_addr)];
	return inet_pton(AF_INET, h.c_str(), buf) == 1 || inet_pton(AF_INET6, h.c_str(), buf) == 1;
}
// the TLS handshake on a connected socket: the descriptor turns non-blocking, every wait goes through waitFor
static void tlsHandshake(Args &a, Sock *s, const std::string &host, bool verify, const std::string &caFile, const std::string &fn) {
	ERR_clear_error();
	s->tlsCtx = SSL_CTX_new(TLS_client_method());
	if (!s->tlsCtx)
		sockFail(fn + ": cannot start TLS: " + sslText(), 0, a.line, a.col);
	SSL_CTX_set_min_proto_version(s->tlsCtx, TLS1_2_VERSION);
	if (verify) {
		SSL_CTX_set_verify(s->tlsCtx, SSL_VERIFY_PEER, nullptr);
		if (!caFile.empty()) {
			if (SSL_CTX_load_verify_locations(s->tlsCtx, caFile.c_str(), nullptr) != 1)
				sockFail(fn + ": cannot read the certificate file '" + caFile + "': " + sslText(), 0, a.line, a.col);
		} else
			SSL_CTX_set_default_verify_paths(s->tlsCtx);
	} else
		SSL_CTX_set_verify(s->tlsCtx, SSL_VERIFY_NONE, nullptr);
	s->ssl = SSL_new(s->tlsCtx);
	if (!s->ssl || SSL_set_fd(s->ssl, (int)s->fd) != 1)
		sockFail(fn + ": cannot start TLS: " + sslText(), 0, a.line, a.col);
	if (isIpText(host)) {
		if (verify)
			X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s->ssl), host.c_str());
	} else {
		SSL_set_tlsext_host_name(s->ssl, host.c_str());
		if (verify)
			SSL_set1_host(s->ssl, host.c_str());
	}
	setNonBlockingFd(s->fd, true);
	for (;;) {
		ERR_clear_error();
		int r = SSL_connect(s->ssl);
		if (r == 1)
			return;
		int e = SSL_get_error(s->ssl, r);
		if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
			tlsWait(a, s, e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN, fn, "TLS handshake");
			continue;
		}
		long v = SSL_get_verify_result(s->ssl);
		std::string why = sslText();
		if (v != X509_V_OK)
			why = std::string(X509_verify_cert_error_string(v)) + (why.empty() ? "" : " (" + why + ")");
		else if (e == SSL_ERROR_SYSCALL && why.empty())
			why = lastError();
		else if (why.empty())
			why = "TLS error " + std::to_string(e);
		sockFail(fn + ": TLS handshake with " + host + " failed: " + why, e == SSL_ERROR_SYSCALL ? lastCode() : (v != X509_V_OK ? (int)v : 0), a.line, a.col);
	}
}

static Value connectTcpImpl(Args &a, const std::string &fn) {
		Winsock guard;
		if (a.i(1) < 0 || a.i(1) > 65535)
			throw ValueError(fn + ": port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
		if (a.has(2) && a.f(2) <= 0)
			throw ValueError(fn + ": timeout must be greater than 0", a.line, a.col);
		addrinfo hints{}, *res = nullptr;
		hints.ai_socktype = SOCK_STREAM;
		int rc = lookup(a.s(0).c_str(), std::to_string(a.i(1)).c_str(), &hints, &res, a.line, a.col);
		if (rc != 0)
			sockFail(fn + ": cannot find the address '" + a.s(0) + "': " + gai_strerror(rc), rc, a.line, a.col);
		std::string why = "no address";
		int code = 0;
		bool timedOut = false;
		for (addrinfo *p = res; p; p = p->ai_next) {
			sock_t fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
			if (invalid(fd))
				continue;
#ifdef SO_NOSIGPIPE
			int one = 1;
			setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char *>(&one), sizeof one);
#endif
			std::unique_ptr<Sock> s(new Sock(fd, p->ai_family, SOCK_STREAM));
			if (a.has(2))
				s->timeout = a.f(2);
			if (connectTo(s.get(), p->ai_addr, (socklen_t)p->ai_addrlen, why, timedOut, code, a.line, a.col)) {
				freeaddrinfo(res);
				return sockClass->make(s.release());
			}
			CLOSESOCK(fd);
			s->fd = (sock_t)-1;
		}
		freeaddrinfo(res);
		if (timedOut)
			throw TimeoutError(fn + ": cannot connect to " + a.s(0) + ":" + std::to_string(a.i(1)) + ": no answer within " + std::to_string(a.f(2)) + " s", a.line, a.col);
		sockFail(fn + ": cannot connect to " + a.s(0) + ":" + std::to_string(a.i(1)) + ": " + why, code, a.line, a.col);
}

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	Module m(env, symbols, "Socket", "TCP, UDP, Unix-domain and TLS (client) sockets as objects. Data is a str (taken as its bytes) or a list of ints from 0 to 255. The system's socket layer starts with the first socket and ends with the last.");
	std::vector<std::pair<std::string, long long>> families{{"INET", AF_INET}, {"INET6", AF_INET6}, {"UNSPEC", AF_UNSPEC}, {"UNIX", AF_UNIX}};
	m.enumeration("Family", "Address families: INET (IPv4), INET6 (IPv6), UNIX (a path on this machine; stream sockets only on Windows), UNSPEC (either; only for resolve).", families);
	m.enumeration("Type", "Socket types: STREAM (TCP), DGRAM (UDP), RAW.", {{"STREAM", SOCK_STREAM}, {"DGRAM", SOCK_DGRAM}, {"RAW", SOCK_RAW}});
	m.enumeration("Protocol", "Protocols for Socket(...): DEFAULT (the usual one for the type), TCP, UDP, ICMP, ICMPV6.", {{"DEFAULT", 0}, {"TCP", IPPROTO_TCP}, {"UDP", IPPROTO_UDP}, {"ICMP", IPPROTO_ICMP}, {"ICMPV6", IPPROTO_ICMPV6}});
	m.enumeration("Shutdown", "What shutdown() ends: READ, WRITE or BOTH.", {{"READ", 0}, {"WRITE", 1}, {"BOTH", 2}});
	std::vector<std::pair<std::string, long long>> msg{{"PEEK", MSG_PEEK}, {"OOB", MSG_OOB}};
#ifdef MSG_WAITALL
	msg.push_back({"WAIT_ALL", MSG_WAITALL});
#endif
#ifdef MSG_DONTWAIT
	msg.push_back({"DONT_WAIT", MSG_DONTWAIT});
#endif
#ifdef MSG_TRUNC
	msg.push_back({"TRUNC", MSG_TRUNC});
#endif
	m.enumeration("MessageFlag", "Flags for send and recv, given one after another: PEEK (look without taking), WAIT_ALL, DONT_WAIT, OOB (out-of-band data), TRUNC.", msg);
	m.enumeration("Option", "Socket options for set_option and get_option. ERROR (the pending error, then cleared) and TYPE can only be read.", optionTable());

	Class &A = m.cls("Address", "A network address: the fields host (a name or an IP address; for a Unix socket the path) and port (int).");
	addrClass = &A;
	A.ctor({{"host", "str"}, {"port?", "int"}}, "Address(\"127.0.0.1\", 8080). port defaults to 0.", [](Args &a) -> void * {
		if (a.has(1) && (a.i(1) < 0 || a.i(1) > 65535))
			throw ValueError("Socket.Address: port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
		a.self()->fields["host"] = a.v(0);
		a.self()->fields["port"] = Value::Int(a.has(1) ? a.i(1) : 0);
		return nullptr;
	});
	A.method("to_str", {}, "str", "\"host:port\" (\"[host]:port\" for an IPv6 address).", [](Args &a) {
		std::string h = a.self()->fields["host"].asString();
		return Value::String((h.find(':') != std::string::npos ? "[" + h + "]" : h) + ":" + std::to_string(a.self()->fields["port"].asInt()));
	});
	Class &D = m.cls("Datagram", "One UDP datagram received: the fields data (str) and address (the sender's Address).");
	dgramClass = &D;
	D.method("bytes", {}, "list[int]", "The data as bytes.", [](Args &a) { return bytesValue(a.self()->fields["data"].asString()); });

	m.fn("resolve", {{"host", "str"}, {"port?", "int"}, {"family?", "Family"}, {"type?", "Type"}}, "list[Address]", "Look a host name up: every address it has, as Address objects (family default UNSPEC: IPv4 and IPv6; type default STREAM).", [](Args &a) {
		Winsock guard;
		long long port = a.has(1) ? a.i(1) : 0;
		if (port < 0 || port > 65535)
			throw ValueError("Socket.resolve: port must be from 0 to 65535, got " + std::to_string(port), a.line, a.col);
		addrinfo hints{}, *res = nullptr;
		hints.ai_family = a.has(2) ? (int)a.i(2) : AF_UNSPEC;
		hints.ai_socktype = a.has(3) ? (int)a.i(3) : SOCK_STREAM;
		int rc = lookup(a.s(0).c_str(), std::to_string(port).c_str(), &hints, &res, a.line, a.col);
		if (rc != 0)
			sockFail("Socket.resolve: cannot find the address '" + a.s(0) + "': " + gai_strerror(rc), rc, a.line, a.col);
		std::vector<Value> out;
		for (addrinfo *p = res; p; p = p->ai_next) {
			sockaddr_storage ss{};
			memcpy(&ss, p->ai_addr, p->ai_addrlen);
			out.push_back(addressValue(ss));
		}
		freeaddrinfo(res);
		return Value::List(out);
	});
	m.fn("reverse_lookup", {{"address", "str"}}, "str", "The host name of an IP address (raises IOError when there is none).", [](Args &a) {
		Winsock guard;
		sockaddr_storage ss{};
		socklen_t len;
		auto *v4 = reinterpret_cast<sockaddr_in *>(&ss);
		auto *v6 = reinterpret_cast<sockaddr_in6 *>(&ss);
		if (inet_pton(AF_INET, a.s(0).c_str(), &v4->sin_addr) == 1) {
			v4->sin_family = AF_INET;
			len = sizeof(sockaddr_in);
		} else if (inet_pton(AF_INET6, a.s(0).c_str(), &v6->sin6_addr) == 1) {
			v6->sin6_family = AF_INET6;
			len = sizeof(sockaddr_in6);
		} else
			throw ValueError("Socket.reverse_lookup: '" + a.s(0) + "' is not an IPv4 or IPv6 address", a.line, a.col);
		char host[NI_MAXHOST];
		int rc = getnameinfo(reinterpret_cast<sockaddr *>(&ss), len, host, sizeof host, nullptr, 0, NI_NAMEREQD);
		if (rc != 0)
			sockFail("Socket.reverse_lookup: no name for '" + a.s(0) + "': " + gai_strerror(rc), rc, a.line, a.col);
		return Value::String(host);
	});
	m.fn("get_host_name", {}, "str", "The name of this machine.", [](Args &a) {
		Winsock guard;
		char name[256] = "";
		if (gethostname(name, sizeof name - 1) != 0)
			sockFail("Socket.get_host_name: " + lastError(), lastCode(), a.line, a.col);
		return Value::String(name);
	});
	m.fn("is_ip_address", {{"text", "str"}}, "bool", "True when the text is an IPv4 or IPv6 address (not a host name).", [](Args &a) {
		unsigned char buf[sizeof(in6_addr)];
		return Value::Bool(inet_pton(AF_INET, a.s(0).c_str(), buf) == 1 || inet_pton(AF_INET6, a.s(0).c_str(), buf) == 1);
	});
	m.fn("select", {{"readable", "list[Socket]"}, {"writable?", "list[Socket]"}, {"errors?", "list[Socket]"}, {"timeout?", "float"}}, "list[list[Socket]]", "Wait until a socket of the first list can be read (or accepted from, or has hung up), a socket of the second can be written, or a socket of the third has an error. Returns [readable, writable, errors], each the sockets that are ready. Without timeout it waits for ever; with 0 it only looks.", [](Args &a) {
		std::vector<pollfd_t> fds;
		std::vector<std::vector<Value>> socks(3);
		std::vector<Value> all;
		for (int k = 0; k < 3; k++) {
			if (!a.has((size_t)k))
				continue;
			for (const auto &e : static_cast<ListObject *>(a.v((size_t)k).ref.get())->elements) {
				auto *s = static_cast<Sock *>(sockClass->handleOf(e, a.line, a.col));
				pollfd_t p{};
				p.fd = s->fd;
				p.events = k == 0 ? POLLIN : k == 1 ? POLLOUT : 0;
				fds.push_back(p);
				socks[k].push_back(e);
			}
		}
		int ms = a.has(3) ? (int)(a.f(3) * 1000 + 0.5) : -1;
		if (a.has(3) && a.f(3) < 0)
			throw ValueError("Socket.select: timeout must not be negative", a.line, a.col);
		bool buffered = false;
		for (const auto &e : socks[0]) {
			auto *bs = static_cast<Sock *>(sockClass->handleOf(e, a.line, a.col));
			if (!bs->rbuf.empty() || (bs->ssl && SSL_pending(bs->ssl) > 0))
				buffered = true;
		}
		if (buffered)
			ms = 0;
		int r;
		if (ms != 0 && concCanYield()) { // poll in short steps, parked in between, so the other tasks run
			static int idle[2] = {-1, -1}; // never readable: a wait on it with a timeout is a sleep of the task
			if (idle[0] < 0 && !sockutil::pair(idle))
				idle[0] = -1;
			auto t0 = std::chrono::steady_clock::now();
			for (;;) {
				r = fds.empty() ? 0 : POLLFN(fds.data(), (unsigned long)fds.size(), 0);
				if (r != 0 || idle[0] < 0)
					break;
				double left = ms < 0 ? 1e9 : ms / 1000.0 - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
				if (left <= 0)
					break;
				concWaitFdFor(idle[0], false, std::min(left, 0.002), a.line, a.col);
			}
		} else
		do
			r = fds.empty() ? emptyWait(ms) : POLLFN(fds.data(), (unsigned long)fds.size(), ms);
		while (r < 0 && interrupted());
		if (r < 0)
			sockFail("Socket.select: " + lastError(), lastCode(), a.line, a.col);
		std::vector<std::vector<Value>> out(3);
		size_t i = 0;
		for (int k = 0; k < 3; k++)
			for (const auto &e : socks[k]) {
				short rev = fds[i++].revents;
				bool bufHit = false;
				if (k == 0) {
					auto *bs = static_cast<Sock *>(sockClass->handleOf(e, a.line, a.col));
					bufHit = !bs->rbuf.empty() || (bs->ssl && SSL_pending(bs->ssl) > 0);
				}
				bool hit = k == 0 ? bufHit || (rev & (POLLIN | POLLHUP | POLLERR)) != 0 : k == 1 ? (rev & (POLLOUT | POLLERR)) != 0 : (rev & (POLLERR | POLLNVAL)) != 0;
				if (hit)
					out[k].push_back(e);
			}
		return Value::List({Value::List(out[0]), Value::List(out[1]), Value::List(out[2])});
	});

	Class &S = m.cls("Socket", "One socket (a Unix socket's file is removed when it is closed): Socket(Family.INET, Type.STREAM) or one of the ready-made ones (Socket.connect_tcp, Socket.listen_tcp, Socket.bind_udp). It is closed by close(), by `delete`, or when the last reference dies. Calls look blocking: inside a task (other tasks alive) a call that waits parks the task and the others keep running; outside a task it blocks. set_timeout (or the timeout argument of read, read_line, write, accept) makes a wait raise TimeoutError, set_blocking(false) makes it return or raise at once; a failure is a SocketError (an IOError; e.code is the errno). Socket.connect_tls makes a TLS client.");
	sockClass = &S;
	S.resource([](void *p) {
		auto *s = static_cast<Sock *>(p);
		CLOSESOCK(s->fd);
		if (!s->unixPath.empty())
			std::remove(s->unixPath.c_str());
		delete s;
	});
	S.ctor({{"family", "Family"}, {"type", "Type"}, {"protocol?", "Protocol"}}, "A new socket: family INET or INET6 (or UNIX), type STREAM (TCP) or DGRAM (UDP).", [](Args &a) -> void * {
		if (a.i(0) == AF_UNSPEC)
			throw ValueError("Socket.Socket: the family must be INET, INET6 or UNIX", a.line, a.col);
		return rawSock(a, "Socket.Socket", (int)a.i(0), (int)a.i(1), a.has(2) ? (int)a.i(2) : 0);
	});
	S.staticFn("connect_tcp", {{"host", "str"}, {"port", "int"}, {"timeout?", "float"}}, "Socket", "A TCP socket connected to host and port (a name or an address, IPv4 or IPv6). timeout (seconds) limits the connecting and is kept for later calls.", [](Args &a) { return connectTcpImpl(a, "Socket.Socket.connect_tcp"); });
	S.staticFn("listen_tcp", {{"host", "str"}, {"port", "int"}, {"backlog?", "int"}}, "Socket", "A TCP socket that listens on host and port (host \"\" is every interface, port 0 picks a free one: see local_address). Address reuse is on (not on Windows, where it would let another program take the port).", [](Args &a) {
		Winsock guard;
		if (a.i(1) < 0 || a.i(1) > 65535)
			throw ValueError("Socket.Socket.listen_tcp: port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
		addrinfo hints{}, *res = nullptr;
		hints.ai_socktype = SOCK_STREAM;
		hints.ai_flags = a.s(0).empty() ? AI_PASSIVE : 0;
		int rc = lookup(a.s(0).empty() ? nullptr : a.s(0).c_str(), std::to_string(a.i(1)).c_str(), &hints, &res, a.line, a.col);
		if (rc != 0 || !res)
			sockFail("Socket.Socket.listen_tcp: cannot find the address '" + a.s(0) + "': " + gai_strerror(rc), rc, a.line, a.col);
		sockaddr_storage ss{};
		memcpy(&ss, res->ai_addr, res->ai_addrlen);
		socklen_t len = (socklen_t)res->ai_addrlen;
		int family = res->ai_family;
		freeaddrinfo(res);
		Value v = newSock(a, "Socket.Socket.listen_tcp", family, SOCK_STREAM, 0);
		Sock *s = static_cast<Sock *>(sockClass->handleOf(v, a.line, a.col));
		int one = 1;
#ifndef _WIN32 // there SO_REUSEADDR lets another process take the port
		setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&one), sizeof one);
#endif
		if (::bind(s->fd, reinterpret_cast<sockaddr *>(&ss), len) != 0)
			fail(a, "Socket.Socket.listen_tcp", "cannot bind " + a.s(0) + ":" + std::to_string(a.i(1)));
		if (::listen(s->fd, a.has(2) ? (int)a.i(2) : 16) != 0)
			fail(a, "Socket.Socket.listen_tcp", "cannot listen");
		return v;
	});
	S.staticFn("bind_udp", {{"host", "str"}, {"port", "int"}}, "Socket", "A UDP socket bound to host and port (host \"\" is every interface, port 0 picks a free one).", [](Args &a) {
		Winsock guard;
		if (a.i(1) < 0 || a.i(1) > 65535)
			throw ValueError("Socket.Socket.bind_udp: port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
		addrinfo hints{}, *res = nullptr;
		hints.ai_socktype = SOCK_DGRAM;
		hints.ai_flags = a.s(0).empty() ? AI_PASSIVE : 0;
		int rc = lookup(a.s(0).empty() ? nullptr : a.s(0).c_str(), std::to_string(a.i(1)).c_str(), &hints, &res, a.line, a.col);
		if (rc != 0 || !res)
			sockFail("Socket.Socket.bind_udp: cannot find the address '" + a.s(0) + "': " + gai_strerror(rc), rc, a.line, a.col);
		sockaddr_storage ss{};
		memcpy(&ss, res->ai_addr, res->ai_addrlen);
		socklen_t len = (socklen_t)res->ai_addrlen;
		int family = res->ai_family;
		freeaddrinfo(res);
		Value v = newSock(a, "Socket.Socket.bind_udp", family, SOCK_DGRAM, 0);
		Sock *s = static_cast<Sock *>(sockClass->handleOf(v, a.line, a.col));
		if (::bind(s->fd, reinterpret_cast<sockaddr *>(&ss), len) != 0)
			fail(a, "Socket.Socket.bind_udp", "cannot bind " + a.s(0) + ":" + std::to_string(a.i(1)));
		return v;
	});
	S.staticFn("pair", {{"type?", "Type"}}, "list[Socket]", "Two Unix-domain sockets connected to each other (type STREAM by default; only STREAM on Windows).", [](Args &a) {
		int type = a.has(0) ? (int)a.i(0) : SOCK_STREAM;
#ifdef _WIN32 // no socketpair: a listener on a file of the temp folder, one connect, one accept
		if (type != SOCK_STREAM)
			throw ValueError("Socket.Socket.pair: only STREAM on Windows", a.line, a.col);
		Value l = newSock(a, "Socket.Socket.pair", AF_UNIX, type, 0), c = newSock(a, "Socket.Socket.pair", AF_UNIX, type, 0);
		Sock *ls = static_cast<Sock *>(sockClass->handleOf(l, a.line, a.col)), *cs = static_cast<Sock *>(sockClass->handleOf(c, a.line, a.col));
		char dir[MAX_PATH];
		static std::atomic<int> serial{0};
		GetTempPathA(sizeof dir, dir);
		sockaddr_un un{};
		un.sun_family = AF_UNIX;
		snprintf(un.sun_path, sizeof un.sun_path, "%sysock-%lu-%d", dir, (unsigned long)GetCurrentProcessId(), serial++);
		bool ok = ::bind(ls->fd, reinterpret_cast<sockaddr *>(&un), sizeof un) == 0 && ::listen(ls->fd, 1) == 0 && ::connect(cs->fd, reinterpret_cast<sockaddr *>(&un), sizeof un) == 0;
		sock_t b = ok ? ::accept(ls->fd, nullptr, nullptr) : INVALID_SOCKET;
		std::string why = lastError();
		int code = lastCode();
		std::remove(un.sun_path);
		if (invalid(b))
			sockFail("Socket.Socket.pair: " + why, code, a.line, a.col);
		return Value::List({c, sockClass->make(new Sock(b, AF_UNIX, type))});
#else
		int fds[2];
		if (::socketpair(AF_UNIX, type, 0, fds) != 0)
			sockFail("Socket.Socket.pair: " + lastError(), lastCode(), a.line, a.col);
		return Value::List({sockClass->make(new Sock(fds[0], AF_UNIX, type)), sockClass->make(new Sock(fds[1], AF_UNIX, type))});
#endif
	});

	S.method("bind", {{"host", "Address | str"}, {"port?", "int"}}, "None", "Give the socket a local address: an Address, or a host and a port. Host \"\" means every interface; port 0 lets the system pick one (see local_address). For a Unix socket host is the path.", [](Args &a) {
		auto *s = a.handle<Sock>();
		sockaddr_storage addr;
		socklen_t len = 0;
		targetOf(a, s, 0, "Socket.Socket.bind", addr, len);
		if (::bind(s->fd, reinterpret_cast<sockaddr *>(&addr), len) != 0)
			fail(a, "Socket.Socket.bind", "cannot bind " + addrText(addr));
		if (s->family != AF_INET && s->family != AF_INET6)
			s->unixPath = hostOfAddr(addr);
		return Value::None();
	});
	S.method("listen", {{"backlog?", "int"}}, "None", "Wait for TCP connections (backlog default 16).", [](Args &a) {
		if (::listen(a.handle<Sock>()->fd, a.has(0) ? (int)a.i(0) : 16) != 0)
			fail(a, "Socket.Socket.listen", "cannot listen");
		return Value::None();
	});
	S.method("accept", {{"timeout?", "float"}}, "Socket", "The next incoming TCP connection, as a new socket (its peer_address says who connected). Waits until one arrives (inside a task the other tasks keep running), or raises TimeoutError after timeout seconds (default: the socket's timeout).", [](Args &a) {
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 0, "Socket.Socket.accept");
		ready(a, s, POLLIN, "Socket.Socket.accept", "cannot accept");
		sock_t fd = ::accept(s->fd, nullptr, nullptr);
		if (invalid(fd))
			fail(a, "Socket.Socket.accept", "cannot accept");
#ifdef SO_NOSIGPIPE
		int one = 1;
		setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char *>(&one), sizeof one);
#endif
		return sockClass->make(new Sock(fd, s->family, s->type));
	});
	S.method("connect", {{"host", "Address | str"}, {"port?", "int"}}, "None", "Connect to a remote address: an Address, or a host (a name is looked up) and a port. With a timeout set it gives up after that long (TimeoutError); a non-blocking socket returns while the connection is under way (wait_writable, then get_option(Option.ERROR)).", [](Args &a) {
		auto *s = a.handle<Sock>();
		sockaddr_storage addr;
		socklen_t len = 0;
		targetOf(a, s, 0, "Socket.Socket.connect", addr, len);
		std::string why;
		bool timedOut;
		int code;
		if (!connectTo(s, reinterpret_cast<sockaddr *>(&addr), len, why, timedOut, code, a.line, a.col)) {
			if (timedOut)
				throw TimeoutError("Socket.Socket.connect: no answer within " + secondsText(effTimeout(s)) + " s", a.line, a.col);
			sockFail("Socket.Socket.connect: cannot connect to " + addrText(addr) + ": " + why, code, a.line, a.col);
		}
		return Value::None();
	});
	S.method("send", {{"data", "str | bytes | list[int]"}, {"*flags", "MessageFlag"}}, "int", "Send data; returns how many bytes were taken (may be fewer than given).", [](Args &a) {
		std::string d = dataOf(a.v(0), "Socket.Socket.send", a.line, a.col);
		auto *s = a.handle<Sock>();
		return Value::Int((long long)ioSend(a, s, d.data(), d.size(), (int)a.flags(1), "Socket.Socket.send"));
	});
	S.method("send_all", {{"data", "str | bytes | list[int]"}, {"*flags", "MessageFlag"}}, "None", "Send all of the data, in as many pieces as it takes.", [](Args &a) {
		std::string d = dataOf(a.v(0), "Socket.Socket.send_all", a.line, a.col);
		auto *s = a.handle<Sock>();
		int flags = (int)a.flags(1) | MSG_NOSIGNAL;
		for (size_t off = 0; off < d.size();) {
			size_t n = ioSend(a, s, d.data() + off, d.size() - off, flags, "Socket.Socket.send_all");
			if (n == 0)
				fail(a, "Socket.Socket.send_all", "cannot send");
			off += n;
		}
		return Value::None();
	});
	auto recv = [](Args &a, const std::string &fn) {
		auto *s = a.handle<Sock>();
		std::string buf((size_t)sizeArg(a, 0, fn), '\0');
		size_t n = ioRecv(a, s, &buf[0], buf.size(), (int)a.flags(1), fn);
		buf.resize(n);
		return buf;
	};
	S.method("recv", {{"size", "int"}, {"*flags", "MessageFlag"}}, "str", "Up to size bytes as a str. \"\" means the other side closed the connection.", [recv](Args &a) { return Value::String(recv(a, "Socket.Socket.recv")); });
	S.method("recv_bytes", {{"size", "int"}, {"*flags", "MessageFlag"}}, "list[int]", "Up to size bytes as a list of ints. An empty list means the other side closed the connection.", [recv](Args &a) { return bytesValue(recv(a, "Socket.Socket.recv_bytes")); });
	auto exact = [](Args &a, const std::string &fn) {
		auto *s = a.handle<Sock>();
		size_t want = (size_t)sizeArg(a, 0, fn);
		std::string buf(want, '\0');
		for (size_t off = 0; off < want;) {
			size_t n = ioRecv(a, s, &buf[off], want - off, 0, fn);
			if (n == 0)
				sockFail(fn + ": the other side closed the connection after " + std::to_string(off) + " of " + std::to_string(want) + " bytes", 0, a.line, a.col);
			off += n;
		}
		return buf;
	};
	S.method("recv_exact", {{"size", "int"}}, "str", "Exactly size bytes as a str, waiting for all of them. Raises IOError when the other side closes first.", [exact](Args &a) { return Value::String(exact(a, "Socket.Socket.recv_exact")); });
	S.method("recv_exact_bytes", {{"size", "int"}}, "list[int]", "Exactly size bytes as a list of ints.", [exact](Args &a) { return bytesValue(exact(a, "Socket.Socket.recv_exact_bytes")); });

	S.method("read", {{"size", "int"}, {"timeout?", "float"}}, "str", "Up to size bytes as a str (what arrived, at least one byte); \"\" means the other side closed the connection. timeout (seconds) limits the wait: TimeoutError. Inside a task the other tasks run while it waits.", [](Args &a) {
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 1, "Socket.Socket.read");
		std::string buf((size_t)sizeArg(a, 0, "Socket.Socket.read"), '\0');
		buf.resize(ioRecv(a, s, &buf[0], buf.size(), 0, "Socket.Socket.read"));
		return Value::String(buf);
	});
	S.method("read_bytes", {{"size", "int"}, {"timeout?", "float"}}, "bytes", "Like read, but the data comes as bytes (an empty bytes: the other side closed the connection).", [](Args &a) {
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 1, "Socket.Socket.read_bytes");
		std::string buf((size_t)sizeArg(a, 0, "Socket.Socket.read_bytes"), '\0');
		buf.resize(ioRecv(a, s, &buf[0], buf.size(), 0, "Socket.Socket.read_bytes"));
		return bytesBuilt(buf);
	});
	S.method("read_exact", {{"size", "int"}, {"timeout?", "float"}}, "bytes", "Exactly size bytes as bytes, waiting for all of them (IOError when the other side closes first).", [](Args &a) {
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 1, "Socket.Socket.read_exact");
		size_t want = (size_t)sizeArg(a, 0, "Socket.Socket.read_exact");
		std::string buf(want, '\0');
		for (size_t off = 0; off < want;) {
			size_t n = ioRecv(a, s, &buf[off], want - off, 0, "Socket.Socket.read_exact");
			if (n == 0)
				sockFail("Socket.Socket.read_exact: the other side closed the connection after " + std::to_string(off) + " of " + std::to_string(want) + " bytes", 0, a.line, a.col);
			off += n;
		}
		return bytesBuilt(buf);
	});
	S.method("read_line", {{"timeout?", "float"}}, "str | None", "One line, without its line end (\\n or \\r\\n); the rest stays for the next read. None at the end of the data (the other side closed). A last line without a line end is returned as it is.", [](Args &a) {
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 0, "Socket.Socket.read_line");
		for (;;) {
			size_t at = s->rbuf.find('\n');
			if (at != std::string::npos) {
				std::string line = s->rbuf.substr(0, at);
				s->rbuf.erase(0, at + 1);
				if (!line.empty() && line.back() == '\r')
					line.pop_back();
				return Value::String(line);
			}
			if (s->rbuf.size() > (1u << 26))
				throw ValueError("Socket.Socket.read_line: the line is longer than 64 MB", a.line, a.col);
			char tmp[8192];
			size_t n = ioRecvRaw(a, s, tmp, sizeof tmp, 0, "Socket.Socket.read_line");
			if (n == 0) {
				if (s->rbuf.empty())
					return Value::None();
				std::string line;
				line.swap(s->rbuf);
				return Value::String(line);
			}
			s->rbuf.append(tmp, n);
		}
	});
	S.method("write", {{"data", "str | bytes | list[int]"}, {"timeout?", "float"}}, "None", "Send all of the data (a str is its bytes). timeout (seconds) limits each wait: TimeoutError. Inside a task the other tasks run while it waits.", [](Args &a) {
		std::string d = dataOf(a.v(0), "Socket.Socket.write", a.line, a.col);
		auto *s = a.handle<Sock>();
		CallTimeout ct(a, 1, "Socket.Socket.write");
		for (size_t off = 0; off < d.size();) {
			size_t n = ioSend(a, s, d.data() + off, d.size() - off, 0, "Socket.Socket.write");
			if (n == 0)
				fail(a, "Socket.Socket.write", "cannot send");
			off += n;
		}
		return Value::None();
	});
	S.method("is_tls", {}, "bool", "True for a socket made by connect_tls (the data is encrypted).", [](Args &a) { return Value::Bool(a.handle<Sock>()->ssl != nullptr); });
	S.staticFn("connect_tls", {{"host", "str"}, {"port", "int"}, {"timeout?", "float"}, {"verify?", "bool"}, {"ca_file?", "str"}}, "Socket", "A TCP socket to host and port with TLS (OpenSSL): connects, then runs the handshake. The server's certificate is checked against the system's authorities (or ca_file, a PEM file) and against the host name; verify = false skips the check (only for tests). timeout (seconds) limits the connecting and every later wait. A failed handshake or certificate is a SocketError; the socket reads and writes like any other (recv, read, read_line, send_all, write).", [](Args &a) {
		Value v = connectTcpImpl(a, "Socket.Socket.connect_tls");
		Sock *s = static_cast<Sock *>(sockClass->handleOf(v, a.line, a.col));
		tlsHandshake(a, s, a.s(0), a.has(3) ? a.b(3) : true, a.has(4) ? a.s(4) : "", "Socket.Socket.connect_tls");
		return v;
	});
	S.method("send_to", {{"data", "str | bytes | list[int]"}, {"address", "Address"}, {"*flags", "MessageFlag"}}, "int", "Send one UDP datagram to an Address.", [](Args &a) {
		auto *s = a.handle<Sock>();
		std::string d = dataOf(a.v(0), "Socket.Socket.send_to", a.line, a.col);
		sockaddr_storage addr;
		socklen_t len = 0;
		targetOf(a, s, 1, "Socket.Socket.send_to", addr, len, false);
		ready(a, s, POLLOUT, "Socket.Socket.send_to", "cannot send");
		auto n = ::sendto(s->fd, d.data(), d.size(), (int)a.flags(2) | MSG_NOSIGNAL, reinterpret_cast<sockaddr *>(&addr), len);
		if (n < 0)
			fail(a, "Socket.Socket.send_to", "cannot send");
		return Value::Int((long long)n);
	});
	S.method("recv_from", {{"size", "int"}, {"*flags", "MessageFlag"}}, "Datagram", "One UDP datagram, as a Datagram with the fields data and address.", [](Args &a) {
		auto *s = a.handle<Sock>();
		std::string buf((size_t)sizeArg(a, 0, "Socket.Socket.recv_from"), '\0');
		sockaddr_storage from{};
		socklen_t len = sizeof from;
		ready(a, s, POLLIN, "Socket.Socket.recv_from", "cannot receive");
		auto n = ::recvfrom(s->fd, &buf[0], buf.size(), (int)a.flags(1), reinterpret_cast<sockaddr *>(&from), &len);
		if (n < 0)
			fail(a, "Socket.Socket.recv_from", "cannot receive");
		buf.resize((size_t)n);
		Value v = dgramClass->make(nullptr);
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["data"] = Value::String(buf);
		f["address"] = addressValue(from);
		return v;
	});
	S.method("set_blocking", {{"blocking", "bool"}}, "None", "false: a call that would wait raises TimeoutError at once; true is the default.", [](Args &a) {
		auto *s = a.handle<Sock>();
		if (!s->ssl) // a TLS socket's descriptor is always non-blocking (the waiting is done here)
			setBlocking(a, s, a.b(0), "Socket.Socket.set_blocking");
		s->blocking = a.b(0);
		return Value::None();
	});
	S.method("set_timeout", {{"seconds", "float | None"}}, "None", "recv, accept, send and connect raise TimeoutError after this many seconds; None waits for ever (the default).", [](Args &a) {
		auto *s = a.handle<Sock>();
		if (a.v(0).type == ValueType::NONE)
			s->timeout = -1;
		else {
			if (a.f(0) < 0)
				throw ValueError("Socket.Socket.set_timeout: seconds must not be negative", a.line, a.col);
			s->timeout = a.f(0);
		}
		return Value::None();
	});
	S.method("timeout", {}, "float | None", "The timeout set with set_timeout, or None.", [](Args &a) {
		auto *s = a.handle<Sock>();
		return s->timeout < 0 ? Value::None() : Value::Float(s->timeout);
	});
	S.method("wait_readable", {{"timeout?", "float"}}, "bool", "Wait until the socket can be read (data arrived, a connection waits to be accepted, or the other side closed). False when timeout seconds pass first; without timeout it waits for ever.", [](Args &a) {
		auto *s = a.handle<Sock>();
		if (!s->rbuf.empty() || (s->ssl && SSL_pending(s->ssl) > 0))
			return Value::Bool(true);
		return Value::Bool(waitFor(s->fd, POLLIN, a.has(0) ? a.f(0) : -1, a.line, a.col));
	});
	S.method("wait_writable", {{"timeout?", "float"}}, "bool", "Wait until the socket can be written (or a non-blocking connect is done). False when timeout seconds pass first.", [](Args &a) {
		return Value::Bool(waitFor(a.handle<Sock>()->fd, POLLOUT, a.has(0) ? a.f(0) : -1, a.line, a.col));
	});
	S.method("set_option", {{"option", "Option"}, {"value", "int | bool"}}, "None", "Set an integer socket option, for example set_option(Option.REUSE_ADDR, true).", [](Args &a) {
		int v = a.v(1).type == ValueType::BOOL ? (a.b(1) ? 1 : 0) : (int)a.i(1);
		long long o = a.i(0);
		if (setsockopt(a.handle<Sock>()->fd, (int)(o >> 16), (int)(o & 0xffff), reinterpret_cast<const char *>(&v), sizeof v) != 0)
			fail(a, "Socket.Socket.set_option", "cannot set the option");
		return Value::None();
	});
	S.method("get_option", {{"option", "Option"}}, "int", "The value of an integer socket option.", [](Args &a) {
		int v = 0;
		socklen_t len = sizeof v;
		long long o = a.i(0);
		if (getsockopt(a.handle<Sock>()->fd, (int)(o >> 16), (int)(o & 0xffff), reinterpret_cast<char *>(&v), &len) != 0)
			fail(a, "Socket.Socket.get_option", "cannot read the option");
		return Value::Int(v);
	});
	S.method("set_linger", {{"on", "bool"}, {"seconds?", "int"}}, "None", "With on, close() waits up to seconds (default 0: resets the connection at once) for unsent data.", [](Args &a) {
		linger l;
		l.l_onoff = a.b(0) ? 1 : 0;
		l.l_linger = a.has(1) ? (decltype(l.l_linger))a.i(1) : 0;
		if (a.has(1) && a.i(1) < 0)
			throw ValueError("Socket.Socket.set_linger: seconds must not be negative", a.line, a.col);
		if (setsockopt(a.handle<Sock>()->fd, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char *>(&l), sizeof l) != 0)
			fail(a, "Socket.Socket.set_linger", "cannot set linger");
		return Value::None();
	});
	S.method("shutdown", {{"how?", "Shutdown"}}, "None", "Tell the other side that no more data will be sent (default Shutdown.WRITE); data can still be received.", [](Args &a) {
		long long how = a.has(0) ? a.i(0) : 1;
#ifdef _WIN32
		int h = how == 0 ? SD_RECEIVE : how == 1 ? SD_SEND : SD_BOTH;
#else
		int h = how == 0 ? SHUT_RD : how == 1 ? SHUT_WR : SHUT_RDWR;
#endif
		if (::shutdown(a.handle<Sock>()->fd, h) != 0)
			fail(a, "Socket.Socket.shutdown", "cannot shut down");
		return Value::None();
	});
	S.method("local_address", {}, "Address", "This end's Address.", [](Args &a) {
		sockaddr_storage ss{};
		socklen_t len = sizeof ss;
		if (getsockname(a.handle<Sock>()->fd, reinterpret_cast<sockaddr *>(&ss), &len) != 0)
			fail(a, "Socket.Socket.local_address", "no address");
		return addressValue(ss);
	});
	S.method("peer_address", {}, "Address", "The other end's Address.", [](Args &a) {
		sockaddr_storage ss{};
		socklen_t len = sizeof ss;
		if (getpeername(a.handle<Sock>()->fd, reinterpret_cast<sockaddr *>(&ss), &len) != 0)
			fail(a, "Socket.Socket.peer_address", "the socket is not connected");
		return addressValue(ss);
	});
	S.method("family", {}, "Family", "The socket's address family.", [](Args &a) { return Value::Int(a.handle<Sock>()->family); });
	S.method("type", {}, "Type", "The socket's type.", [](Args &a) { return Value::Int(a.handle<Sock>()->type); });
	S.method("fileno", {}, "int", "The operating system's number of the socket.", [](Args &a) { return Value::Int((long long)a.handle<Sock>()->fd); });
	S.method("available", {}, "int", "How many bytes can be read without waiting.", [](Args &a) {
#ifdef _WIN32
		u_long n = 0;
		if (ioctlsocket(a.handle<Sock>()->fd, FIONREAD, &n) != 0)
#else
		int n = 0;
		if (ioctl(a.handle<Sock>()->fd, FIONREAD, &n) != 0)
#endif
			fail(a, "Socket.Socket.available", "cannot ask");
		auto *bs = a.handle<Sock>();
		return Value::Int((long long)n + (long long)bs->rbuf.size() + (bs->ssl ? SSL_pending(bs->ssl) : 0));
	});
	S.method("join_multicast", {{"group", "str"}, {"interface?", "str"}}, "None", "Receive the datagrams sent to a multicast group (an IP address). interface is a local IPv4 address, or for IPv6 an interface name.", [](Args &a) {
		if (!membership(a, a.handle<Sock>(), true, "Socket.Socket.join_multicast"))
			fail(a, "Socket.Socket.join_multicast", "cannot join the group");
		return Value::None();
	});
	S.method("leave_multicast", {{"group", "str"}, {"interface?", "str"}}, "None", "Stop receiving a multicast group.", [](Args &a) {
		if (!membership(a, a.handle<Sock>(), false, "Socket.Socket.leave_multicast"))
			fail(a, "Socket.Socket.leave_multicast", "cannot leave the group");
		return Value::None();
	});
	m.finish();
}
