// Socket: BSD sockets (TCP and UDP, IPv4 and IPv6). Calls block the program unless a timeout or non-blocking mode is set.
#include "util.hpp"
#include <cstring>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using sock_t = SOCKET;
#define CLOSESOCK closesocket
static std::string lastError() { return "error " + std::to_string(WSAGetLastError()); }
static bool wouldBlock() { return WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAETIMEDOUT; }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
#define CLOSESOCK ::close
static std::string lastError() { return strerror(errno); }
static bool wouldBlock() { return errno == EAGAIN || errno == EWOULDBLOCK; }
#endif
using namespace ymmlib;

struct Sock {
	sock_t fd;
	int family, type;
};
[[noreturn]] static void fail(Args &a, const std::string &fn, const std::string &what) {
	if (wouldBlock())
		throw TimeoutError(fn + ": " + what + ": nothing arrived in time", a.line, a.col);
	throw IOError(fn + ": " + what + ": " + lastError(), a.line, a.col);
}
// host and port -> an address of the socket's family; names are looked up
static sockaddr_storage resolve(Args &a, const std::string &fn, const Sock *s, const std::string &host, long long port, socklen_t &len) {
	if (port < 0 || port > 65535)
		throw ValueError(fn + ": port must be from 0 to 65535, got " + std::to_string(port), a.line, a.col);
	addrinfo hints{}, *res = nullptr;
	hints.ai_family = s->family;
	hints.ai_socktype = s->type;
	hints.ai_flags = host.empty() ? AI_PASSIVE : 0;
	int rc = getaddrinfo(host.empty() ? nullptr : host.c_str(), std::to_string(port).c_str(), &hints, &res);
	if (rc != 0 || !res)
		throw IOError(fn + ": cannot find the address '" + host + "': " + gai_strerror(rc), a.line, a.col);
	sockaddr_storage out{};
	memcpy(&out, res->ai_addr, res->ai_addrlen);
	len = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);
	return out;
}
static Value addressDict(const sockaddr_storage &ss) {
	char host[INET6_ADDRSTRLEN] = "";
	int port = 0;
	if (ss.ss_family == AF_INET) {
		auto *in = reinterpret_cast<const sockaddr_in *>(&ss);
		inet_ntop(AF_INET, &in->sin_addr, host, sizeof host);
		port = ntohs(in->sin_port);
	} else if (ss.ss_family == AF_INET6) {
		auto *in = reinterpret_cast<const sockaddr_in6 *>(&ss);
		inet_ntop(AF_INET6, &in->sin6_addr, host, sizeof host);
		port = ntohs(in->sin6_port);
	}
	return dictOf({{"host", Value::String(host)}, {"port", Value::Int(port)}});
}
static long long sizeArg(Args &a, size_t i, const std::string &fn) {
	if (a.i(i) < 1 || a.i(i) > (1 << 26))
		throw ValueError(fn + ": size must be from 1 to 67108864, got " + std::to_string(a.i(i)), a.line, a.col);
	return a.i(i);
}

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
#ifdef _WIN32
	static WSADATA wsa;
	WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
	Module m(env, symbols, "Socket", "TCP and UDP sockets. Data is a str (taken as its bytes) or a list of ints from 0 to 255.");
	for (const auto &kv : std::vector<std::pair<const char *, long long>>{
			  {"AF_INET", AF_INET}, {"AF_INET6", AF_INET6}, {"SOCK_STREAM", SOCK_STREAM}, {"SOCK_DGRAM", SOCK_DGRAM}, {"SOCK_RAW", SOCK_RAW},
			  {"IPPROTO_TCP", IPPROTO_TCP}, {"IPPROTO_UDP", IPPROTO_UDP}, {"SOL_SOCKET", SOL_SOCKET}, {"SO_REUSEADDR", SO_REUSEADDR},
			  {"SO_BROADCAST", SO_BROADCAST}, {"SO_KEEPALIVE", SO_KEEPALIVE}, {"SO_RCVBUF", SO_RCVBUF}, {"SO_SNDBUF", SO_SNDBUF}, {"TCP_NODELAY", TCP_NODELAY}})
		m.value(kv.first, Value::Int(kv.second), "int", "The system constant of the same name.");

	Class &S = m.cls("Socket", "One socket. It is closed by close(), by `delete`, or when the last reference dies.");
	S.resource([](void *p) {
		CLOSESOCK(static_cast<Sock *>(p)->fd);
		delete static_cast<Sock *>(p);
	});
	Class *sp = &S;
	auto open = [sp](Args &a, const std::string &fn, int family, int type, int protocol) {
		sock_t fd = ::socket(family, type, protocol);
#ifdef _WIN32
		if (fd == INVALID_SOCKET)
#else
		if (fd < 0)
#endif
			throw IOError(fn + ": cannot create the socket: " + lastError(), a.line, a.col);
		return sp->make(new Sock{fd, family, type});
	};
	m.fn("create", {{"family", "int"}, {"type", "int"}, {"protocol?", "int"}}, "Socket", "A new socket: family AF_INET or AF_INET6, type SOCK_STREAM (TCP) or SOCK_DGRAM (UDP), protocol default 0.", [open](Args &a) {
		return open(a, "Socket.create", (int)a.i(0), (int)a.i(1), a.has(2) ? (int)a.i(2) : 0);
	});
	m.fn("tcp", {{"host", "str"}, {"port", "int"}, {"timeout?", "float"}}, "Socket", "A TCP socket connected to host and port (a name or an address, IPv4 or IPv6). timeout in seconds applies to later send and recv calls.", [sp](Args &a) {
		addrinfo hints{}, *res = nullptr;
		hints.ai_socktype = SOCK_STREAM;
		int rc = getaddrinfo(a.s(0).c_str(), std::to_string(a.i(1)).c_str(), &hints, &res);
		if (rc != 0)
			throw IOError("Socket.tcp: cannot find the address '" + a.s(0) + "': " + gai_strerror(rc), a.line, a.col);
		std::string why = "no address";
		for (addrinfo *p = res; p; p = p->ai_next) {
			sock_t fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
			if ((long long)fd < 0)
				continue;
			if (::connect(fd, p->ai_addr, (socklen_t)p->ai_addrlen) == 0) {
				int family = p->ai_family;
				freeaddrinfo(res);
				if (a.has(2)) {
					timeval tv{(time_t)a.f(2), (suseconds_t)((a.f(2) - (double)(time_t)a.f(2)) * 1e6)};
					setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv), sizeof tv);
					setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&tv), sizeof tv);
				}
				return sp->make(new Sock{fd, family, SOCK_STREAM});
			}
			why = lastError();
			CLOSESOCK(fd);
		}
		freeaddrinfo(res);
		throw IOError("Socket.tcp: cannot connect to " + a.s(0) + ":" + std::to_string(a.i(1)) + ": " + why, a.line, a.col);
	});

	S.method("bind", {{"host", "str"}, {"port", "int"}}, "None", "Give the socket a local address. host \"\" means every interface; port 0 lets the system pick one (see localAddress).", [](Args &a) {
		auto *s = a.handle<Sock>();
		socklen_t len = 0;
		sockaddr_storage addr = resolve(a, "Socket.Socket.bind", s, a.s(0), a.i(1), len);
		if (::bind(s->fd, reinterpret_cast<sockaddr *>(&addr), len) != 0)
			fail(a, "Socket.Socket.bind", "cannot bind " + a.s(0) + ":" + std::to_string(a.i(1)));
		return Value::None();
	});
	S.method("listen", {{"backlog?", "int"}}, "None", "Wait for TCP connections (backlog default 16).", [](Args &a) {
		if (::listen(a.handle<Sock>()->fd, a.has(0) ? (int)a.i(0) : 16) != 0)
			fail(a, "Socket.Socket.listen", "cannot listen");
		return Value::None();
	});
	S.method("accept", {}, "Socket", "The next incoming TCP connection, as a new socket. Blocks until one arrives.", [sp](Args &a) {
		auto *s = a.handle<Sock>();
		sock_t fd = ::accept(s->fd, nullptr, nullptr);
		if ((long long)fd < 0)
			fail(a, "Socket.Socket.accept", "cannot accept");
		return sp->make(new Sock{fd, s->family, s->type});
	});
	S.method("connect", {{"host", "str"}, {"port", "int"}}, "None", "Connect to a remote address.", [](Args &a) {
		auto *s = a.handle<Sock>();
		socklen_t len = 0;
		sockaddr_storage addr = resolve(a, "Socket.Socket.connect", s, a.s(0), a.i(1), len);
		if (::connect(s->fd, reinterpret_cast<sockaddr *>(&addr), len) != 0)
			fail(a, "Socket.Socket.connect", "cannot connect to " + a.s(0) + ":" + std::to_string(a.i(1)));
		return Value::None();
	});
	S.method("send", {{"data", "str | list[int]"}}, "int", "Send data; returns how many bytes were taken (may be fewer than given).", [](Args &a) {
		std::string d = dataOf(a.v(0), "Socket.Socket.send", a.line, a.col);
		auto n = ::send(a.handle<Sock>()->fd, d.data(), d.size(), 0);
		if (n < 0)
			fail(a, "Socket.Socket.send", "cannot send");
		return Value::Int((long long)n);
	});
	S.method("sendAll", {{"data", "str | list[int]"}}, "None", "Send all of the data, in as many pieces as it takes.", [](Args &a) {
		std::string d = dataOf(a.v(0), "Socket.Socket.sendAll", a.line, a.col);
		auto *s = a.handle<Sock>();
		for (size_t off = 0; off < d.size();) {
			auto n = ::send(s->fd, d.data() + off, d.size() - off, 0);
			if (n <= 0)
				fail(a, "Socket.Socket.sendAll", "cannot send");
			off += (size_t)n;
		}
		return Value::None();
	});
	auto recv = [](Args &a, const std::string &fn) {
		std::string buf((size_t)sizeArg(a, 0, fn), '\0');
		auto n = ::recv(a.handle<Sock>()->fd, &buf[0], buf.size(), 0);
		if (n < 0)
			fail(a, fn, "cannot receive");
		buf.resize((size_t)n);
		return buf;
	};
	S.method("recv", {{"size", "int"}}, "str", "Up to size bytes as a str. \"\" means the other side closed the connection.", [recv](Args &a) { return Value::String(recv(a, "Socket.Socket.recv")); });
	S.method("recvBytes", {{"size", "int"}}, "list[int]", "Up to size bytes as a list of ints. An empty list means the other side closed the connection.", [recv](Args &a) { return bytesValue(recv(a, "Socket.Socket.recvBytes")); });
	S.method("sendTo", {{"data", "str | list[int]"}, {"host", "str"}, {"port", "int"}}, "int", "Send one UDP datagram to an address.", [](Args &a) {
		auto *s = a.handle<Sock>();
		std::string d = dataOf(a.v(0), "Socket.Socket.sendTo", a.line, a.col);
		socklen_t len = 0;
		sockaddr_storage addr = resolve(a, "Socket.Socket.sendTo", s, a.s(1), a.i(2), len);
		auto n = ::sendto(s->fd, d.data(), d.size(), 0, reinterpret_cast<sockaddr *>(&addr), len);
		if (n < 0)
			fail(a, "Socket.Socket.sendTo", "cannot send");
		return Value::Int((long long)n);
	});
	S.method("recvFrom", {{"size", "int"}}, "dict", "One UDP datagram: {\"data\": str, \"host\": str, \"port\": int}.", [](Args &a) {
		std::string buf((size_t)sizeArg(a, 0, "Socket.Socket.recvFrom"), '\0');
		sockaddr_storage from{};
		socklen_t len = sizeof from;
		auto n = ::recvfrom(a.handle<Sock>()->fd, &buf[0], buf.size(), 0, reinterpret_cast<sockaddr *>(&from), &len);
		if (n < 0)
			fail(a, "Socket.Socket.recvFrom", "cannot receive");
		buf.resize((size_t)n);
		Value addr = addressDict(from);
		auto &items = static_cast<DictObject *>(addr.ref.get())->items;
		items[Value::String("data")] = Value::String(buf);
		return addr;
	});
	S.method("setblocking", {{"blocking", "bool"}}, "None", "false: a call that would wait raises TimeoutError at once.", [](Args &a) {
		auto *s = a.handle<Sock>();
#ifdef _WIN32
		u_long mode = a.b(0) ? 0 : 1;
		if (ioctlsocket(s->fd, FIONBIO, &mode) != 0)
#else
		int flags = fcntl(s->fd, F_GETFL, 0);
		if (flags < 0 || fcntl(s->fd, F_SETFL, a.b(0) ? flags & ~O_NONBLOCK : flags | O_NONBLOCK) != 0)
#endif
			fail(a, "Socket.Socket.setblocking", "cannot change the mode");
		return Value::None();
	});
	S.method("setTimeout", {{"seconds", "float"}}, "None", "recv, accept and send raise TimeoutError after this many seconds (0: wait for ever).", [](Args &a) {
		if (a.f(0) < 0)
			throw ValueError("Socket.Socket.setTimeout: seconds must not be negative", a.line, a.col);
		auto *s = a.handle<Sock>();
#ifdef _WIN32
		DWORD tv = (DWORD)(a.f(0) * 1000);
#else
		timeval tv{(time_t)a.f(0), (suseconds_t)((a.f(0) - (double)(time_t)a.f(0)) * 1e6)};
#endif
		if (setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv), sizeof tv) != 0 || setsockopt(s->fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&tv), sizeof tv) != 0)
			fail(a, "Socket.Socket.setTimeout", "cannot set the timeout");
		return Value::None();
	});
	S.method("setsockopt", {{"level", "int"}, {"option", "int"}, {"value", "int"}}, "None", "Set an integer socket option, for example (SOL_SOCKET, SO_REUSEADDR, 1).", [](Args &a) {
		int v = (int)a.i(2);
		if (setsockopt(a.handle<Sock>()->fd, (int)a.i(0), (int)a.i(1), reinterpret_cast<const char *>(&v), sizeof v) != 0)
			fail(a, "Socket.Socket.setsockopt", "cannot set the option");
		return Value::None();
	});
	S.method("shutdown", {}, "None", "Tell the other side that no more data will be sent; data can still be received.", [](Args &a) {
#ifdef _WIN32
		::shutdown(a.handle<Sock>()->fd, SD_SEND);
#else
		::shutdown(a.handle<Sock>()->fd, SHUT_WR);
#endif
		return Value::None();
	});
	S.method("localAddress", {}, "dict", "This end's {\"host\", \"port\"}.", [](Args &a) {
		sockaddr_storage ss{};
		socklen_t len = sizeof ss;
		if (getsockname(a.handle<Sock>()->fd, reinterpret_cast<sockaddr *>(&ss), &len) != 0)
			fail(a, "Socket.Socket.localAddress", "no address");
		return addressDict(ss);
	});
	S.method("peerAddress", {}, "dict", "The other end's {\"host\", \"port\"}.", [](Args &a) {
		sockaddr_storage ss{};
		socklen_t len = sizeof ss;
		if (getpeername(a.handle<Sock>()->fd, reinterpret_cast<sockaddr *>(&ss), &len) != 0)
			fail(a, "Socket.Socket.peerAddress", "the socket is not connected");
		return addressDict(ss);
	});
	m.finish();
}
