#include "net.hpp"
#include "ylang/conc.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "sockutil.hpp" // after the headers of ymm: windows.h defines ERROR, DELETE ...
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef int socklen_t_;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace net {
using clk = std::chrono::steady_clock;

#ifdef _WIN32
static int lastErr() { return WSAGetLastError(); }
static bool wouldBlock(int e) { return e == WSAEWOULDBLOCK; }
// strerror knows no Winsock codes
static std::string errText(int e) {
	char b[256];
	DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)e, 0, b, sizeof b, nullptr);
	while (n && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == ' '))
		n--;
	return n ? std::string(b, n) : "error " + std::to_string(e);
}
#else
static int lastErr() { return errno; }
static bool wouldBlock(int e) { return e == EAGAIN || e == EWOULDBLOCK; }
static std::string errText(int e) { return strerror(e); }
#endif

bool set_nonblocking(int fd) {
#ifdef _WIN32
	u_long one = 1;
	return ioctlsocket(fd, FIONBIO, &one) == 0;
#else
	int fl = fcntl(fd, F_GETFL, 0);
	return fl >= 0 && fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
#endif
}
void close_fd(int fd) {
#ifdef _WIN32
	closesocket(fd);
#else
	::close(fd);
#endif
}

// seconds the next wait may last: the idle cap and the step's deadline, whichever is first; -1 none; 0 already over
static double budget(const Conn &c) {
	double t = c.idle;
	if (c.deadline != clk::time_point::max()) {
		double left = std::chrono::duration<double>(c.deadline - clk::now()).count();
		if (left <= 0)
			return 0;
		if (t < 0 || left < t)
			t = left;
	}
	return t;
}
bool Conn::wait(bool forWrite) {
	double t = budget(*this);
	if (t == 0) {
		timed = true;
		return false;
	}
	int r = concWaitFdFor(fd, forWrite, t, 0, 0);
	if (r < 0) { // not in a task, or nothing else alive: wait here
#ifdef _WIN32
		WSAPOLLFD p{(SOCKET)fd, (short)(forWrite ? POLLOUT : POLLIN), 0};
		r = WSAPoll(&p, 1, t < 0 ? -1 : (int)(t * 1000 + 0.999)) > 0;
#else
		pollfd p{fd, (short)(forWrite ? POLLOUT : POLLIN), 0};
		for (;;) {
			int pr = ::poll(&p, 1, t < 0 ? -1 : (int)(t * 1000 + 0.999));
			if (pr < 0 && errno == EINTR)
				continue;
			r = pr > 0;
			break;
		}
#endif
	}
	if (r == 0)
		timed = true;
	return r != 0;
}

static std::string sslErr() {
	unsigned long e = ERR_get_error();
	if (!e)
		return "TLS error";
	char b[256];
	ERR_error_string_n(e, b, sizeof b);
	ERR_clear_error();
	return b;
}

long Conn::read(void *buf, size_t n) {
	if (n == 0)
		return 0;
	for (;;) {
		if (ssl) {
			ERR_clear_error();
			int r = SSL_read(ssl, buf, (int)std::min<size_t>(n, 1 << 30));
			if (r > 0)
				return r;
			int e = SSL_get_error(ssl, r);
			if (e == SSL_ERROR_ZERO_RETURN)
				return 0;
			if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
				if (!wait(e == SSL_ERROR_WANT_WRITE))
					return TIMEOUT;
				continue;
			}
			if (e == SSL_ERROR_SYSCALL && lastErr() == 0 && ERR_peek_error() == 0)
				return 0; // the peer closed without close_notify
			why = sslErr();
			err = lastErr();
			return FAILED;
		}
#ifdef _WIN32
		int r = ::recv(fd, (char *)buf, (int)std::min<size_t>(n, 1 << 30), 0);
#else
		ssize_t r = ::recv(fd, buf, n, 0);
#endif
		if (r >= 0)
			return r;
		int e = lastErr();
#ifndef _WIN32
		if (e == EINTR)
			continue;
#endif
		if (wouldBlock(e)) {
			if (!wait(false))
				return TIMEOUT;
			continue;
		}
		err = e;
		why = errText(e);
		return FAILED;
	}
}
long Conn::write(const void *buf, size_t n) {
	if (n == 0)
		return 0;
	for (;;) {
		if (ssl) {
			ERR_clear_error();
			int r = SSL_write(ssl, buf, (int)std::min<size_t>(n, 1 << 30));
			if (r > 0)
				return r;
			int e = SSL_get_error(ssl, r);
			if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
				if (!wait(e == SSL_ERROR_WANT_WRITE))
					return TIMEOUT;
				continue;
			}
			why = sslErr();
			err = lastErr();
			return FAILED;
		}
#ifdef _WIN32
		int r = ::send(fd, (const char *)buf, (int)std::min<size_t>(n, 1 << 30), 0);
#else
		ssize_t r = ::send(fd, buf, n, MSG_NOSIGNAL);
#endif
		if (r >= 0)
			return r;
		int e = lastErr();
#ifndef _WIN32
		if (e == EINTR)
			continue;
#endif
		if (wouldBlock(e)) {
			if (!wait(true))
				return TIMEOUT;
			continue;
		}
		err = e;
		why = errText(e);
		return FAILED;
	}
}
bool Conn::write_all(const void *buf, size_t n) {
	const char *p = (const char *)buf;
	while (n) {
		long w = write(p, n);
		if (w <= 0)
			return false;
		p += w;
		n -= (size_t)w;
	}
	return true;
}
void Conn::shutdown_read() {
	if (fd >= 0)
#ifdef _WIN32
		::shutdown(fd, SD_RECEIVE);
#else
		::shutdown(fd, SHUT_RD);
#endif
}
// Windows: closesocket on unread data sends a reset, and the peer then loses the answer it has not read yet (a 431). Called by a task before it
// lets go of its connection (not from a destructor: it waits): end it as a graceful close, for 0.3 s at most. Elsewhere the close does it.
void Conn::linger() {
#ifdef _WIN32
	if (fd < 0)
		return;
	::shutdown(fd, SD_SEND);
	deadline = clk::now() + std::chrono::milliseconds(300);
	idle = -1;
	char drain[4096];
	try {
		for (;;) {
			int r = ::recv(fd, drain, sizeof drain, 0);
			if (r > 0)
				continue;
			if (r == 0 || !wouldBlock(lastErr()) || !wait(false))
				break;
		}
	} catch (...) { // a cancel at the end of the program
	}
#endif
}
void Conn::close() {
	if (ssl) {
		SSL_set_quiet_shutdown(ssl, 0);
		if (fd >= 0)
			SSL_shutdown(ssl); // one attempt: the peer's answer is not waited for
		SSL_free(ssl);
		ssl = nullptr;
	}
	if (fd >= 0) {
		close_fd(fd);
		fd = -1;
	}
}
void Conn::fill_addresses() {
	sockaddr_storage ss{};
	socklen_t len = sizeof ss;
	auto text = [](const sockaddr_storage &s, std::string &ip, int &port) {
		char h[INET6_ADDRSTRLEN] = "";
		if (s.ss_family == AF_INET) {
			auto *a = (const sockaddr_in *)&s;
			inet_ntop(AF_INET, &a->sin_addr, h, sizeof h);
			port = ntohs(a->sin_port);
		} else if (s.ss_family == AF_INET6) {
			auto *a = (const sockaddr_in6 *)&s;
			inet_ntop(AF_INET6, &a->sin6_addr, h, sizeof h);
			port = ntohs(a->sin6_port);
		}
		ip = h;
	};
	if (getpeername(fd, (sockaddr *)&ss, &len) == 0)
		text(ss, peer_ip, peer_port);
	len = sizeof ss;
	if (getsockname(fd, (sockaddr *)&ss, &len) == 0)
		text(ss, local_ip, local_port);
}

// ---- TLS
static std::once_flag g_sslOnce;
static void sslInit() { std::call_once(g_sslOnce, [] { OPENSSL_init_ssl(0, nullptr); }); }
TlsContext::~TlsContext() {
	if (ctx)
		SSL_CTX_free(ctx);
}
int tls_version_code(int m) { return m == 0x0303 ? TLS1_2_VERSION : m == 0x0304 ? TLS1_3_VERSION : 0; }
static X509_STORE *storeFrom(const std::string &pem, int &count) {
	X509_STORE *st = X509_STORE_new();
	BIO *b = BIO_new_mem_buf(pem.data(), (int)pem.size());
	count = 0;
	while (X509 *x = PEM_read_bio_X509(b, nullptr, nullptr, nullptr)) {
		X509_STORE_add_cert(st, x);
		X509_free(x);
		count++;
	}
	ERR_clear_error();
	BIO_free(b);
	return st;
}
static bool loadChain(SSL_CTX *ctx, const std::string &certPem, const std::string &keyPem, const std::string &pw, std::string &error) {
	BIO *cb = BIO_new_mem_buf(certPem.data(), (int)certPem.size());
	X509 *cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
	if (!cert) {
		BIO_free(cb);
		ERR_clear_error();
		error = "cert_pem is not a certificate in PEM form";
		return false;
	}
	std::vector<X509 *> extra;
	while (X509 *x = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr))
		extra.push_back(x);
	ERR_clear_error();
	BIO_free(cb);
	BIO *kb = BIO_new_mem_buf(keyPem.data(), (int)keyPem.size());
	EVP_PKEY *key = PEM_read_bio_PrivateKey(kb, nullptr, pw.empty() ? static_cast<pem_password_cb *>([](char *, int, int, void *) { return 0; }) : nullptr, pw.empty() ? nullptr : const_cast<char *>(pw.c_str()));
	BIO_free(kb);
	ERR_clear_error();
	bool ok = false;
	if (!key)
		error = "key_pem is not a private key in PEM form (an encrypted key needs key_password)";
	else if (SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, key) != 1)
		error = "the certificate and key were not accepted";
	else if (SSL_CTX_check_private_key(ctx) != 1)
		error = "the key does not belong to the certificate";
	else {
		ok = true;
		for (X509 *x : extra)
			SSL_CTX_add_extra_chain_cert(ctx, x), x = nullptr; // the context owns what it took
		extra.clear();
	}
	ERR_clear_error();
	X509_free(cert);
	EVP_PKEY_free(key);
	for (X509 *x : extra)
		X509_free(x);
	return ok;
}
static void versions(SSL_CTX *ctx, int lo, int hi) {
	SSL_CTX_set_min_proto_version(ctx, lo ? tls_version_code(lo) : TLS1_2_VERSION);
	if (hi)
		SSL_CTX_set_max_proto_version(ctx, tls_version_code(hi));
}
std::shared_ptr<TlsContext> make_client_ctx(bool verify, const std::string &caPem, const std::string &caFile, int lo, int hi, const std::string &certPem, const std::string &keyPem, std::string &error) {
	sslInit();
	auto c = std::make_shared<TlsContext>();
	c->ctx = SSL_CTX_new(TLS_client_method());
	versions(c->ctx, lo, hi);
	SSL_CTX_set_mode(c->ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	if (verify) {
		SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, nullptr);
		if (!caPem.empty()) {
			int n = 0;
			X509_STORE *st = storeFrom(caPem, n);
			if (n == 0) {
				X509_STORE_free(st);
				error = "ca_pem holds no certificate in PEM form";
				return nullptr;
			}
			SSL_CTX_set_cert_store(c->ctx, st);
		} else if (!caFile.empty()) {
			if (SSL_CTX_load_verify_locations(c->ctx, caFile.c_str(), nullptr) != 1) {
				ERR_clear_error();
				error = "cannot read the certificate file '" + caFile + "'";
				return nullptr;
			}
		} else
			SSL_CTX_set_default_verify_paths(c->ctx);
	} else
		SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, nullptr);
	if (!certPem.empty() && !loadChain(c->ctx, certPem, keyPem, "", error))
		return nullptr;
	return c;
}
std::shared_ptr<TlsContext> make_server_ctx(const std::string &certPem, const std::string &keyPem, const std::string &clientCa, const std::string &pw, int lo, int hi, std::string &error) {
	sslInit();
	auto c = std::make_shared<TlsContext>();
	c->server = true;
	c->ctx = SSL_CTX_new(TLS_server_method());
	versions(c->ctx, lo, hi);
	SSL_CTX_set_mode(c->ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	SSL_CTX_set_session_id_context(c->ctx, (const unsigned char *)"y--http", 7);
	if (!loadChain(c->ctx, certPem, keyPem, pw, error))
		return nullptr;
	if (!clientCa.empty()) {
		int n = 0;
		X509_STORE *st = storeFrom(clientCa, n);
		if (n == 0) {
			X509_STORE_free(st);
			error = "client_ca_pem holds no certificate in PEM form";
			return nullptr;
		}
		SSL_CTX_set_cert_store(c->ctx, st);
		SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
	}
	return c;
}
bool update_server_cert(TlsContext &c, const std::string &certPem, const std::string &keyPem, const std::string &pw, std::string &error) {
	return loadChain(c.ctx, certPem, keyPem, pw, error);
}
static std::string nameOf(const X509_NAME *n, int nid) {
	char b[256] = "";
	if (n)
		X509_NAME_get_text_by_NID(const_cast<X509_NAME *>(n), nid, b, sizeof b);
	return b;
}
bool Conn::handshake(bool server, const std::string &host, bool verifyHost) {
	// the SSL object is made by the caller's TlsContext through attach_tls (below): here only the handshake
	for (;;) {
		ERR_clear_error();
		int r = server ? SSL_accept(ssl) : SSL_connect(ssl);
		if (r == 1)
			break;
		int e = SSL_get_error(ssl, r);
		if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
			if (!wait(e == SSL_ERROR_WANT_WRITE))
				return false;
			continue;
		}
		why = sslErr();
		long vr = SSL_get_verify_result(ssl);
		if (vr != X509_V_OK)
			why = std::string("certificate check failed: ") + X509_verify_cert_error_string(vr);
		return false;
	}
	(void)host;
	(void)verifyHost;
	if (server) {
		if (const char *n = SSL_get_servername(ssl, 0))
			sni = n;
		if (X509 *x = SSL_get_peer_certificate(ssl)) {
			peer_cert = true;
			peer_cn = nameOf(X509_get_subject_name(x), NID_commonName);
			peer_issuer = nameOf(X509_get_issuer_name(x), NID_commonName);
			if (ASN1_INTEGER *s = X509_get_serialNumber(x)) {
				BIGNUM *bn = ASN1_INTEGER_to_BN(s, nullptr);
				if (char *h = BN_bn2hex(bn)) {
					peer_serial = h;
					OPENSSL_free(h);
				}
				BN_free(bn);
			}
			if (auto *g = (GENERAL_NAMES *)X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr)) {
				for (int i = 0; i < sk_GENERAL_NAME_num(g); i++) {
					GENERAL_NAME *gn = sk_GENERAL_NAME_value(g, i);
					if (gn->type == GEN_DNS || gn->type == GEN_EMAIL || gn->type == GEN_URI)
						peer_names.emplace_back((const char *)ASN1_STRING_get0_data(gn->d.ia5), ASN1_STRING_length(gn->d.ia5));
				}
				GENERAL_NAMES_free(g);
			}
			X509_free(x);
		}
	}
	return true;
}
// make the SSL object of a connection (declared here, used by connect/accept code below and by the server)
static bool attach(Conn &c, TlsContext &ctx, bool server, const std::string &host, bool verifyHost) {
	c.ssl = SSL_new(ctx.ctx);
	SSL_set_fd(c.ssl, c.fd);
	if (!server) {
		if (!host.empty()) {
			unsigned char buf[sizeof(in6_addr)];
			bool ip = inet_pton(AF_INET, host.c_str(), buf) == 1 || inet_pton(AF_INET6, host.c_str(), buf) == 1;
			if (!ip)
				SSL_set_tlsext_host_name(c.ssl, host.c_str());
			if (verifyHost) {
				if (ip)
					X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c.ssl), host.c_str());
				else
					SSL_set1_host(c.ssl, host.c_str());
			}
		}
	}
	return c.handshake(server, host, verifyHost);
}

// ---- connect / listen / accept
static void tune(int fd) {
	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
}
struct Gai {
	std::string host, serv;
	addrinfo hints{};
	addrinfo *res = nullptr;
	int rc = 0;
	~Gai() {
		if (res)
			freeaddrinfo(res);
	}
};
std::unique_ptr<Conn> connect_tcp(const std::string &host, int port, double timeout, std::string &error, bool &timedOut, int family) {
	timedOut = false;
	sockutil::startup();
	auto g = std::make_shared<Gai>();
	g->host = host;
	g->serv = std::to_string(port);
	g->hints.ai_socktype = SOCK_STREAM;
	g->hints.ai_family = family == 4 ? AF_INET : family == 6 ? AF_INET6 : AF_UNSPEC;
	concOffload([g] { g->rc = getaddrinfo(g->host.c_str(), g->serv.c_str(), &g->hints, &g->res); }, 0, 0);
	if (g->rc != 0 || !g->res) {
		error = "cannot resolve '" + host + "': " + gai_strerror(g->rc);
		return nullptr;
	}
	auto start = clk::now();
	std::string last = "no address";
	for (addrinfo *ai = g->res; ai; ai = ai->ai_next) {
		int fd = (int)::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) {
			last = errText(lastErr());
			continue;
		}
		set_nonblocking(fd);
		auto c = std::make_unique<Conn>();
		c->fd = fd;
		if (timeout >= 0)
			c->deadline = start + std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(timeout));
		sockutil::loopback_fast_refuse(fd, ai->ai_addr);
		int r = ::connect(fd, ai->ai_addr, (socklen_t)ai->ai_addrlen);
		int e = r == 0 ? 0 : lastErr();
#ifndef _WIN32
		bool pending = r != 0 && e == EINPROGRESS;
#else
		bool pending = r != 0 && e == WSAEWOULDBLOCK;
#endif
		if (r != 0 && !pending) {
			last = errText(e);
			continue;
		}
		if (pending) {
			if (!c->wait(true)) {
				timedOut = true;
				error = "connect to " + host + ":" + std::to_string(port) + " timed out";
				return nullptr;
			}
			int soerr = 0;
			socklen_t sl = sizeof soerr;
			getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl);
			if (soerr) {
				last = errText(soerr);
				continue;
			}
		}
		tune(fd);
		c->deadline = clk::time_point::max();
		c->fill_addresses();
		return c;
	}
	error = "cannot connect to " + host + ":" + std::to_string(port) + ": " + last;
	return nullptr;
}
std::unique_ptr<Conn> connect_unix(const std::string &path, double timeout, std::string &error) {
#ifdef _WIN32
	(void)path; (void)timeout;
	error = "Unix sockets are not available here";
	return nullptr;
#else
	sockaddr_un sa{};
	sa.sun_family = AF_UNIX;
	if (path.size() >= sizeof sa.sun_path) {
		error = "the socket path is too long";
		return nullptr;
	}
	memcpy(sa.sun_path, path.c_str(), path.size() + 1);
	int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		error = errText(errno);
		return nullptr;
	}
	set_nonblocking(fd);
	auto c = std::make_unique<Conn>();
	c->fd = fd;
	if (timeout >= 0)
		c->deadline = clk::now() + std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(timeout));
	int r = ::connect(fd, (sockaddr *)&sa, sizeof sa);
	if (r != 0 && errno == EINPROGRESS && c->wait(true)) {
		int soerr = 0;
		socklen_t sl = sizeof soerr;
		getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
		r = soerr ? -1 : 0;
		errno = soerr;
	}
	if (r != 0) {
		error = std::string("cannot connect to ") + path + ": " + errText(errno);
		return nullptr;
	}
	c->deadline = clk::time_point::max();
	return c;
#endif
}
int listen_tcp(const std::string &host, int port, int backlog, bool reuse, std::string &error, int &bound, int family) {
	sockutil::startup();
	addrinfo hints{}, *res = nullptr;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;
	hints.ai_family = family == 4 ? AF_INET : family == 6 ? AF_INET6 : AF_UNSPEC;
	std::string serv = std::to_string(port);
	if (getaddrinfo(host.empty() || host == "0.0.0.0" ? (family == 6 ? "::" : nullptr) : host.c_str(), serv.c_str(), &hints, &res) != 0 || !res) {
		error = "cannot resolve '" + host + "'";
		return -1;
	}
	std::string last;
	for (addrinfo *ai = res; ai; ai = ai->ai_next) {
		int fd = (int)::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) {
			last = errText(lastErr());
			continue;
		}
		int one = 1;
#ifndef _WIN32 // there SO_REUSEADDR lets another process take the port
		if (reuse)
			setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
		if (::bind(fd, ai->ai_addr, (socklen_t)ai->ai_addrlen) != 0 || ::listen(fd, backlog) != 0) {
			last = errText(lastErr());
			close_fd(fd);
			continue;
		}
		set_nonblocking(fd);
		sockaddr_storage ss{};
		socklen_t sl = sizeof ss;
		getsockname(fd, (sockaddr *)&ss, &sl);
		bound = ss.ss_family == AF_INET6 ? ntohs(((sockaddr_in6 *)&ss)->sin6_port) : ntohs(((sockaddr_in *)&ss)->sin_port);
		freeaddrinfo(res);
		return fd;
	}
	freeaddrinfo(res);
	error = "cannot listen on " + host + ":" + serv + ": " + last;
	return -1;
}
std::unique_ptr<Conn> accept_on(int lfd, const std::atomic<bool> &stop, bool &closed, std::string &error) {
	closed = false;
	auto c = std::make_unique<Conn>();
	for (;;) {
#ifdef __linux__
		int fd = ::accept4(lfd, nullptr, nullptr, SOCK_NONBLOCK);
#else
		int fd = (int)::accept(lfd, nullptr, nullptr);
		if (fd >= 0)
			set_nonblocking(fd);
#endif
		if (fd >= 0) {
			c->fd = fd;
			tune(fd);
			c->fill_addresses();
			return c;
		}
		int e = lastErr();
#ifdef _WIN32
		if (e == WSAECONNRESET || e == WSAECONNABORTED) // a client that left before the accept
			continue;
		if (e == WSAEMFILE || e == WSAENOBUFS) {
			closed = false;
			error = "too many open files";
			return nullptr;
		}
#else
		if (e == EINTR || e == ECONNABORTED)
			continue;
		if (e == EMFILE || e == ENFILE) { // out of descriptors: back off, the open connections will close
			closed = false;
			error = "too many open files";
			return nullptr;
		}
#endif
		if (wouldBlock(e)) {
			if (stop.load()) {
				closed = true;
				return nullptr;
			}
			Conn w; // a stop() shuts the listener down, which wakes this wait; the short limit is for systems where it does not
			w.fd = lfd;
			w.idle = 0.5;
			w.wait(false);
			w.fd = -1;
			continue;
		}
		closed = true; // the listener was shut down (stop()) or is broken
		error = errText(e);
		return nullptr;
	}
}
// connect_tls / accept_tls: the handshake with the shared context
bool tls_client(Conn &c, TlsContext &ctx, const std::string &host, bool verify) { return attach(c, ctx, false, host, verify); }
bool tls_server(Conn &c, TlsContext &ctx) { return attach(c, ctx, true, "", false); }

} // namespace net
