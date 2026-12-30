// The network layer of Http: one connection (a non-blocking descriptor, plain or TLS) whose reads and writes do ONE
// system call and, when it would block, park the y-- task (concWaitFdFor) until the descriptor is ready. No thread of
// its own, no second scheduler: a connection is served by a y-- task, so every worker of a native program can serve one.
// No Boost in this header: net.cpp is small and quick to compile.
#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct ssl_st;
struct ssl_ctx_st;
struct x509_st;

namespace net {

constexpr long TIMEOUT = -2, FAILED = -1; // results of Conn::read / write besides a byte count (0 on read: the peer closed)

struct Conn {
	int fd = -1;
	ssl_st *ssl = nullptr;
	int err = 0;                              // errno of the last failure; text in `why`
	std::string why;
	std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::time_point::max(); // the whole step (a request head, a body) must be done by then
	double idle = -1;                         // seconds one wait may last (< 0 none)
	bool tls() const { return ssl != nullptr; }
	long read(void *buf, size_t n);           // bytes read, 0 at the end of the stream, TIMEOUT, FAILED
	long write(const void *buf, size_t n);    // bytes written (at least 1), TIMEOUT, FAILED
	bool write_all(const void *buf, size_t n); // false: timeout or failure (err / why)
	bool wait(bool forWrite);                 // false on timeout
	void shutdown_read();                     // wakes a task that waits to read (graceful stop); safe from any thread
	void linger();                            // before close(), in a task: lets the peer read what it was sent (Windows)
	void close();
	~Conn() { close(); }
	std::string peer_ip, local_ip;
	int peer_port = 0, local_port = 0;
	void fill_addresses();
	// TLS
	bool handshake(bool server, const std::string &sni_or_host, bool verifyHost);
	std::string sni; // server side: the name the client asked for
	std::string peer_cn, peer_issuer, peer_serial;
	std::vector<std::string> peer_names;
	bool peer_cert = false;
	bool timed = false; // the last failure was a timeout
};

// descriptors
bool set_nonblocking(int fd);
void close_fd(int fd);
// name lookup and connect without holding a worker: the lookup runs on the offload helper while the task parks
std::unique_ptr<Conn> connect_tcp(const std::string &host, int port, double timeout, std::string &error, bool &timedOut, int family = 0);
std::unique_ptr<Conn> connect_unix(const std::string &path, double timeout, std::string &error);
// listening: a non-blocking descriptor; port 0 picks one. Returns -1 and a text on failure
int listen_tcp(const std::string &host, int port, int backlog, bool reuse, std::string &error, int &boundPort, int family = 0);
// accept one connection (parks); null on a closed listener or an error that ends the loop
std::unique_ptr<Conn> accept_on(int lfd, const std::atomic<bool> &stop, bool &closed, std::string &error);

// TLS contexts. A context is shared by every connection of a client or server (thread safe in OpenSSL 3)
struct TlsContext {
	ssl_ctx_st *ctx = nullptr;
	bool server = false;
	~TlsContext();
};
std::shared_ptr<TlsContext> make_client_ctx(bool verify, const std::string &ca_pem, const std::string &ca_file, int minVersion, int maxVersion, const std::string &certPem, const std::string &keyPem, std::string &error);
std::shared_ptr<TlsContext> make_server_ctx(const std::string &certPem, const std::string &keyPem, const std::string &clientCaPem, const std::string &keyPassword, int minVersion, int maxVersion, std::string &error);
// replace the certificate of a running server's context (new connections only)
bool update_server_cert(TlsContext &c, const std::string &certPem, const std::string &keyPem, const std::string &keyPassword, std::string &error);
bool tls_client(Conn &c, TlsContext &ctx, const std::string &host, bool verifyHost); // the handshake; false: Conn::why
bool tls_server(Conn &c, TlsContext &ctx);
int tls_version_code(int member); // 0 none, 1.0 -> TLS1_VERSION ... (see Http.TlsVersion)

} // namespace net
