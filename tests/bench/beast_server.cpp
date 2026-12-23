// Upper bound for the benchmarks: a plain Boost.Beast server (async, N io threads, one string per answer).
// usage: beast_server <threads> <port-file>  ; routes: /plain (text), /json (small object), /big (100 KB)
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <fstream>
#include <memory>
#include <thread>
namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;
static std::string big(100 * 1024, 'x');
struct Session : std::enable_shared_from_this<Session> {
	beast::tcp_stream s;
	beast::flat_buffer b;
	http::request<http::string_body> req;
	http::response<http::string_body> res;
	explicit Session(tcp::socket &&sock) : s(std::move(sock)) {}
	void run() { read(); }
	void read() {
		req = {};
		http::async_read(s, b, req, [self = shared_from_this()](beast::error_code ec, size_t) {
			if (ec)
				return;
			self->answer();
		});
	}
	void answer() {
		res = {http::status::ok, req.version()};
		res.set(http::field::server, "beast");
		if (req.target() == "/json") {
			res.set(http::field::content_type, "application/json");
			res.body() = "{\"id\": 7, \"name\": \"ada\", \"ok\": true}";
		} else if (req.target() == "/big") {
			res.set(http::field::content_type, "text/plain");
			res.body() = big;
		} else {
			res.set(http::field::content_type, "text/plain");
			res.body() = "hello";
		}
		res.keep_alive(req.keep_alive());
		res.prepare_payload();
		http::async_write(s, res, [self = shared_from_this()](beast::error_code ec, size_t) {
			if (ec)
				return;
			self->read();
		});
	}
};
struct Listener : std::enable_shared_from_this<Listener> {
	net::io_context &io;
	tcp::acceptor acc;
	Listener(net::io_context &i) : io(i), acc(i, tcp::endpoint(net::ip::make_address("127.0.0.1"), 0)) {}
	void accept() {
		acc.async_accept(net::make_strand(io), [self = shared_from_this()](beast::error_code ec, tcp::socket sock) {
			if (!ec) {
				sock.set_option(tcp::no_delay(true));
				std::make_shared<Session>(std::move(sock))->run();
			}
			self->accept();
		});
	}
};
int main(int argc, char **argv) {
	int n = argc > 1 ? atoi(argv[1]) : 1;
	net::io_context io(n);
	auto l = std::make_shared<Listener>(io);
	std::ofstream(argc > 2 ? argv[2] : "/dev/stdout") << l->acc.local_endpoint().port() << std::endl;
	l->accept();
	std::vector<std::thread> t;
	for (int i = 1; i < n; i++)
		t.emplace_back([&] { io.run(); });
	io.run();
}
