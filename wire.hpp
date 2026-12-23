// Boost.Beast on a stream that parks the y-- task: the only header that includes Boost (heavy: keep it to a few translation units).
#pragma once
#include "net.hpp"
#include <boost/asio/io_context.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket.hpp>

namespace beast = boost::beast;
namespace http = boost::beast::http;
namespace websocket = boost::beast::websocket;
using bec = boost::system::error_code;

// A Beast SyncStream over a net::Conn. Its executor is never run: Beast's synchronous operations only need the type.
struct ParkStream {
	net::Conn *c;
	using executor_type = boost::asio::io_context::executor_type;
	static boost::asio::io_context &ctx() {
		static boost::asio::io_context io(1);
		return io;
	}
	executor_type get_executor() noexcept { return ctx().get_executor(); }
	template <class MB> size_t read_some(const MB &bufs, bec &ec) {
		for (auto it = boost::asio::buffer_sequence_begin(bufs); it != boost::asio::buffer_sequence_end(bufs); ++it) {
			boost::asio::mutable_buffer b = *it;
			if (b.size() == 0)
				continue;
			long n = c->read(b.data(), b.size());
			return fin(n, ec, true);
		}
		ec = {};
		return 0;
	}
	template <class CB> size_t write_some(const CB &bufs, bec &ec) {
		for (auto it = boost::asio::buffer_sequence_begin(bufs); it != boost::asio::buffer_sequence_end(bufs); ++it) {
			boost::asio::const_buffer b = *it;
			if (b.size() == 0)
				continue;
			long n = c->write(b.data(), b.size());
			return fin(n, ec, false);
		}
		ec = {};
		return 0;
	}
	// the throwing forms the SyncStream concepts ask for
	template <class MB> size_t read_some(const MB &bufs) {
		bec ec;
		size_t n = read_some(bufs, ec);
		if (ec)
			throw boost::system::system_error(ec);
		return n;
	}
	template <class CB> size_t write_some(const CB &bufs) {
		bec ec;
		size_t n = write_some(bufs, ec);
		if (ec)
			throw boost::system::system_error(ec);
		return n;
	}
	size_t fin(long n, bec &ec, bool reading) {
		if (n > 0) {
			ec = {};
			return (size_t)n;
		}
		if (n == 0 && reading)
			ec = boost::asio::error::eof;
		else if (n == net::TIMEOUT)
			ec = beast::error::timeout;
		else
			ec = boost::asio::error::connection_reset;
		return 0;
	}
};
