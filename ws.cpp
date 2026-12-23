// WebSocket (RFC 6455): our own framing on net::Conn, so a task that waits for a frame parks like any other,
// and several tasks may send to one connection (an outbox with one writer at a time; a send never blocks the others).
#include "server.hpp"
#include <algorithm>
#include <cstring>
#include <random>
using namespace ymmlib;
using clk = std::chrono::steady_clock;

Class *wsConnClass = nullptr, *wsMessageClass = nullptr;
enum Op { CONT = 0, TEXT = 1, BIN = 2, CLOSE = 8, PING = 9, PONG = 10 };
static const char *GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static bool utf8ok(const std::string &s) {
	size_t i = 0, n = s.size();
	while (i < n) {
		unsigned char c = (unsigned char)s[i];
		size_t len = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
		if (!len || i + len > n)
			return false;
		for (size_t k = 1; k < len; k++)
			if (((unsigned char)s[i + k] & 0xC0) != 0x80)
				return false;
		if (len == 3 && ((c == 0xE0 && (unsigned char)s[i + 1] < 0xA0) || (c == 0xED && (unsigned char)s[i + 1] > 0x9F)))
			return false;
		if (len == 4 && ((c == 0xF0 && (unsigned char)s[i + 1] < 0x90) || (c == 0xF4 && (unsigned char)s[i + 1] > 0x8F)))
			return false;
		i += len;
	}
	return true;
}
std::string wsFrame(int op, const std::string &payload, bool mask) {
	std::string f;
	f += (char)(0x80 | op);
	size_t n = payload.size();
	unsigned char m = mask ? 0x80 : 0;
	if (n < 126)
		f += (char)(m | n);
	else if (n < 65536) {
		f += (char)(m | 126);
		f += (char)(n >> 8);
		f += (char)(n & 255);
	} else {
		f += (char)(m | 127);
		for (int i = 7; i >= 0; i--)
			f += (char)((unsigned long long)n >> (8 * i) & 255);
	}
	if (mask) {
		static thread_local std::mt19937 rng{std::random_device{}()};
		unsigned char key[4];
		for (auto &k : key)
			k = (unsigned char)rng();
		f.append((const char *)key, 4);
		for (size_t i = 0; i < n; i++)
			f += (char)((unsigned char)payload[i] ^ key[i & 3]);
	} else
		f += payload;
	return f;
}
struct Frame {
	int op = 0;
	bool fin = true;
	std::string data;
};
// a reader over a connection with some bytes already in hand
struct WsReader {
	net::Conn &c;
	std::string buf;
	size_t pos = 0;
	bool need(size_t n) {
		while (buf.size() - pos < n) {
			char tmp[16384];
			long r = c.read(tmp, sizeof tmp);
			if (r <= 0)
				return false;
			if (pos > 0 && pos == buf.size()) {
				buf.clear();
				pos = 0;
			}
			buf.append(tmp, (size_t)r);
		}
		return true;
	}
	// 0 ok, 1 closed / error, 2 protocol error, 3 too big
	int frame(Frame &f, bool expectMask, size_t maxSize) {
		if (!need(2))
			return 1;
		unsigned char b0 = (unsigned char)buf[pos], b1 = (unsigned char)buf[pos + 1];
		f.fin = b0 & 0x80;
		f.op = b0 & 15;
		bool masked = b1 & 0x80;
		unsigned long long len = b1 & 0x7f;
		if ((b0 & 0x70) || masked != expectMask || (f.op >= 8 && (!f.fin || len > 125)))
			return 2;
		size_t hdr = 2;
		if (len == 126) {
			if (!need(4))
				return 1;
			len = ((unsigned char)buf[pos + 2] << 8) | (unsigned char)buf[pos + 3];
			hdr = 4;
		} else if (len == 127) {
			if (!need(10))
				return 1;
			len = 0;
			for (int i = 0; i < 8; i++)
				len = (len << 8) | (unsigned char)buf[pos + 2 + i];
			hdr = 10;
		}
		if (len > maxSize)
			return 3;
		if (!need(hdr + (masked ? 4 : 0) + (size_t)len))
			return 1;
		const unsigned char *key = (const unsigned char *)buf.data() + pos + hdr;
		size_t at = pos + hdr + (masked ? 4 : 0);
		f.data.assign(buf, at, (size_t)len);
		if (masked)
			for (size_t i = 0; i < f.data.size(); i++)
				f.data[i] = (char)((unsigned char)f.data[i] ^ key[i & 3]);
		pos = at + (size_t)len;
		return 0;
	}
};

// ---- one connection, either side
struct WsSession {
	net::Conn *conn = nullptr;
	bool client = false;
	std::mutex mu;
	std::deque<std::string> outbox;
	bool writing = false, open = true, closeSent = false;
	int closeCode = 1005;
	std::string closeReason;
	YValP self;    // the y-- object of the connection (server side); dropped when it ends
	YValP request; // the upgrade request
	// queue one frame and, when nobody is writing, write the queue out. false: the connection is gone
	bool send(int op, const std::string &payload) {
		std::string f = wsFrame(op, payload, client);
		{
			std::lock_guard<std::mutex> lk(mu);
			if (!open || !conn || closeSent)
				return false;
			if (op == CLOSE)
				closeSent = true;
			outbox.push_back(std::move(f));
			if (writing)
				return true;
			writing = true;
		}
		for (;;) {
			std::string out;
			net::Conn *c;
			{
				std::lock_guard<std::mutex> lk(mu);
				if (outbox.empty() || !conn) {
					writing = false;
					return open;
				}
				out = std::move(outbox.front());
				outbox.pop_front();
				c = conn;
			}
			c->idle = 30;
			if (!c->write_all(out.data(), out.size())) {
				std::lock_guard<std::mutex> lk(mu);
				open = false;
				writing = false;
				outbox.clear();
				return false;
			}
		}
	}
	void ended() {
		std::lock_guard<std::mutex> lk(mu);
		open = false;
		conn = nullptr;
	}
};
using WsP = std::shared_ptr<WsSession>;

static std::string closePayload(int code, const std::string &reason) {
	std::string p;
	if (code != 1005) {
		p += (char)(code >> 8);
		p += (char)(code & 255);
		p += reason.substr(0, 123);
	}
	return p;
}
// the message loop shared by both sides. `deliver(op, data)` gets text and binary messages; false stops the loop.
template <class F> static void wsLoop(WsSession &s, WsReader &rd, size_t maxMsg, F deliver) {
	std::string msg;
	int msgOp = 0;
	for (;;) {
		Frame f;
		s.conn->idle = -1;
		int r = rd.frame(f, !s.client, maxMsg);
		if (r != 0) {
			if (r == 2 || r == 3) {
				s.closeCode = r == 3 ? 1009 : 1002;
				s.send(CLOSE, closePayload(s.closeCode, r == 3 ? "message too big" : "protocol error"));
			} else
				s.closeCode = 1006;
			return;
		}
		if (f.op == PING) {
			s.send(PONG, f.data);
			continue;
		}
		if (f.op == PONG)
			continue;
		if (f.op == CLOSE) {
			s.closeCode = f.data.size() >= 2 ? (((unsigned char)f.data[0] << 8) | (unsigned char)f.data[1]) : 1005;
			s.closeReason = f.data.size() > 2 ? f.data.substr(2) : "";
			s.send(CLOSE, f.data.substr(0, std::min<size_t>(f.data.size(), 125)));
			return;
		}
		if (f.op == TEXT || f.op == BIN) {
			if (msgOp) {
				s.send(CLOSE, closePayload(1002, "protocol error"));
				s.closeCode = 1002;
				return;
			}
			msgOp = f.op;
			msg = std::move(f.data);
		} else if (f.op == CONT) {
			if (!msgOp) {
				s.send(CLOSE, closePayload(1002, "protocol error"));
				s.closeCode = 1002;
				return;
			}
			msg += f.data;
			if (msg.size() > maxMsg) {
				s.send(CLOSE, closePayload(1009, "message too big"));
				s.closeCode = 1009;
				return;
			}
		} else {
			s.send(CLOSE, closePayload(1002, "protocol error"));
			s.closeCode = 1002;
			return;
		}
		if (f.fin && (f.op == TEXT || f.op == BIN || f.op == CONT)) {
			if (msgOp == TEXT && !utf8ok(msg)) {
				s.send(CLOSE, closePayload(1007, "invalid text"));
				s.closeCode = 1007;
				return;
			}
			int op = msgOp;
			msgOp = 0;
			if (!deliver(op, std::move(msg)))
				return;
			msg.clear();
		}
	}
}

// ---- server side
void wsCloseAll(ServerState &s) {
	std::vector<WsP> all;
	{
		std::lock_guard<std::mutex> lk(s.mu);
		all = s.ws;
	}
	for (auto &w : all)
		w->send(CLOSE, closePayload(1001, "going away"));
}
static Value wsConnValue(const WsP &w);
bool wsUpgrade(const ServerP &sp, net::Conn &c, ReqData &rq, const Route &r, std::string &leftover) {
	ServerState &s = *sp;
	std::string key = rq.headers.get("sec-websocket-key");
	std::string up = lowerStr(rq.headers.get("upgrade")), cn = lowerStr(rq.headers.get("connection"));
	auto reject = [&](int code, const std::string &why) {
		std::string b = why.empty() ? reasonOf(code) : why;
		std::string h = "HTTP/1.1 " + std::to_string(code) + " " + reasonOf(code) + "\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(b.size()) + "\r\nConnection: close\r\n\r\n" + b;
		c.write_all(h.data(), h.size());
		return true;
	};
	if (up != "websocket" || cn.find("upgrade") == std::string::npos || key.empty() || rq.headers.get("sec-websocket-version") != "13")
		return reject(426, "a WebSocket upgrade was expected");
	std::string accept = base64(sha1(key + GUID));
	std::string h = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n";
	std::string proto = rq.headers.get("sec-websocket-protocol");
	if (!proto.empty()) // the first protocol the client offered
		h += "Sec-WebSocket-Protocol: " + proto.substr(0, proto.find(',')) + "\r\n";
	h += "\r\n";
	if (!c.write_all(h.data(), h.size()))
		return true;
	auto w = std::make_shared<WsSession>();
	w->conn = &c;
	WsReader rd{c, leftover, 0};
	GVal fn, ev;
	{
		ConcBridgeGuard g;
		w->request = keep(requestValue(rq));
		w->self = keep(wsConnValue(w));
		fn.v = r.fn->v;
	}
	{
		std::lock_guard<std::mutex> lk(s.mu);
		s.ws.push_back(w);
	}
	auto call = [&](int op, const std::string *data) {
		try {
			GVal d, conn, ret;
			{
				ConcBridgeGuard g;
				conn.v = w->self->v;
				d.v = data ? (op == BIN ? bytesOrStr(*data) : Value::String(*data)) : Value::None();
			}
			static const int map[] = {0, 1, 2};
			(void)map;
			int ev = op == -1 ? 0 : op == TEXT ? 1 : op == BIN ? 2 : 3;
			ret.v = callY(fn.v, {conn.v, Value::Int(ev), d.v});
			return true;
		} catch (const LangError &e) {
			if (e.type == "CancelledError")
				throw;
			fprintf(stderr, "[Http] a WebSocket handler failed: %s: %s\n", e.type.c_str(), e.message.c_str());
			return false;
		}
	};
	try {
		c.idle = -1;
		if (call(-1, nullptr))
			wsLoop(*w, rd, s.maxWsMessage, [&](int op, std::string &&data) { return call(op, &data) || true; });
	} catch (...) {
		w->ended();
		{
			std::lock_guard<std::mutex> lk(s.mu);
			s.ws.erase(std::remove(s.ws.begin(), s.ws.end(), w), s.ws.end());
		}
		throw;
	}
	{ // the handler learns that the connection closed
		w->open = false;
		GVal conn;
		{
			ConcBridgeGuard g;
			conn.v = w->self->v;
		}
		try {
			callY(fn.v, {conn.v, Value::Int(3), Value::Int(w->closeCode)});
		} catch (const LangError &e) {
			if (e.type == "CancelledError")
				throw;
		}
	}
	w->ended();
	{
		std::lock_guard<std::mutex> lk(s.mu);
		s.ws.erase(std::remove(s.ws.begin(), s.ws.end(), w), s.ws.end());
	}
	ConcBridgeGuard g;
	w->self.reset(); // the cycle object <-> session ends here
	return true;
}

// ---- the y-- classes
static Value wsConnValue(const WsP &w) {
	Value v = wsConnClass->make(new WsP(w));
	static_cast<InstanceObject *>(v.ref.get())->fields["request"] = w->request ? w->request->v : Value::None();
	return v;
}
struct ClientWs {
	WsP s;
	std::unique_ptr<net::Conn> conn;
	std::unique_ptr<WsReader> rd;
	std::string url, protocol, error;
	std::vector<std::pair<std::string, std::string>> headers;
	bool verify = true, connected = false;
	std::string caPem, caFile;
	double timeout = 30;
	std::string wantProtocol;
	size_t maxMsg = 16u << 20;
};
void registerWebSocket(Module &m, Class &serverClass) {
	Class &C = m.cls("WebSocketConnection", "One WebSocket connection of a server (the first argument of a websocket handler). send and disconnect may be called from any task; messages are sent in order. Field request: the Request of the upgrade.");
	wsConnClass = &C;
	C.property("request", "any", "The Request of the upgrade.", true);
	C.resource([](void *p) { delete static_cast<WsP *>(p); });
	auto ws = [](Args &a) { return *a.handle<WsP>(); };
	C.method("send", {{"text", "str"}}, "bool", "Send a text message. False when the connection is closed.", [ws](Args &a) {
		if (!utf8ok(a.s(0)))
			throw ValueError("Http.WebSocketConnection.send: a text message must be valid UTF-8 (use send_bytes)", a.line, a.col);
		WsP w = ws(a);
		ConcBridgeGuard none; // nothing to do: the guard only keeps the nesting right
		return Value::Bool(w->send(TEXT, a.s(0)));
	});
	C.method("send_bytes", {{"data", "bytes | list[int] | str"}}, "bool", "Send a binary message.", [ws](Args &a) { return Value::Bool(ws(a)->send(BIN, dataOf(a.v(0), "Http.WebSocketConnection.send_bytes", a.line, a.col))); });
	C.method("ping", {{"data?", "str"}}, "bool", "Send a ping.", [ws](Args &a) { return Value::Bool(ws(a)->send(PING, a.has(0) ? a.s(0).substr(0, 125) : "")); });
	C.method("disconnect", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection with a close code (default 1000) and a reason.", [ws](Args &a) {
		ws(a)->send(CLOSE, closePayload(a.has(0) ? (int)a.i(0) : 1000, a.has(1) ? a.s(1) : ""));
		return Value::None();
	});
	C.method("is_open", {}, "bool", "True while the connection is open.", [ws](Args &a) { return Value::Bool(ws(a)->open); });

	serverClass.method("websocket", {{"pattern", "str"}, {"handler", "function"}}, "None", "Accept WebSocket upgrades on a path. handler(connection, event, data) is called in the connection's task: event is an Http.WebSocketEvent (OPEN with data None, TEXT with a str, BINARY with bytes, CLOSE with the close code); the handler may block (it only holds up this connection).", [](Args &a) {
		ServerP s = *a.handle<ServerP>();
		if (s->running)
			throw ValueError("Http.Server: routes are added before the server starts", a.line, a.col);
		addRoute(*s, "GET", a.s(0), a.v(1), true, a.line, a.col);
		return Value::None();
	});
	serverClass.method("connections", {}, "list[WebSocketConnection]", "The open WebSocket connections of this server.", [](Args &a) {
		ServerP s = *a.handle<ServerP>();
		std::vector<Value> out;
		std::lock_guard<std::mutex> lk(s->mu);
		for (auto &w : s->ws)
			if (w->self && w->open)
				out.push_back(w->self->v);
		return Value::List(out);
	});

	// ---- the client
	Class &M = m.cls("WebSocketMessage", "A message a WebSocketClient read: type (an Http.WebSocketEvent: TEXT or BINARY) and data (a str or bytes).");
	wsMessageClass = &M;
	Class &W = m.cls("WebSocketClient", "A WebSocket client: Http.WebSocketClient(\"ws://host/path\"); connect(), send(...), read(). \"wss://\" is TLS with the certificate checked unless set_verify(false).");
	W.resource([](void *p) { delete static_cast<std::shared_ptr<ClientWs> *>(p); });
	W.ctor({{"url", "str"}}, "A client for a ws:// or wss:// url (not connected yet).", [](Args &a) -> void * {
		auto c = std::make_shared<ClientWs>();
		Url u;
		if (!parseUrl(a.s(0), u) || (u.scheme != "ws" && u.scheme != "wss"))
			throw ValueError("Http.WebSocketClient: '" + a.s(0) + "' is not a ws or wss url", a.line, a.col);
		c->url = a.s(0);
		return new std::shared_ptr<ClientWs>(c);
	});
	auto cw = [](Args &a) { return *a.handle<std::shared_ptr<ClientWs>>(); };
	W.method("set_headers", {{"headers", "dict"}}, "None", "Extra headers for the upgrade request.", [cw](Args &a) {
		auto c = cw(a);
		c->headers.clear();
		for (const auto &kv : pairsOf(a.v(0), "Http.WebSocketClient.set_headers", a.line, a.col)) {
			if (!validHeaderName(kv.first) || !validHeaderValue(kv.second))
				throw ValueError("Http.WebSocketClient.set_headers: bad header '" + kv.first + "'", a.line, a.col);
			c->headers.push_back(kv);
		}
		return Value::None();
	});
	W.method("set_protocol", {{"protocol", "str"}}, "None", "Offer a sub-protocol (Sec-WebSocket-Protocol).", [cw](Args &a) { cw(a)->wantProtocol = a.s(0); return Value::None(); });
	W.method("set_verify", {{"on", "bool"}}, "None", "Check the server's certificate (wss only; default true).", [cw](Args &a) { cw(a)->verify = a.b(0); return Value::None(); });
	W.method("set_ca_pem", {{"pem", "str"}}, "None", "Trust this certificate authority (PEM text).", [cw](Args &a) { cw(a)->caPem = a.s(0); return Value::None(); });
	W.method("set_timeout", {{"seconds", "float"}}, "None", "Seconds a connect or a read may wait (default 30; negative: for ever).", [cw](Args &a) { cw(a)->timeout = a.f(0); return Value::None(); });
	W.method("connect", {}, "None", "Connect and do the upgrade. IOError when the server does not answer 101.", [cw](Args &a) {
		auto c = cw(a);
		if (c->connected)
			return Value::None();
		Url u;
		parseUrl(c->url, u);
		std::string err;
		bool to = false;
		auto conn = net::connect_tcp(u.host, u.port, c->timeout, err, to);
		if (!conn)
			throw to ? (LangError)TimeoutError("Http.WebSocketClient.connect: " + err, a.line, a.col) : (LangError)IOError("Http.WebSocketClient.connect: " + err, a.line, a.col);
		std::shared_ptr<net::TlsContext> ctx;
		if (u.scheme == "wss") {
			ctx = net::make_client_ctx(c->verify, c->caPem, c->caFile, 0, 0, "", "", err);
			if (!ctx)
				throw IOError("Http.WebSocketClient.connect: " + err, a.line, a.col);
			conn->deadline = clk::now() + std::chrono::seconds(30);
			if (!net::tls_client(*conn, *ctx, u.host, c->verify))
				throw IOError("Http.WebSocketClient.connect: TLS failed: " + conn->why, a.line, a.col);
			conn->deadline = clk::time_point::max();
		}
		unsigned char raw[16];
		static thread_local std::mt19937 rng{std::random_device{}()};
		for (auto &b : raw)
			b = (unsigned char)rng();
		std::string key = base64(std::string((char *)raw, 16));
		bool defPort = (u.scheme == "ws" && u.port == 80) || (u.scheme == "wss" && u.port == 443);
		std::string req = "GET " + u.path + " HTTP/1.1\r\nHost: " + u.host + (defPort ? "" : ":" + std::to_string(u.port)) + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n";
		if (!c->wantProtocol.empty())
			req += "Sec-WebSocket-Protocol: " + c->wantProtocol + "\r\n";
		for (const auto &kv : c->headers)
			req += kv.first + ": " + kv.second + "\r\n";
		req += "\r\n";
		conn->idle = c->timeout;
		if (!conn->write_all(req.data(), req.size()))
			throw IOError("Http.WebSocketClient.connect: cannot send the upgrade request", a.line, a.col);
		std::string head;
		while (head.find("\r\n\r\n") == std::string::npos) {
			char tmp[2048];
			long r = conn->read(tmp, sizeof tmp);
			if (r <= 0 || head.size() > 65536)
				throw IOError("Http.WebSocketClient.connect: the server closed the connection or answered badly", a.line, a.col);
			head.append(tmp, (size_t)r);
		}
		size_t end = head.find("\r\n\r\n");
		std::string rest = head.substr(end + 4);
		head.erase(end);
		if (head.compare(0, 12, "HTTP/1.1 101") != 0)
			throw IOError("Http.WebSocketClient.connect: the server answered \"" + head.substr(0, head.find("\r\n")) + "\", not 101", a.line, a.col);
		std::string lh = lowerStr(head);
		size_t ap = lh.find("sec-websocket-accept:");
		std::string accept = ap == std::string::npos ? "" : head.substr(ap + 21, head.find("\r\n", ap) - ap - 21);
		accept.erase(0, accept.find_first_not_of(" \t"));
		while (!accept.empty() && (accept.back() == ' ' || accept.back() == '\r'))
			accept.pop_back();
		if (accept != base64(sha1(key + GUID)))
			throw IOError("Http.WebSocketClient.connect: the server's Sec-WebSocket-Accept is wrong", a.line, a.col);
		size_t pp = lh.find("sec-websocket-protocol:");
		if (pp != std::string::npos) {
			c->protocol = head.substr(pp + 23, head.find("\r\n", pp) - pp - 23);
			c->protocol.erase(0, c->protocol.find_first_not_of(" \t"));
		}
		c->conn = std::move(conn);
		c->s = std::make_shared<WsSession>();
		c->s->conn = c->conn.get();
		c->s->client = true;
		c->rd.reset(new WsReader{*c->conn, rest, 0});
		c->connected = true;
		return Value::None();
	});
	auto need = [](ClientWs &c, Args &a) {
		if (!c.connected || !c.s || !c.s->open)
			throw IOError("Http.WebSocketClient: not connected (call connect() first, or the connection closed)", a.line, a.col);
	};
	W.method("send", {{"text", "str"}}, "bool", "Send a text message.", [cw, need](Args &a) {
		auto c = cw(a);
		need(*c, a);
		if (!utf8ok(a.s(0)))
			throw ValueError("Http.WebSocketClient.send: a text message must be valid UTF-8 (use send_bytes)", a.line, a.col);
		return Value::Bool(c->s->send(TEXT, a.s(0)));
	});
	W.method("send_bytes", {{"data", "bytes | list[int] | str"}}, "bool", "Send a binary message.", [cw, need](Args &a) {
		auto c = cw(a);
		need(*c, a);
		return Value::Bool(c->s->send(BIN, dataOf(a.v(0), "Http.WebSocketClient.send_bytes", a.line, a.col)));
	});
	W.method("read", {{"timeout?", "float"}}, "WebSocketMessage | None", "The next text or binary message (pings are answered inside). None once the connection closed; TimeoutError when timeout seconds pass first.", [cw, need](Args &a) -> Value {
		auto c = cw(a);
		if (!c->connected || !c->s)
			throw IOError("Http.WebSocketClient: not connected", a.line, a.col);
		if (!c->s->open)
			return Value::None();
		double t = a.has(0) ? a.f(0) : c->timeout;
		Value out = Value::None();
		bool timed = false;
		std::string data;
		int mop = 0;
		auto &s = *c->s;
		// one message: the loop stops at the first delivery
		struct Stop {};
		c->conn->timed = false;
		std::string msg;
		int msgOp = 0;
		for (;;) {
			Frame f;
			c->conn->idle = t < 0 ? -1 : t;
			c->conn->timed = false;
			int r = c->rd->frame(f, false, c->maxMsg);
			if (r != 0) {
				if (r == 1 && c->conn->timed)
					timed = true;
				else
					s.open = false;
				break;
			}
			if (f.op == PING) {
				s.send(PONG, f.data);
				continue;
			}
			if (f.op == PONG)
				continue;
			if (f.op == CLOSE) {
				s.send(CLOSE, f.data.substr(0, std::min<size_t>(f.data.size(), 125)));
				s.open = false;
				break;
			}
			if (f.op == TEXT || f.op == BIN) {
				msgOp = f.op;
				msg = std::move(f.data);
			} else if (f.op == CONT && msgOp)
				msg += f.data;
			else {
				s.open = false;
				break;
			}
			if (f.fin) {
				mop = msgOp;
				data = std::move(msg);
				break;
			}
		}
		if (timed)
			throw TimeoutError("Http.WebSocketClient.read: no message within " + secondsText(t) + " s", a.line, a.col);
		if (!mop)
			return Value::None();
		Value v = wsMessageClass->make(nullptr);
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["type"] = Value::Int(mop == TEXT ? 1 : 2);
		f["data"] = mop == TEXT ? Value::String(data) : bytesOrStr(data);
		(void)out;
		(void)need;
		return v;
	});
	W.method("disconnect", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection (code default 1000).", [cw](Args &a) {
		auto c = cw(a);
		if (c->connected && c->s && c->s->open) {
			c->s->send(CLOSE, closePayload(a.has(0) ? (int)a.i(0) : 1000, a.has(1) ? a.s(1) : ""));
			c->s->open = false;
		}
		c->conn.reset();
		c->connected = false;
		return Value::None();
	});
	W.method("is_open", {}, "bool", "True while connected.", [cw](Args &a) { auto c = cw(a); return Value::Bool(c->connected && c->s && c->s->open); });
	W.method("protocol", {}, "str", "The sub-protocol the server chose (\"\" for none).", [cw](Args &a) { return Value::String(cw(a)->protocol); });
}
