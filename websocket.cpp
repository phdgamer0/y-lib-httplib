// WebSocket: server routes and a client.
// A server connection lives on a worker thread that waits for messages. Each message is handed to the program's
// thread as an event; the program answers with conn.send(), which the library allows from another thread.
#include "state.hpp"
using namespace ymmlib;
namespace ws = httplib::ws;

Class *wsConnClass = nullptr;
static Class *messageClass = nullptr;

// The library keeps a connection's stream in a private reference member, and a worker that waits for a message
// wakes only when data arrives or the socket ends. To end it at once the socket has to be shut down. The reference
// is the first member of WebSocket, which has no virtual functions, so it sits at offset 0 (checked below);
// this is tied to the bundled httplib.h: look again when it is replaced.
static_assert(!std::is_polymorphic<ws::WebSocket>::value, "WebSocket got virtual functions: streamOf must change");
static httplib::Stream &streamOf(ws::WebSocket &w) { return **reinterpret_cast<httplib::Stream **>(&w); }
void closeAllWebSockets(ServerState &s) {
	std::lock_guard<std::mutex> lk(s.wsMu);
	for (auto &c : s.wsOpen) {
		std::lock_guard<std::mutex> lc(c->mu);
		if (c->ws && c->ws->is_open()) {
			auto fd = streamOf(*c->ws).socket();
#ifdef _WIN32
			shutdown(fd, SD_BOTH);
#else
			shutdown(fd, SHUT_RDWR);
#endif
		}
	}
}
using ConnP = std::shared_ptr<WsConn>;

static ws::CloseStatus closeCode(Args &a, size_t i, const std::string &fn) {
	long long c = a.has(i) ? a.i(i) : 1000;
	if (c < 1000 || c > 4999)
		throw ValueError(fn + ": the close code must be from 1000 to 4999, got " + std::to_string(c), a.line, a.col);
	return static_cast<ws::CloseStatus>(c);
}
// call the y-- handler of a connection for one event; an error is printed and the connection goes on
static void fire(const ServerP &s, size_t idx, const ConnP &c, long long event, const Value &data) {
	auto it = s->conns.find(c.get());
	if (it == s->conns.end())
		return;
	try {
		(*callFn)(s->fns[idx], {it->second, Value::Int(event), data}, 0, 0);
	} catch (const LangError &e) {
		fprintf(stderr, "[Http] the WebSocket handler failed on event %lld: %s: %s\n", event, e.type.c_str(), e.message.c_str());
	}
}

struct WsClient {
	std::unique_ptr<ws::WebSocketClient> cli;
	std::string url, caFile, caPem;
	httplib::Headers headers;
	double readT = 300, writeT = 30;
	long long ping = -1;
	bool verify = true;
};

void registerWebSocket(Module &m, Class &S) {
	Class &C = m.cls("WebSocketConnection", "One client connected to a WebSocket route of a Server. Field: request (the Request that opened it). Given to the route's handler. close() disconnects it too.");
	wsConnClass = &C;
	C.resource([](void *p) {
		ConnP *c = static_cast<ConnP *>(p);
		{
			std::lock_guard<std::mutex> lk((*c)->mu);
			if ((*c)->ws && (*c)->ws->is_open())
				(*c)->ws->close(ws::CloseStatus::Normal, "");
		}
		delete c;
	});
	auto sendOn = [](Args &a, const std::string &fn, bool binary) {
		ConnP c = *a.handle<ConnP>();
		std::string d = binary ? bytesOf(a.v(0), fn, a.line, a.col) : a.s(0);
		std::lock_guard<std::mutex> lk(c->mu);
		if (!c->ws || !c->ws->is_open())
			throw IOError(fn + ": the connection is closed", a.line, a.col);
		if (!(binary ? c->ws->send(d.data(), d.size()) : c->ws->send(d)))
			throw IOError(fn + ": the message could not be sent", a.line, a.col);
		return Value::None();
	};
	C.method("send", {{"text", "str"}}, "None", "Send a text message to this client.", [sendOn](Args &a) { return sendOn(a, "Http.WebSocketConnection.send", false); });
	C.method("send_bytes", {{"data", "list[int]"}}, "None", "Send a binary message to this client.", [sendOn](Args &a) { return sendOn(a, "Http.WebSocketConnection.send_bytes", true); });
	C.method("disconnect", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection from the server's side (code default CloseCode.NORMAL); returns at once. The handler then gets the CLOSE event.", [](Args &a) {
		ConnP c = *a.handle<ConnP>();
		ws::CloseStatus code = closeCode(a, 0, "Http.WebSocketConnection.disconnect");
		std::string reason = a.has(1) ? a.s(1) : "";
		// the library waits up to 5 s for the client's answer to a close: not on the program's thread
		std::thread([c, code, reason] {
			std::lock_guard<std::mutex> lk(c->mu);
			if (c->ws)
				c->ws->close(code, reason);
		}).detach();
		return Value::None();
	});
	C.method("is_open", {}, "bool", "True while the client is connected.", [](Args &a) {
		ConnP c = *a.handle<ConnP>();
		std::lock_guard<std::mutex> lk(c->mu);
		return Value::Bool(c->ws && c->ws->is_open());
	});

	Class *cp = &C;
	S.method("websocket", {{"pattern", "str"}, {"handler", "function"}, {"protocols?", "list[str]"}}, "None", "Accept WebSocket connections on a path. handler(connection, event, data) runs on the program's thread: event is a WebSocketEvent: OPEN (data None), TEXT (data is a str), BINARY (data is a list[int]) or CLOSE (data None). protocols are the sub-protocols the server accepts; the first one the client also offers is chosen.", [cp](Args &a) {
		ServerP s = *a.handle<ServerP>();
		s->fns.push_back(a.v(1));
		size_t idx = s->fns.size() - 1;
		std::vector<std::string> accepted;
		if (a.has(2))
			accepted = strsOf(a.v(2));
		auto h = [s, idx, cp](const httplib::Request &req, ws::WebSocket &sock) { // on a worker thread, for the life of the connection
			auto c = std::make_shared<WsConn>();
			c->ws = &sock;
			{
				std::lock_guard<std::mutex> lk(s->wsMu);
				s->wsOpen.push_back(c);
			}
			auto copy = std::make_shared<httplib::Request>(req);
			PeerInfo peer = peerOf(req);
			bool ok = false, alive = onProgram<bool>([s, idx, c, copy, peer, cp] {
				Value v = cp->make(new ConnP(c));
				static_cast<InstanceObject *>(v.ref.get())->fields["request"] = requestValue(*copy, peer);
				s->conns[c.get()] = v;
				fire(s, idx, c, 0, Value::None());
				return true;
			}, ok);
			std::string msg;
			while (alive) {
				ws::ReadResult r = sock.read(msg);
				if (r == ws::Fail)
					break;
				bool text = r == ws::Text;
				std::string data = msg;
				alive = onProgram<bool>([s, idx, c, text, data] {
					fire(s, idx, c, text ? 1 : 2, text ? Value::String(data) : bytesValue(data));
					return true;
				}, ok);
			}
			{
				std::lock_guard<std::mutex> lk(c->mu);
				c->ws = nullptr; // the socket object dies when this function returns
			}
			{
				std::lock_guard<std::mutex> lk(s->wsMu);
				s->wsOpen.erase(std::remove(s->wsOpen.begin(), s->wsOpen.end(), c), s->wsOpen.end());
			}
			onProgram<bool>([s, idx, c] {
				fire(s, idx, c, 3, Value::None());
				s->conns.erase(c.get());
				return true;
			}, ok);
		};
		if (accepted.empty())
			s->svr->WebSocket(a.s(0), h);
		else
			s->svr->WebSocket(a.s(0), h, [accepted](const std::vector<std::string> &offered) {
				for (const auto &want : accepted)
					if (std::find(offered.begin(), offered.end(), want) != offered.end())
						return want;
				return std::string();
			});
		return Value::None();
	});
	S.method("set_websocket_ping", {{"seconds", "int"}}, "None", "How often the server pings its WebSocket clients to keep the connections alive (0: never).", [](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Server.set_websocket_ping: seconds must not be negative", a.line, a.col);
		(*a.handle<ServerP>())->svr->set_websocket_ping_interval((time_t)a.i(0));
		return Value::None();
	});
	S.method("connections", {}, "list[WebSocketConnection]", "The WebSocket connections that are open now, for sending one message to all of them.", [](Args &a) {
		std::vector<Value> out;
		for (const auto &kv : (*a.handle<ServerP>())->conns)
			out.push_back(kv.second);
		return Value::List(out);
	});

	Class &M = m.cls("WebSocketMessage", "A message read from a WebSocket: the fields type (WebSocketEvent.TEXT or BINARY) and data (a str, or a list[int]).");
	messageClass = &M;
	Class &W = m.cls("WebSocketClient", "A WebSocket connection to a server: WebSocketClient(\"ws://host/path\"), settings, then connect(). It is closed when the last reference dies, or with close().");
	W.resource([](void *p) {
		auto *w = static_cast<WsClient *>(p);
		ws::WebSocketClient *raw = w->cli.release();
		delete w;
		// closing talks to the server, which may need the program's thread to answer: serve it meanwhile
		blocking([raw] {
			if (raw && raw->is_open())
				raw->close();
			delete raw;
			return 0;
		});
	});
	W.ctor({{"url", "str"}}, "url is \"ws://host:port/path\" or \"wss://host:port/path\". Nothing is sent until connect().", [](Args &a) -> void * {
		std::string url = a.s(0);
		if (url.compare(0, 5, "ws://") != 0 && url.compare(0, 6, "wss://") != 0)
			throw ValueError("Http.WebSocketClient: the url must start with ws:// or wss://, got '" + url + "'", a.line, a.col);
		std::unique_ptr<WsClient> w(new WsClient);
		w->url = url;
		ws::WebSocketClient probe(url);
		if (!probe.is_valid())
			throw ValueError("Http.WebSocketClient: bad url '" + url + "'", a.line, a.col);
		return w.release();
	});
	W.method("set_headers", {{"headers", "dict"}}, "None", "Headers of the handshake; \"Sec-WebSocket-Protocol\" asks for sub-protocols. Before connect().", [](Args &a) {
		auto *w = a.handle<WsClient>();
		w->headers.clear();
		for (const auto &kv : pairsOf(a.v(0), "Http.WebSocketClient.set_headers", a.line, a.col))
			w->headers.emplace(kv.first, kv.second);
		return Value::None();
	});
	W.method("set_read_timeout", {{"seconds", "float"}}, "None", "How long read() waits for a message (default 300). Before connect().", [](Args &a) {
		if (a.f(0) <= 0)
			throw ValueError("Http.WebSocketClient.set_read_timeout: the seconds must be greater than 0", a.line, a.col);
		a.handle<WsClient>()->readT = a.f(0);
		return Value::None();
	});
	W.method("set_write_timeout", {{"seconds", "float"}}, "None", "How long a send may take. Before connect().", [](Args &a) {
		if (a.f(0) <= 0)
			throw ValueError("Http.WebSocketClient.set_write_timeout: the seconds must be greater than 0", a.line, a.col);
		a.handle<WsClient>()->writeT = a.f(0);
		return Value::None();
	});
	W.method("set_ping_interval", {{"seconds", "int"}}, "None", "Seconds between pings that keep the connection alive (0: never). Before connect().", [](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.WebSocketClient.set_ping_interval: seconds must not be negative", a.line, a.col);
		a.handle<WsClient>()->ping = a.i(0);
		return Value::None();
	});
	W.method("set_verify", {{"on", "bool"}}, "None", "Check the server's certificate of a wss:// address (default true). With the check on, connect by host name: the underlying library does not match a certificate against an IP address here.", [](Args &a) {
		a.handle<WsClient>()->verify = a.b(0);
		return Value::None();
	});
	W.method("set_ca_pem", {{"pem", "str"}}, "None", "Trust the certificate authorities in this PEM text.", [](Args &a) {
		X509_STORE *st = storeFromPem(a.s(0));
		if (!st)
			throw ValueError("Http.WebSocketClient.set_ca_pem: the text holds no certificate in PEM form", a.line, a.col);
		X509_STORE_free(st);
		a.handle<WsClient>()->caPem = a.s(0);
		return Value::None();
	});
	W.method("set_ca_file", {{"file", "str"}}, "None", "Trust the authorities in a PEM file.", [](Args &a) {
		a.handle<WsClient>()->caFile = a.s(0);
		return Value::None();
	});
	W.method("connect", {}, "None", "Connect and do the handshake. Raises IOError when there is no server, the handshake is refused, or the certificate is not accepted.", [](Args &a) {
		auto *w = a.handle<WsClient>();
		const std::string fn = "Http.WebSocketClient.connect";
		if (w->cli && w->cli->is_open())
			throw ValueError(fn + ": already connected", a.line, a.col);
		w->cli.reset(new ws::WebSocketClient(w->url, w->headers));
		time_t sec = (time_t)w->readT;
		w->cli->set_read_timeout(sec, (time_t)((w->readT - (double)sec) * 1e6));
		sec = (time_t)w->writeT;
		w->cli->set_write_timeout(sec, (time_t)((w->writeT - (double)sec) * 1e6));
		if (w->ping >= 0)
			w->cli->set_websocket_ping_interval((time_t)w->ping);
		w->cli->enable_server_certificate_verification(w->verify);
		if (!w->caFile.empty())
			w->cli->set_ca_cert_path(w->caFile);
		if (!w->caPem.empty())
			w->cli->set_ca_cert_store(storeFromPem(w->caPem));
		ws::WebSocketClient *cli = w->cli.get();
		if (!blocking([cli] { return cli->connect(); }))
			throw IOError(fn + ": cannot connect to " + w->url + " (no server, a refused handshake, or a certificate that was not accepted)", a.line, a.col);
		return Value::None();
	});
	auto sendTo = [](Args &a, const std::string &fn, bool binary) {
		auto *w = a.handle<WsClient>();
		std::string d = binary ? bytesOf(a.v(0), fn, a.line, a.col) : a.s(0);
		if (!w->cli || !w->cli->is_open() || !(binary ? w->cli->send(d.data(), d.size()) : w->cli->send(d)))
			throw IOError(fn + ": the connection is closed", a.line, a.col);
		return Value::None();
	};
	W.method("send", {{"text", "str"}}, "None", "Send a text message.", [sendTo](Args &a) { return sendTo(a, "Http.WebSocketClient.send", false); });
	W.method("send_bytes", {{"data", "list[int]"}}, "None", "Send a binary message.", [sendTo](Args &a) { return sendTo(a, "Http.WebSocketClient.send_bytes", true); });
	Class *mp = &M;
	W.method("read", {}, "WebSocketMessage | None", "Wait for the next message. None when the connection has closed. Raises TimeoutError when nothing arrives within the read timeout.", [mp](Args &a) {
		auto *w = a.handle<WsClient>();
		if (!w->cli)
			throw IOError("Http.WebSocketClient.read: not connected (call connect())", a.line, a.col);
		ws::WebSocketClient *cli = w->cli.get();
		std::string msg;
		ws::ReadResult r = blocking([cli, &msg] { return cli->read(msg); });
		if (r == ws::Fail) {
			if (cli->is_open())
				throw TimeoutError("Http.WebSocketClient.read: nothing arrived from " + w->url + " within " + secondsText(w->readT) + " s", a.line, a.col);
			return Value::None();
		}
		Value v = mp->make(nullptr);
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["type"] = Value::Int(r == ws::Text ? 1 : 2);
		f["data"] = r == ws::Text ? Value::String(msg) : bytesValue(msg);
		return v;
	});
	W.method("disconnect", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection (code default CloseCode.NORMAL).", [](Args &a) {
		auto *w = a.handle<WsClient>();
		ws::CloseStatus code = closeCode(a, 0, "Http.WebSocketClient.disconnect");
		ws::WebSocketClient *cli = w->cli.get();
		std::string reason = a.has(1) ? a.s(1) : "";
		if (cli && cli->is_open())
			blocking([cli, code, reason] { cli->close(code, reason); return 0; });
		return Value::None();
	});
	W.method("is_open", {}, "bool", "True while the connection is open.", [](Args &a) { auto *w = a.handle<WsClient>(); return Value::Bool(w->cli && w->cli->is_open()); });
	W.method("protocol", {}, "str", "The sub-protocol the server chose, or \"\".", [](Args &a) { auto *w = a.handle<WsClient>(); return Value::String(w->cli ? w->cli->subprotocol() : ""); });
}
