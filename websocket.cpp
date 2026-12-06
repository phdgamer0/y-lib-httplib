// WebSocket: server routes and a client.
// A server connection lives on a worker thread that waits for messages. Each message is handed to the program's
// thread as an event; the program answers with conn.send(), which the library allows from another thread.
#include "state.hpp"
using namespace ymmlib;
namespace ws = httplib::ws;

Class *wsConnClass = nullptr;

struct WsConn {
	std::mutex mu;
	ws::WebSocket *ws = nullptr; // valid only while the worker's handler runs; guarded by mu
};
using ConnP = std::shared_ptr<WsConn>;

static ws::CloseStatus closeCode(Args &a, size_t i, const std::string &fn) {
	long long c = a.has(i) ? a.i(i) : 1000;
	if (c < 1000 || c > 4999)
		throw ValueError(fn + ": the close code must be from 1000 to 4999, got " + std::to_string(c), a.line, a.col);
	return static_cast<ws::CloseStatus>(c);
}
// call the y-- handler of a connection for one event; an error is printed and the connection goes on
static void fire(const ServerP &s, size_t idx, const ConnP &c, const char *event, const Value &data) {
	auto it = s->conns.find(c.get());
	if (it == s->conns.end())
		return;
	try {
		(*callFn)(s->handlers[idx], {it->second, Value::String(event), data}, 0, 0);
	} catch (const LangError &e) {
		fprintf(stderr, "[Http] the WebSocket handler failed on \"%s\": %s: %s\n", event, e.type.c_str(), e.message.c_str());
	}
}

struct WsClient {
	std::unique_ptr<ws::WebSocketClient> cli;
	std::string url;
	double timeout;
};

void registerWebSocket(Module &m, Class &S) {
	Class &C = m.cls("WebSocketConnection", "One client connected to a WebSocket route of a Server. Field: request (the ServerRequest that opened it). Given to the route's handler.");
	wsConnClass = &C;
	C.resource([](void *p) { delete static_cast<ConnP *>(p); });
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
	C.method("sendBytes", {{"data", "list[int]"}}, "None", "Send a binary message to this client.", [sendOn](Args &a) { return sendOn(a, "Http.WebSocketConnection.sendBytes", true); });
	C.method("end", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection from the server's side (code default 1000, normal). The handler then gets the \"close\" event.", [](Args &a) {
		ConnP c = *a.handle<ConnP>();
		ws::CloseStatus code = closeCode(a, 0, "Http.WebSocketConnection.end");
		std::lock_guard<std::mutex> lk(c->mu);
		if (c->ws)
			c->ws->close(code, a.has(1) ? a.s(1) : "");
		return Value::None();
	});
	C.method("isOpen", {}, "bool", "True while the client is connected.", [](Args &a) {
		ConnP c = *a.handle<ConnP>();
		std::lock_guard<std::mutex> lk(c->mu);
		return Value::Bool(c->ws && c->ws->is_open());
	});

	Class *cp = &C;
	S.method("WebSocket", {{"pattern", "str"}, {"handler", "function"}, {"protocols?", "list[str]"}}, "None", "Accept WebSocket connections on a path. handler(connection, event, data) runs on the program's thread: event is \"open\" (data \"\"), \"text\" (data is a str), \"binary\" (data is a list[int]) or \"close\" (data \"\"). protocols are the sub-protocols the server accepts; the first one the client also offers is chosen.", [cp](Args &a) {
		ServerP s = *a.handle<ServerP>();
		size_t idx = s->handlers.size();
		s->handlers.push_back(a.v(1));
		std::vector<std::string> accepted;
		if (a.has(2))
			for (const auto &e : static_cast<ListObject *>(a.v(2).ref.get())->elements)
				accepted.push_back(e.asString());
		auto h = [s, idx, cp](const httplib::Request &req, ws::WebSocket &sock) { // on a worker thread, for the life of the connection
			auto c = std::make_shared<WsConn>();
			c->ws = &sock;
			auto copy = std::make_shared<httplib::Request>(req);
			PeerInfo peer = peerOf(req);
			bool ok = false, alive = onProgram<bool>([s, idx, c, copy, peer, cp] {
				Value v = cp->make(new ConnP(c));
				static_cast<InstanceObject *>(v.ref.get())->fields["request"] = requestValue(*copy, peer);
				s->conns[c.get()] = v;
				fire(s, idx, c, "open", Value::String(""));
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
					fire(s, idx, c, text ? "text" : "binary", text ? Value::String(data) : bytesValue(data));
					return true;
				}, ok);
			}
			{
				std::lock_guard<std::mutex> lk(c->mu);
				c->ws = nullptr; // the socket object dies when this function returns
			}
			onProgram<bool>([s, idx, c] {
				fire(s, idx, c, "close", Value::String(""));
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
	S.method("webSocketPing", {{"seconds", "int"}}, "None", "How often the server pings its WebSocket clients to keep the connections alive (0: never).", [](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Server.webSocketPing: seconds must not be negative", a.line, a.col);
		(*a.handle<ServerP>())->svr->set_websocket_ping_interval((time_t)a.i(0));
		return Value::None();
	});
	S.method("connections", {}, "list[WebSocketConnection]", "The WebSocket connections that are open now, for sending one message to all of them.", [](Args &a) {
		std::vector<Value> out;
		for (const auto &kv : (*a.handle<ServerP>())->conns)
			out.push_back(kv.second);
		return Value::List(out);
	});

	Class &W = m.cls("WebSocketClient", "A WebSocket connection to a server. Made by Http.WebSocket.");
	W.resource([](void *p) {
		auto *w = static_cast<WsClient *>(p);
		if (w->cli->is_open())
			w->cli->close();
		delete w;
	});
	Class *wp = &W;
	m.fn("WebSocket", {{"url", "str"}, {"options?", "dict"}}, "WebSocketClient", "Connect to a WebSocket server (\"ws://host/path\" or \"wss://host/path\"). options: \"headers\" (dict; \"Sec-WebSocket-Protocol\" asks for sub-protocols), \"timeout\" (seconds read() waits, default 300), \"ping\" (seconds between pings), \"verify\" (default true), \"caFile\", \"caPem\". With verify on, connect by host name: the underlying library does not match a certificate against an IP address here.", [wp](Args &a) {
		const std::string fn = "Http.WebSocket";
		std::string url = a.s(0);
		if (url.compare(0, 5, "ws://") != 0 && url.compare(0, 6, "wss://") != 0)
			throw ValueError(fn + ": the url must start with ws:// or wss://, got '" + url + "'", a.line, a.col);
		httplib::Headers headers;
		double timeout = 300;
		long long ping = -1;
		bool verify = true;
		std::string caFile, caPem;
		if (a.has(1))
			for (const auto &kv : static_cast<DictObject *>(a.v(1).ref.get())->items) {
				std::string k = kv.first.type == ValueType::STRING ? kv.first.asString() : "";
				const Value &x = kv.second;
				if (k == "headers" && x.type == ValueType::DICT) {
					for (const auto &h : static_cast<DictObject *>(x.ref.get())->items)
						headers.emplace(h.first.asString(), h.second.asString());
				} else if (k == "timeout" && (x.type == ValueType::INT || x.type == ValueType::FLOAT) && (x.type == ValueType::INT ? (double)x.asInt() : x.asFloat()) > 0)
					timeout = x.type == ValueType::INT ? (double)x.asInt() : x.asFloat();
				else if (k == "ping" && x.type == ValueType::INT && x.asInt() >= 0)
					ping = x.asInt();
				else if (k == "verify" && x.type == ValueType::BOOL)
					verify = x.asBool();
				else if (k == "caFile" && x.type == ValueType::STRING)
					caFile = x.asString();
				else if (k == "caPem" && x.type == ValueType::STRING)
					caPem = x.asString();
				else
					throw ValueError(fn + ": bad option \"" + k + "\" (use \"headers\": dict, \"timeout\": seconds > 0, \"ping\": int seconds, \"verify\": bool, \"caFile\": str, \"caPem\": str)", a.line, a.col);
			}
		std::unique_ptr<WsClient> w(new WsClient{std::unique_ptr<ws::WebSocketClient>(new ws::WebSocketClient(url, headers)), url, timeout});
		if (!w->cli->is_valid())
			throw ValueError(fn + ": bad url '" + url + "'", a.line, a.col);
		time_t sec = (time_t)timeout;
		w->cli->set_read_timeout(sec, (time_t)((timeout - (double)sec) * 1e6));
		if (ping >= 0)
			w->cli->set_websocket_ping_interval((time_t)ping);
		w->cli->enable_server_certificate_verification(verify);
		if (!caFile.empty())
			w->cli->set_ca_cert_path(caFile);
		if (!caPem.empty()) {
			X509_STORE *store = storeFromPem(caPem);
			if (!store)
				throw ValueError(fn + ": \"caPem\" holds no certificate in PEM form", a.line, a.col);
			w->cli->set_ca_cert_store(store);
		}
		ws::WebSocketClient *cli = w->cli.get();
		if (!blocking([cli] { return cli->connect(); }))
			throw IOError(fn + ": cannot connect to " + url + " (no server, a refused handshake, or a certificate that was not accepted)", a.line, a.col);
		return wp->make(w.release());
	});
	auto sendTo = [](Args &a, const std::string &fn, bool binary) {
		auto *w = a.handle<WsClient>();
		std::string d = binary ? bytesOf(a.v(0), fn, a.line, a.col) : a.s(0);
		if (!w->cli->is_open() || !(binary ? w->cli->send(d.data(), d.size()) : w->cli->send(d)))
			throw IOError(fn + ": the connection is closed", a.line, a.col);
		return Value::None();
	};
	W.method("send", {{"text", "str"}}, "None", "Send a text message.", [sendTo](Args &a) { return sendTo(a, "Http.WebSocketClient.send", false); });
	W.method("sendBytes", {{"data", "list[int]"}}, "None", "Send a binary message.", [sendTo](Args &a) { return sendTo(a, "Http.WebSocketClient.sendBytes", true); });
	W.method("read", {}, "dict", "Wait for the next message: {\"type\": \"text\", \"data\": str} or {\"type\": \"binary\", \"data\": list[int]}. None when the connection has closed. Raises TimeoutError when nothing arrives within the \"timeout\" option.", [](Args &a) {
		auto *w = a.handle<WsClient>();
		ws::WebSocketClient *cli = w->cli.get();
		std::string msg;
		ws::ReadResult r = blocking([cli, &msg] { return cli->read(msg); });
		if (r == ws::Fail) {
			if (cli->is_open())
				throw TimeoutError("Http.WebSocketClient.read: nothing arrived from " + w->url + " within " + std::to_string(w->timeout) + " s", a.line, a.col);
			return Value::None();
		}
		return dictOf({{"type", Value::String(r == ws::Text ? "text" : "binary")}, {"data", r == ws::Text ? Value::String(msg) : bytesValue(msg)}});
	});
	W.method("end", {{"code?", "int"}, {"reason?", "str"}}, "None", "Close the connection (code default 1000, normal).", [](Args &a) {
		auto *w = a.handle<WsClient>();
		ws::CloseStatus code = closeCode(a, 0, "Http.WebSocketClient.end");
		if (w->cli->is_open())
			w->cli->close(code, a.has(1) ? a.s(1) : "");
		return Value::None();
	});
	W.method("isOpen", {}, "bool", "True while the connection is open.", [](Args &a) { return Value::Bool(a.handle<WsClient>()->cli->is_open()); });
	W.method("protocol", {}, "str", "The sub-protocol the server chose, or \"\".", [](Args &a) { return Value::String(a.handle<WsClient>()->cli->subprotocol()); });
}
