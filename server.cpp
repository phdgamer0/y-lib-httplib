// HTTP server: routes, hooks, static files, streaming replies, HTTPS and mutual TLS.
#include "state.hpp"
#include <openssl/pem.h>
using namespace ymmlib;

Class *requestClass = nullptr;
std::unique_ptr<Caller> callFn;

ProgramQueue &programQueue() {
	static ProgramQueue q;
	return q;
}
int pumpProgram(double waitSeconds) {
	auto &q = programQueue();
	int n = 0;
	for (;;) {
		std::function<void()> task;
		{
			std::unique_lock<std::mutex> lk(q.mu);
			if (q.tasks.empty() && n == 0 && waitSeconds > 0)
				q.cv.wait_for(lk, std::chrono::duration<double>(waitSeconds));
			if (q.tasks.empty())
				return n;
			task = std::move(q.tasks.front());
			q.tasks.pop_front();
		}
		task();
		n++;
	}
}
void postProgram(std::function<void()> f) {
	auto &q = programQueue();
	{
		std::lock_guard<std::mutex> lk(q.mu);
		q.tasks.push_back(std::move(f));
	}
	q.cv.notify_all();
}

Value headersDict(const httplib::Headers &h) {
	std::unordered_map<Value, Value, ValueHash, ValueEqual> out;
	for (const auto &kv : h) {
		std::string k = kv.first;
		for (char &ch : k)
			ch = (char)tolower((unsigned char)ch);
		Value key = Value::String(k);
		auto it = out.find(key);
		out[key] = Value::String(it == out.end() ? kv.second : it->second.asString() + ", " + kv.second); // a repeated header is joined
	}
	return Value::Dict(out);
}
PeerInfo peerOf(const httplib::Request &r) {
	PeerInfo p;
	p.sni = r.sni();
	auto cert = r.peer_cert();
	if (cert) {
		p.has = true;
		p.cn = cert.subject_cn();
		p.issuer = cert.issuer_name();
		p.serial = cert.serial();
		for (const auto &s : cert.sans())
			p.names.push_back(s.value);
	}
	return p;
}
Value requestValue(const httplib::Request &r, const PeerInfo &peer) {
	Value v = requestClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	std::vector<std::pair<std::string, Value>> query, params, form, files;
	for (const auto &kv : r.params)
		query.push_back({kv.first, Value::String(kv.second)});
	for (const auto &kv : r.path_params)
		params.push_back({kv.first, Value::String(kv.second)});
	for (const auto &kv : r.form.fields)
		form.push_back({kv.first, Value::String(kv.second.content)});
	for (const auto &kv : r.form.files)
		files.push_back({kv.first, dictOf({{"filename", Value::String(kv.second.filename)}, {"type", Value::String(kv.second.content_type)}, {"content", Value::String(kv.second.content)}})});
	std::vector<Value> names;
	for (const auto &n : peer.names)
		names.push_back(Value::String(n));
	f["method"] = Value::String(r.method);
	f["path"] = Value::String(r.path);
	f["body"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	f["query"] = dictOf(query);
	f["params"] = dictOf(params);
	f["form"] = dictOf(form);
	f["files"] = dictOf(files);
	f["remote"] = Value::String(r.remote_addr);
	f["remotePort"] = Value::Int(r.remote_port);
	f["sni"] = Value::String(peer.sni);
	f["clientCert"] = peer.has ? dictOf({{"name", Value::String(peer.cn)}, {"issuer", Value::String(peer.issuer)}, {"serial", Value::String(peer.serial)}, {"names", Value::List(names)}}) : Value::None();
	return v;
}
Reply replyOf(const ServerP &s, const Value &v, const std::string &where, Reply r) {
	if (v.type == ValueType::NONE) {
		if (!r.hasBody && r.status == 200)
			r.status = 204;
		return r;
	}
	if (v.type == ValueType::STRING) {
		r.body = v.asString();
		r.hasBody = true;
		return r;
	}
	if (v.type != ValueType::DICT)
		throw TypeError(where + " must return a str, None, or a dict with \"status\", \"body\", \"type\", \"headers\", \"file\" or \"stream\"; got " + typeOf(v), 0, 0);
	for (const auto &kv : static_cast<DictObject *>(v.ref.get())->items) {
		std::string k = kv.first.type == ValueType::STRING ? kv.first.asString() : "";
		const Value &x = kv.second;
		if (k == "status" && x.type == ValueType::INT && x.asInt() >= 100 && x.asInt() <= 599)
			r.status = (int)x.asInt();
		else if (k == "body" && (x.type == ValueType::STRING || x.type == ValueType::LIST)) {
			r.body = dataOf(x, where, 0, 0);
			r.hasBody = true;
		} else if (k == "type" && x.type == ValueType::STRING)
			r.type = x.asString();
		else if (k == "file" && x.type == ValueType::STRING)
			r.file = x.asString();
		else if (k == "stream" && (x.type == ValueType::FUNCTION || x.type == ValueType::NATIVE_FUNCTION)) {
			r.stream = s->nextStream++;
			s->streams[r.stream] = x;
		} else if (k == "headers" && x.type == ValueType::DICT) {
			for (const auto &h : static_cast<DictObject *>(x.ref.get())->items) {
				if (h.first.type != ValueType::STRING || h.second.type != ValueType::STRING)
					throw TypeError(where + ": \"headers\" must be a dict from str to str", 0, 0);
				r.headers.emplace(h.first.asString(), h.second.asString());
			}
		} else
			throw ValueError(where + ": bad reply entry \"" + k + "\" (use \"status\": int 100 to 599, \"body\": str or list[int], \"type\": str, \"headers\": dict, \"file\": path, \"stream\": function)", 0, 0);
	}
	return r;
}
void applyReply(const ServerP &s, const Reply &r, httplib::Response &res) {
	res.status = r.status;
	for (const auto &kv : r.headers)
		res.set_header(kv.first, kv.second);
	if (!r.file.empty()) {
		if (r.type != Reply().type)
			res.set_file_content(r.file, r.type);
		else
			res.set_file_content(r.file);
	} else if (r.stream >= 0) {
		long long id = r.stream;
		// each piece is asked from the y-- function on the program's thread; None or "" ends the body
		res.set_chunked_content_provider(
			r.type,
			[s, id](size_t, httplib::DataSink &sink) {
				struct Piece {
					std::string data;
					bool end = true;
				};
				Piece p;
				bool ok = onProgram<Piece>([s, id] {
					Piece q;
					auto it = s->streams.find(id);
					if (it == s->streams.end())
						return q;
					try {
						Value v = (*callFn)(it->second, {}, 0, 0);
						if (v.type == ValueType::STRING || v.type == ValueType::LIST) {
							q.data = dataOf(v, "the stream function", 0, 0);
							q.end = q.data.empty();
						} else if (v.type != ValueType::NONE)
							fprintf(stderr, "[Http] a stream function must return a str, list[int] or None; got %s\n", typeOf(v).c_str());
					} catch (const LangError &e) {
						fprintf(stderr, "[Http] a stream function failed: %s: %s\n", e.type.c_str(), e.message.c_str());
					}
					return q;
				}, p);
				if (!ok || p.end) {
					sink.done();
					return true;
				}
				return sink.write(p.data.data(), p.data.size());
			},
			[s, id](bool) { postProgram([s, id] { s->streams.erase(id); }); });
	} else if (r.hasBody || r.status != 204)
		res.set_content(r.body, r.type);
}
X509_STORE *storeFromPem(const std::string &pem) {
	BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
	X509_STORE *store = X509_STORE_new();
	int n = 0;
	while (X509 *x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
		X509_STORE_add_cert(store, x);
		X509_free(x);
		n++;
	}
	BIO_free(bio);
	ERR_clear_error();
	if (n == 0) {
		X509_STORE_free(store);
		return nullptr;
	}
	return store;
}

static void stopServer(const ServerP &s) {
	if (s->serving) {
		s->serving = false;
		programQueue().sources--;
	}
	if (s->svr)
		s->svr->stop();
	// workers that wait for the program get served until the server's thread has ended, or the join would hang
	if (s->thread.joinable()) {
		std::atomic<bool> joined{false};
		std::thread j([&] {
			s->thread.join();
			joined = true;
		});
		while (!joined)
			pumpProgram(0.005);
		j.join();
	}
}
// run a hook on the program's thread from a worker. false: there is no such hook, or the program did not answer
static bool runHook(const ServerP &s, const std::string &name, const httplib::Request &req, std::function<Reply(const Value &hook, const Value &request)> body, Reply &out) {
	auto copy = std::make_shared<httplib::Request>(req);
	PeerInfo peer = peerOf(req);
	return onProgram<Reply>([s, name, copy, peer, body] {
		Reply r;
		r.handled = false;
		auto it = s->hooks.find(name);
		if (it == s->hooks.end())
			return r;
		try {
			return body(it->second, requestValue(*copy, peer));
		} catch (const LangError &e) {
			fprintf(stderr, "[Http] the %s function failed for %s %s: %s: %s\n", name.c_str(), copy->method.c_str(), copy->path.c_str(), e.type.c_str(), e.message.c_str());
			Reply f;
			f.status = 500;
			f.body = "Internal Server Error";
			f.hasBody = true;
			return f;
		}
	}, out);
}
static void startServer(Args &a, const ServerP &s, const std::string &fn) {
	if (s->thread.joinable())
		throw ValueError(fn + ": the server was already started", a.line, a.col);
	if (a.i(1) < 0 || a.i(1) > 65535)
		throw ValueError(fn + ": port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
	s->port = a.i(1) == 0 ? s->svr->bind_to_any_port(a.s(0)) : (s->svr->bind_to_port(a.s(0), (int)a.i(1)) ? (int)a.i(1) : -1);
	if (s->port <= 0)
		throw IOError(fn + ": cannot listen on " + a.s(0) + ":" + std::to_string(a.i(1)) + " (in use, or not allowed)", a.line, a.col);
	httplib::Server *svr = s->svr.get();
	s->thread = std::thread([svr] { svr->listen_after_bind(); });
	svr->wait_until_ready();
	s->serving = true;
	programQueue().sources++;
}

void registerServer(Module &m) {
	callFn.reset(new Caller(m.caller()));
	m.fn("Json", {{"text", "str"}, {"status?", "int"}}, "dict", "A handler result: JSON text with content type application/json.", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 200)}, {"body", a.v(0)}, {"type", Value::String("application/json")}});
	});
	m.fn("Html", {{"text", "str"}, {"status?", "int"}}, "dict", "A handler result: an HTML page.", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 200)}, {"body", a.v(0)}, {"type", Value::String("text/html; charset=utf-8")}});
	});
	m.fn("Redirect", {{"url", "str"}, {"status?", "int"}}, "dict", "A handler result: send the client to another url (status default 302).", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 302)}, {"body", Value::String("")}, {"headers", dictOf({{"Location", a.v(0)}})}});
	});
	m.fn("File", {{"path", "str"}, {"type?", "str"}}, "dict", "A handler result: the content of a file, sent without loading it into the program. The content type comes from the extension unless type is given.", [](Args &a) {
		std::vector<std::pair<std::string, Value>> kv{{"file", a.v(0)}};
		if (a.has(1))
			kv.push_back({"type", a.v(1)});
		return dictOf(kv);
	});
	m.fn("StreamReply", {{"next", "function"}, {"type?", "str"}}, "dict", "A handler result whose body is made piece by piece: next() is called again and again and returns a str or list[int]; None or \"\" ends the body. The pieces are sent as they are made (chunked).", [](Args &a) {
		return dictOf({{"stream", a.v(0)}, {"type", a.has(1) ? a.v(1) : Value::String("application/octet-stream")}});
	});
	m.fn("EventsReply", {{"next", "function"}}, "dict", "A handler result that is a stream of server-sent events: next() returns the text of the next event (see Event), or None to end.", [](Args &a) {
		return dictOf({{"stream", a.v(0)}, {"type", Value::String("text/event-stream")}, {"headers", dictOf({{"Cache-Control", Value::String("no-cache")}})}});
	});
	m.fn("Event", {{"data", "str"}, {"event?", "str"}, {"id?", "str"}}, "str", "The text of one server-sent event, for a function given to EventsReply.", [](Args &a) {
		std::string out, d = a.s(0);
		if (a.has(1))
			out += "event: " + a.s(1) + "\n";
		if (a.has(2))
			out += "id: " + a.s(2) + "\n";
		for (size_t start = 0;;) { // every line of the data gets its own "data:" field
			size_t nl = d.find('\n', start);
			out += "data: " + d.substr(start, nl == std::string::npos ? std::string::npos : nl - start) + "\n";
			if (nl == std::string::npos)
				break;
			start = nl + 1;
		}
		return Value::String(out + "\n");
	});

	Class &Q = m.cls("ServerRequest", "What a handler receives. Fields: method, path, body (str), headers (dict, lower-case names), query (dict of the ?a=b part), params (dict of the :name parts of the route), form and files (multipart: files maps a name to {\"filename\", \"type\", \"content\"}), remote (the client's address), remotePort, sni (the host name the TLS client asked for), clientCert (None, or {\"name\", \"issuer\", \"serial\", \"names\"} of the client's certificate).");
	requestClass = &Q;

	Class &S = m.cls("Server", "An HTTP or HTTPS server. Handlers are y-- functions that take a ServerRequest and return a str (sent as text/plain), None (204), or a dict with \"status\", \"body\", \"type\", \"headers\" (see Json, Html, Redirect, File, StreamReply, EventsReply). They run on the program's thread, one at a time, so they may use any variable.");
	S.resource([](void *p) {
		auto *sp = static_cast<ServerP *>(p);
		stopServer(*sp);
		delete sp;
	});
	S.ctor({{"certPem?", "str"}, {"keyPem?", "str"}, {"clientCaPem?", "str"}}, "A plain HTTP server; with a certificate and its private key as PEM text (see the Crypto library) an HTTPS server. With clientCaPem every client must show a certificate signed by that authority (mutual TLS).", [](Args &a) -> void * {
		auto s = std::make_shared<ServerState>();
		if (a.has(0) != a.has(1) || (a.has(2) && !a.has(0)))
			throw ArgumentError("Http.Server: give certPem and keyPem together (and clientCaPem only with them), or nothing", a.line, a.col);
		if (a.has(0)) {
			std::string cp = a.s(0), kp = a.s(1);
			BIO *cb = BIO_new_mem_buf(cp.data(), (int)cp.size()), *kb = BIO_new_mem_buf(kp.data(), (int)kp.size());
			X509 *cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
			EVP_PKEY *key = PEM_read_bio_PrivateKey(kb, nullptr, [](char *, int, int, void *) { return 0; }, nullptr);
			BIO_free(cb);
			BIO_free(kb);
			X509_STORE *clients = a.has(2) ? storeFromPem(a.s(2)) : nullptr;
			bool badCa = a.has(2) && !clients;
			if (cert && key && !badCa)
				s->svr.reset(new httplib::SSLServer(cert, key, clients));
			bool ok = cert && key && !badCa && s->svr->is_valid();
			X509_free(cert);
			EVP_PKEY_free(key);
			ERR_clear_error();
			if (!ok)
				throw ValueError(std::string("Http.Server: ") + (!cert ? "certPem is not a certificate in PEM form" : !key ? "keyPem is not an unencrypted private key in PEM form" : badCa ? "clientCaPem holds no certificate in PEM form" : "the key does not belong to the certificate"), a.line, a.col);
			s->tls = true;
		} else
			s->svr.reset(new httplib::Server);
		return new ServerP(s);
	});
	auto self = [](Args &a) { return *a.handle<ServerP>(); };

	auto route = [&S, self](const char *name, const char *verb) {
		std::string v = verb;
		S.method(name, {{"pattern", "str"}, {"handler", "function"}}, "None", std::string("Answer ") + verb + " requests whose path matches pattern. A part \":name\" matches one path segment and arrives in request.params.", [v, self](Args &a) {
			ServerP s = self(a);
			size_t idx = s->handlers.size();
			s->handlers.push_back(a.v(1));
			auto h = [s, idx](const httplib::Request &req, httplib::Response &res) { // on a worker thread: no y-- value is touched here
				auto copy = std::make_shared<httplib::Request>(req);
				PeerInfo peer = peerOf(req);
				Reply r;
				bool ok = onProgram<Reply>([s, idx, copy, peer] {
					std::string where = "the handler of " + copy->method + " " + copy->path;
					try {
						return replyOf(s, (*callFn)(s->handlers[idx], {requestValue(*copy, peer)}, 0, 0), where);
					} catch (const LangError &e) { // the program goes on; the client gets a 500
						fprintf(stderr, "[Http] %s failed: %s: %s\n", where.c_str(), e.type.c_str(), e.message.c_str());
						Reply f;
						f.status = 500;
						f.body = "Internal Server Error";
						f.hasBody = true;
						return f;
					}
				}, r);
				if (!ok) {
					res.status = 504;
					res.set_content("The program did not handle the request in 60 s (is it calling handle() or listen()?)", "text/plain; charset=utf-8");
					return;
				}
				applyReply(s, r, res);
			};
			if (v == "GET") s->svr->Get(a.s(0), h);
			else if (v == "POST") s->svr->Post(a.s(0), h);
			else if (v == "PUT") s->svr->Put(a.s(0), h);
			else if (v == "PATCH") s->svr->Patch(a.s(0), h);
			else if (v == "DELETE") s->svr->Delete(a.s(0), h);
			else s->svr->Options(a.s(0), h);
			return Value::None();
		});
	};
	route("Get", "GET");
	route("Post", "POST");
	route("Put", "PUT");
	route("Patch", "PATCH");
	route("Delete", "DELETE");
	route("Options", "OPTIONS");

	// hooks: the y-- function is stored once; the library's callback is installed the first time
	auto gate = [&S, self](const char *name, const char *doc, bool pre) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, pre, self](Args &a) {
			ServerP s = self(a);
			bool first = !s->hooks.count(n);
			s->hooks[n] = a.v(0);
			if (!first)
				return Value::None();
			auto h = [s, n](const httplib::Request &req, httplib::Response &res) {
				Reply r;
				bool ok = runHook(s, n, req, [s, n](const Value &hook, const Value &request) {
					Value v = (*callFn)(hook, {request}, 0, 0);
					Reply out;
					out.handled = v.type != ValueType::NONE; // None: go on to the route
					return out.handled ? replyOf(s, v, "the " + n + " function") : out;
				}, r);
				if (!ok || !r.handled)
					return httplib::Server::HandlerResponse::Unhandled;
				applyReply(s, r, res);
				return httplib::Server::HandlerResponse::Handled;
			};
			if (pre)
				s->svr->set_pre_routing_handler(h);
			else
				s->svr->set_pre_request_handler(h);
			return Value::None();
		});
	};
	gate("before", "Run a function for every request before a route is looked up (for login checks, CORS, redirects). It takes the ServerRequest; None lets the request go on, anything else is the reply.", true);
	gate("beforeHandler", "Like before, but it runs only when a route matched, just before its handler.", false);

	auto adjust = [&S, self](const char *name, const char *doc, int kind) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, kind, self](Args &a) {
			ServerP s = self(a);
			bool first = !s->hooks.count(n);
			s->hooks[n] = a.v(0);
			if (!first)
				return Value::None();
			auto h = [s, n, kind](const httplib::Request &req, httplib::Response &res) {
				Reply base, r;
				base.status = res.status;
				base.type = res.get_header_value("Content-Type", "text/plain; charset=utf-8");
				bool ok = runHook(s, n, req, [s, n, base](const Value &hook, const Value &request) {
					Value v = (*callFn)(hook, {request, Value::Int(base.status)}, 0, 0);
					Reply out = base;
					out.handled = v.type != ValueType::NONE;
					return out.handled ? replyOf(s, v, "the " + n + " function", out) : out;
				}, r);
				if (!ok || !r.handled)
					return;
				res.status = r.status;
				for (const auto &kv : r.headers)
					res.set_header(kv.first, kv.second);
				if (kind == 0 && r.hasBody)
					res.set_content(r.body, r.type);
			};
			if (kind == 0)
				s->svr->set_error_handler(h);
			else if (kind == 1)
				s->svr->set_post_routing_handler(h);
			else
				s->svr->set_file_request_handler(h);
			return Value::None();
		});
	};
	adjust("onError", "Run a function for every answer with status 400 or more (no route, a failed handler, a too large body). It takes the ServerRequest and the status and returns the page to send (a str or a reply dict); None keeps the plain answer.", 0);
	adjust("after", "Run a function after the handler of every request. It takes the ServerRequest and the status; a dict with \"headers\" (and \"status\") is added to the answer, None changes nothing.", 1);
	adjust("onFile", "Run a function when a file of a mounted folder is sent. It takes the ServerRequest and the status; a dict with \"headers\" is added to the answer (for example Cache-Control).", 2);

	auto logger = [&S, self](const char *name, const char *doc, bool pre) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, pre, self](Args &a) {
			ServerP s = self(a);
			bool first = !s->hooks.count(n);
			s->hooks[n] = a.v(0);
			if (!first)
				return Value::None();
			auto h = [s, n](const httplib::Request &req, const httplib::Response &res) {
				int status = res.status;
				Reply r;
				runHook(s, n, req, [status](const Value &hook, const Value &request) {
					(*callFn)(hook, {request, Value::Int(status)}, 0, 0);
					return Reply();
				}, r);
			};
			if (pre)
				s->svr->set_pre_compression_logger(h);
			else
				s->svr->set_logger(h);
			return Value::None();
		});
	};
	logger("onLog", "Run a function after every answered request, for an access log. It takes the ServerRequest and the status.", false);
	logger("onLogUncompressed", "Like onLog, but it runs before the answer is compressed.", true);
	S.method("onNetworkError", {{"handler", "function"}}, "None", "Run a function when a connection fails below HTTP (a broken read, a bad TLS handshake). It takes a str that says what failed.", [self](Args &a) {
		ServerP s = self(a);
		bool first = !s->hooks.count("onNetworkError");
		s->hooks["onNetworkError"] = a.v(0);
		if (first)
			s->svr->set_error_logger([s](const httplib::Error &err, const httplib::Request *) {
				std::string why = httplib::to_string(err);
				postProgram([s, why] {
					auto it = s->hooks.find("onNetworkError");
					if (it == s->hooks.end())
						return;
					try {
						(*callFn)(it->second, {Value::String(why)}, 0, 0);
					} catch (const LangError &e) {
						fprintf(stderr, "[Http] the onNetworkError function failed: %s: %s\n", e.type.c_str(), e.message.c_str());
					}
				});
			});
		return Value::None();
	});
	S.method("onExpectContinue", {{"handler", "function"}}, "None", "Run a function when a client asks \"Expect: 100-continue\" before it sends a large body. It takes the ServerRequest and returns the status: 100 to accept the body, or for example 417 or 413 to refuse.", [self](Args &a) {
		ServerP s = self(a);
		bool first = !s->hooks.count("onExpectContinue");
		s->hooks["onExpectContinue"] = a.v(0);
		if (first)
			s->svr->set_expect_100_continue_handler([s](const httplib::Request &req, httplib::Response &) {
				Reply r;
				bool ok = runHook(s, "onExpectContinue", req, [](const Value &hook, const Value &request) {
					Value v = (*callFn)(hook, {request}, 0, 0);
					Reply out;
					out.status = v.type == ValueType::INT && v.asInt() >= 100 && v.asInt() <= 599 ? (int)v.asInt() : 100;
					return out;
				}, r);
				return ok ? r.status : 100;
			});
		return Value::None();
	});

	S.method("mount", {{"urlPrefix", "str"}, {"folder", "str"}, {"headers?", "dict"}}, "None", "Serve the files of a folder under a url prefix (\"/\" for the whole site). headers are added to every file's answer.", [self](Args &a) {
		httplib::Headers h;
		if (a.has(2))
			for (const auto &kv : static_cast<DictObject *>(a.v(2).ref.get())->items) {
				if (kv.first.type != ValueType::STRING || kv.second.type != ValueType::STRING)
					throw TypeError("Http.Server.mount: headers must be a dict from str to str", a.line, a.col);
				h.emplace(kv.first.asString(), kv.second.asString());
			}
		if (!self(a)->svr->set_mount_point(a.s(0), a.s(1), h))
			throw FileNotFoundError("Http.Server.mount: '" + a.s(1) + "' is not a folder", a.line, a.col);
		return Value::None();
	});
	S.method("unmount", {{"urlPrefix", "str"}}, "bool", "Stop serving a mounted folder. False when nothing was mounted there.", [self](Args &a) { return Value::Bool(self(a)->svr->remove_mount_point(a.s(0))); });
	S.method("mimeType", {{"extension", "str"}, {"type", "str"}}, "None", "The content type for files with an extension (without the dot), for example (\"wasm\", \"application/wasm\").", [self](Args &a) {
		self(a)->svr->set_file_extension_and_mimetype_mapping(a.s(0), a.s(1));
		return Value::None();
	});
	S.method("defaultMimeType", {{"type", "str"}}, "None", "The content type for files with an unknown extension (default application/octet-stream).", [self](Args &a) {
		self(a)->svr->set_default_file_mimetype(a.s(0));
		return Value::None();
	});
	S.method("defaultHeaders", {{"headers", "dict"}}, "None", "Headers added to every answer.", [self](Args &a) {
		httplib::Headers h;
		for (const auto &kv : static_cast<DictObject *>(a.v(0).ref.get())->items) {
			if (kv.first.type != ValueType::STRING || kv.second.type != ValueType::STRING)
				throw TypeError("Http.Server.defaultHeaders: headers must be a dict from str to str", a.line, a.col);
			h.emplace(kv.first.asString(), kv.second.asString());
		}
		self(a)->svr->set_default_headers(h);
		return Value::None();
	});
	S.method("maxBody", {{"bytes", "int"}}, "None", "Refuse request bodies larger than this with status 413.", [self](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Server.maxBody: bytes must not be negative", a.line, a.col);
		self(a)->svr->set_payload_max_length((size_t)a.i(0));
		return Value::None();
	});
	S.method("keepAlive", {{"maxRequests", "int"}, {"idleSeconds", "int"}}, "None", "How many requests one connection may carry, and how long it may stay idle between them.", [self](Args &a) {
		if (a.i(0) < 1 || a.i(1) < 1)
			throw ValueError("Http.Server.keepAlive: both values must be at least 1", a.line, a.col);
		self(a)->svr->set_keep_alive_max_count((size_t)a.i(0));
		self(a)->svr->set_keep_alive_timeout((time_t)a.i(1));
		return Value::None();
	});
	S.method("timeouts", {{"readSeconds", "float"}, {"writeSeconds", "float"}, {"idleSeconds?", "float"}}, "None", "How long the server waits for a client to send, to take data, and (idleSeconds) between checks of an idle connection.", [self](Args &a) {
		for (size_t i = 0; i < a.size(); i++)
			if (a.f(i) <= 0)
				throw ValueError("Http.Server.timeouts: every value must be greater than 0", a.line, a.col);
		auto split = [](double d, time_t &sec, time_t &usec) {
			sec = (time_t)d;
			usec = (time_t)((d - (double)sec) * 1e6);
		};
		time_t s1, u1;
		split(a.f(0), s1, u1);
		self(a)->svr->set_read_timeout(s1, u1);
		split(a.f(1), s1, u1);
		self(a)->svr->set_write_timeout(s1, u1);
		if (a.has(2)) {
			split(a.f(2), s1, u1);
			self(a)->svr->set_idle_interval(s1, u1);
		}
		return Value::None();
	});
	S.method("noDelay", {{"on", "bool"}}, "None", "Send small pieces at once instead of collecting them (TCP_NODELAY).", [self](Args &a) {
		self(a)->svr->set_tcp_nodelay(a.b(0));
		return Value::None();
	});
	S.method("family", {{"version", "int"}, {"ipv6Only?", "bool"}}, "None", "Listen with IPv4 (4) or IPv6 (6). With ipv6Only true an IPv6 server does not also take IPv4 clients.", [self](Args &a) {
		if (a.i(0) != 4 && a.i(0) != 6)
			throw ValueError("Http.Server.family: version must be 4 or 6", a.line, a.col);
		self(a)->svr->set_address_family(a.i(0) == 4 ? AF_INET : AF_INET6);
		if (a.has(1))
			self(a)->svr->set_ipv6_v6only(a.b(1));
		return Value::None();
	});
	S.method("trustedProxies", {{"addresses", "list[str]"}}, "None", "Addresses of reverse proxies in front of the server: for requests from them, request.remote is the client named in X-Forwarded-For.", [self](Args &a) {
		std::vector<std::string> v;
		for (const auto &e : static_cast<ListObject *>(a.v(0).ref.get())->elements)
			v.push_back(e.asString());
		self(a)->svr->set_trusted_proxies(v);
		return Value::None();
	});
	S.method("start", {{"host", "str"}, {"port", "int"}}, "int", "Begin to accept connections and return the port (port 0 picks a free one). Requests wait until the program calls handle() or makes a request of its own.", [self](Args &a) {
		ServerP s = self(a);
		startServer(a, s, "Http.Server.start");
		return Value::Int(s->port);
	});
	S.method("handle", {{"wait?", "float"}}, "int", "Run the functions of the requests and events that arrived; wait up to wait seconds (default 0) for the first one. Returns how many ran. Call it in the program's main loop.", [self](Args &a) {
		self(a);
		return Value::Int(pumpProgram(a.has(0) ? a.f(0) : 0));
	});
	S.method("listen", {{"host", "str"}, {"port", "int"}}, "None", "start, then handle requests until a handler calls stop(). Blocks.", [self](Args &a) {
		ServerP s = self(a);
		startServer(a, s, "Http.Server.listen");
		while (s->serving)
			pumpProgram(0.05);
		return Value::None();
	});
	S.method("stop", {}, "None", "Stop accepting connections. Safe to call from a handler; listen() then returns.", [self](Args &a) {
		ServerP s = self(a);
		if (s->serving) { // listen() sees it and returns; the thread is joined when the server is closed
			s->serving = false;
			programQueue().sources--;
		}
		s->svr->stop();
		return Value::None();
	});
	S.method("port", {}, "int", "The port the server listens on (0 before start).", [self](Args &a) { return Value::Int(self(a)->port); });
	S.method("isRunning", {}, "bool", "True between start and stop.", [self](Args &a) { return Value::Bool(self(a)->serving); });
	S.method("isTls", {}, "bool", "True for an HTTPS server.", [self](Args &a) { return Value::Bool(self(a)->tls); });

	registerWebSocket(m, S);
}
