// HTTP server: routes, hooks, static files, streaming replies, HTTPS and mutual TLS.
#include "state.hpp"
#include <openssl/pem.h>
#include <openssl/ssl.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
using namespace ymmlib;

Class *requestClass = nullptr, *serverResponseClass = nullptr;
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
static Value firstWins(const httplib::Params &params) {
	std::unordered_map<Value, Value, ValueHash, ValueEqual> out;
	for (const auto &kv : params)
		out.emplace(Value::String(kv.first), Value::String(kv.second));
	return Value::Dict(out);
}
Value requestValue(const httplib::Request &r, const PeerInfo &peer) {
	Value v = requestClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	std::vector<std::pair<std::string, Value>> params, form, files;
	for (const auto &kv : r.path_params)
		params.push_back({kv.first, Value::String(kv.second)});
	std::unordered_map<Value, Value, ValueHash, ValueEqual> formMap, fileMap;
	for (const auto &kv : r.form.fields)
		formMap.emplace(Value::String(kv.first), Value::String(kv.second.content));
	for (const auto &kv : r.form.files)
		fileMap.emplace(Value::String(kv.first), formItemValue(kv.first, kv.second.content, kv.second.filename, kv.second.content_type));
	std::vector<Value> matches, ranges;
	for (size_t i = 1; i < r.matches.size(); i++)
		matches.push_back(Value::String(r.matches[i].str()));
	for (const auto &rg : r.ranges)
		ranges.push_back(Value::List({Value::Int(rg.first), Value::Int(rg.second)}));
	f["method"] = methodValue(r.method);
	f["path"] = Value::String(r.path);
	f["target"] = Value::String(r.target);
	f["version"] = Value::String(r.version);
	f["matched_route"] = Value::String(r.matched_route);
	f["body"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	f["trailers"] = headersDict(r.trailers);
	f["query"] = firstWins(r.params);
	f["params"] = dictOf(params);
	f["matches"] = Value::List(matches);
	f["form"] = Value::Dict(formMap);
	f["files"] = Value::Dict(fileMap);
	f["is_multipart"] = Value::Bool(r.is_multipart_form_data());
	f["ranges"] = Value::List(ranges);
	f["remote_addr"] = Value::String(r.remote_addr);
	f["remote_port"] = Value::Int(r.remote_port);
	f["local_addr"] = Value::String(r.local_addr);
	f["local_port"] = Value::Int(r.local_port);
	f["sni"] = Value::String(peer.sni);
	if (peer.has) {
		Value c = certClass->make(nullptr);
		auto &cf = static_cast<InstanceObject *>(c.ref.get())->fields;
		cf["name"] = Value::String(peer.cn);
		cf["issuer"] = Value::String(peer.issuer);
		cf["serial"] = Value::String(peer.serial);
		cf["names"] = strList(peer.names);
		f["client_cert"] = c;
	} else
		f["client_cert"] = Value::None();
	return v;
}

static const char *HIDDEN_FILE = " file", *HIDDEN_FILE_TYPE = " file_type", *HIDDEN_STREAM = " stream", *HIDDEN_EVENTS = " events";
Value responseValue(const Reply &seed) {
	Value v = serverResponseClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	std::vector<std::pair<std::string, Value>> h;
	for (const auto &kv : seed.headers)
		h.push_back({kv.first, Value::String(kv.second)});
	f["status"] = Value::Int(seed.status);
	f["body"] = Value::String(seed.body);
	f["content_type"] = Value::String(seed.type);
	f["headers"] = dictOf(h);
	return v;
}
Reply readResponse(const ServerP &s, const Value &res, const std::string &where, const Reply &seed) {
	Reply r = seed;
	auto &f = static_cast<InstanceObject *>(res.ref.get())->fields;
	auto get = [&](const char *k) -> const Value * { auto it = f.find(k); return it == f.end() ? nullptr : &it->second; };
	const Value *x = get("status");
	if (!x || x->type != ValueType::INT || x->asInt() < 100 || x->asInt() > 599)
		throw ValueError(where + ": response.status must be an int from 100 to 599" + (x ? ", got " + valueToString(*x) : ""), 0, 0);
	r.status = (int)x->asInt();
	x = get("body");
	if (!x || (x->type != ValueType::STRING && x->type != ValueType::LIST))
		throw TypeError(where + ": response.body must be a str or a list[int]" + (x ? ", got " + typeOf(*x) : ""), 0, 0);
	r.body = dataOf(*x, where, 0, 0);
	x = get("content_type");
	if (!x || x->type != ValueType::STRING)
		throw TypeError(where + ": response.content_type must be a str", 0, 0);
	r.type = x->asString();
	x = get("headers");
	if (!x || x->type != ValueType::DICT)
		throw TypeError(where + ": response.headers must be a dict from str to str", 0, 0);
	r.headers.clear();
	for (const auto &h : static_cast<DictObject *>(x->ref.get())->items) {
		if (h.first.type != ValueType::STRING || h.second.type != ValueType::STRING)
			throw TypeError(where + ": response.headers must be a dict from str to str", 0, 0);
		if (lowerStr(h.first.asString()) == "content-type")
			r.type = h.second.asString();
		else
			r.headers.emplace(h.first.asString(), h.second.asString());
	}
	if ((x = get(HIDDEN_FILE)) && x->type == ValueType::STRING) {
		r.file = x->asString();
		r.fileType = (x = get(HIDDEN_FILE_TYPE)) && x->type == ValueType::STRING ? x->asString() : "";
	}
	if ((x = get(HIDDEN_STREAM)) && isFn(*x)) {
		r.stream = s->nextStream++;
		r.events = (get(HIDDEN_EVENTS) != nullptr);
		s->streams[r.stream] = {*x, r.events};
	}
	return r;
}
static Reply seedOf(const httplib::Response &res) {
	Reply r;
	r.fromAnswer = true;
	r.status = res.status < 100 ? 200 : res.status; // a file answer has no status yet when its hook runs
	r.body = res.body;
	r.type = res.get_header_value("Content-Type");
	r.origStatus = r.status;
	r.origBody = r.body;
	r.origType = r.type;
	for (const auto &kv : res.headers) {
		if (lowerStr(kv.first) == "content-type")
			continue;
		r.headers.emplace(kv.first, kv.second);
		r.origHeaders.push_back(lowerStr(kv.first) + ":" + kv.second);
	}
	return r;
}
static std::string pieceOf(const Value &v, bool events, bool &end) {
	end = false;
	if (v.type == ValueType::NONE) {
		end = true;
		return "";
	}
	if (events && v.type == ValueType::INSTANCE)
		return eventText(v, "the events function", 0, 0);
	if (v.type == ValueType::STRING || v.type == ValueType::LIST) {
		std::string d = dataOf(v, "the stream function", 0, 0);
		end = d.empty() && !events;
		return d;
	}
	throw TypeError("a stream function must return a str, list[int]" + std::string(events ? ", ServerEvent" : "") + " or None; got " + typeOf(v), 0, 0);
}
void applyReply(const ServerP &s, const Reply &r, httplib::Response &res) {
	if (!r.fromAnswer || r.status != r.origStatus)
		res.status = r.status;
	for (const auto &kv : r.headers)
		if (!r.fromAnswer || std::find(r.origHeaders.begin(), r.origHeaders.end(), lowerStr(kv.first) + ":" + kv.second) == r.origHeaders.end())
			res.set_header(kv.first, kv.second);
	if (!r.file.empty()) {
		if (!r.fileType.empty())
			res.set_file_content(r.file, r.fileType);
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
						bool end;
						Value v = (*callFn)(it->second.first, {}, 0, 0);
						q.data = pieceOf(v, it->second.second, end);
						q.end = end;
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
	} else if (!r.fromAnswer ? (r.status != 204 || !r.body.empty()) : (r.body != r.origBody || r.type != r.origType))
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

// A client that keeps its connection open would hold the server's worker thread for up to the keep-alive time
// after stop(). The library gives no way to reach those sockets, so find them: they are this process's TCP
// sockets whose local port is the server's port. Shut them down; the worker closes its own descriptor.
static void dropIdleConnections(int port) {
#ifndef _WIN32
	if (port <= 0)
		return;
	long maxfd = sysconf(_SC_OPEN_MAX);
	for (int fd = 3; fd < (maxfd > 4096 ? 4096 : maxfd); fd++) {
		int type = 0;
		socklen_t tl = sizeof type;
		if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_STREAM)
			continue;
		sockaddr_storage ss{};
		socklen_t len = sizeof ss;
		if (getsockname(fd, reinterpret_cast<sockaddr *>(&ss), &len) != 0)
			continue;
		int p = ss.ss_family == AF_INET ? ntohs(reinterpret_cast<sockaddr_in *>(&ss)->sin_port) : ss.ss_family == AF_INET6 ? ntohs(reinterpret_cast<sockaddr_in6 *>(&ss)->sin6_port) : -1;
		sockaddr_storage peer{};
		socklen_t pl = sizeof peer;
		if (p == port && getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &pl) == 0) // connected, not the listening socket
			shutdown(fd, SHUT_RDWR);
	}
#else
	(void)port;
#endif
}
static void stopServer(const ServerP &s) {
	s->accepting = false;
	if (s->serving) {
		s->serving = false;
		programQueue().sources--;
	}
	if (s->svr)
		s->svr->stop();
	closeAllWebSockets(*s);
	dropIdleConnections(s->port);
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
	s->accepting = true;
	programQueue().sources++;
}

// ------------------------------------------------------------------------------------------- running y-- code
struct Out { // plain data: no y-- value leaves the program's thread
	Reply reply;
	long long code = 0;
	bool ok = false, failed = false;
};
static Reply internalError() {
	Reply f;
	f.status = 500;
	f.body = "Internal Server Error";
	return f;
}
static long long hookCode(const Value &v, const std::string &where) {
	if (v.type == ValueType::NONE)
		return 0;
	if (v.type == ValueType::BOOL)
		return v.asBool() ? 1 : 0;
	if (v.type == ValueType::INT && (v.asInt() == 0 || v.asInt() == 1))
		return v.asInt();
	throw TypeError(where + " must return Http.HookResult.HANDLED or UNHANDLED (or None), got " + typeOf(v), 0, 0);
}
// on the program's thread: call function number idx with (request, response, extra...) and collect the response
static Out runFn(const ServerP &s, size_t idx, const std::string &where, const httplib::Request &req, const PeerInfo &peer, const Reply &seed, const std::vector<Value> &extra, bool wantCode) {
	Out o;
	Value rq = requestValue(req, peer), rs = responseValue(seed);
	std::vector<Value> args{rq, rs};
	args.insert(args.end(), extra.begin(), extra.end());
	try {
		Value v = (*callFn)(s->fns[idx], args, 0, 0);
		if (wantCode)
			o.code = hookCode(v, where);
		o.reply = readResponse(s, rs, where, seed);
		o.ok = true;
	} catch (const LangError &e) { // the program goes on; the client gets a 500
		fprintf(stderr, "[Http] %s failed: %s: %s\n", where.c_str(), e.type.c_str(), e.message.c_str());
		o.failed = true;
		o.reply = internalError();
		o.code = 1;
		auto h = s->hooks.find("on_exception");
		if (h != s->hooks.end()) {
			Value rs2 = responseValue(internalError());
			try {
				(*callFn)(s->fns[h->second], {rq, rs2, Value::String(e.type + ": " + e.message)}, 0, 0);
				o.reply = readResponse(s, rs2, "the on_exception function", internalError());
			} catch (const LangError &e2) {
				fprintf(stderr, "[Http] the on_exception function failed: %s: %s\n", e2.type.c_str(), e2.message.c_str());
			}
		}
	}
	return o;
}
// from a worker: run it on the program's thread. false: the program did not answer
static bool runOnProgram(const ServerP &s, size_t idx, const std::string &where, const httplib::Request &req, const Reply &seed, std::vector<Value> extra, bool wantCode, Out &out) {
	if (!s->accepting)
		return false;
	auto copy = std::make_shared<httplib::Request>(req);
	PeerInfo peer = peerOf(req);
	return onProgram<Out>([s, idx, where, copy, peer, seed, extra, wantCode] { return runFn(s, idx, where, *copy, peer, seed, extra, wantCode); }, out);
}
static size_t addFn(const ServerP &s, const Value &fn) {
	s->fns.push_back(fn);
	return s->fns.size() - 1;
}
static size_t hookSlot(const ServerP &s, const std::string &name, const Value &fn, bool &first) {
	auto it = s->hooks.find(name);
	first = it == s->hooks.end();
	if (first)
		return s->hooks[name] = addFn(s, fn);
	s->fns[it->second] = fn;
	return it->second;
}

void registerServer(Module &m) {
	Class &Q = m.cls("Request", "What a server handler receives. Fields: method (an Http.Method), path, target (path with query), version, matched_route, body (str), headers and trailers (dicts, lower-case names), query (dict of the ?a=b part), params (dict of the :name parts of the route), matches (list of the groups of a regular-expression route), form (dict of the text fields of a multipart form), files (dict from field name to FormItem), is_multipart, ranges (list of [first, last] of a Range header), remote_addr, remote_port, local_addr, local_port, sni (the host name a TLS client asked for), client_cert (None, or the PeerCertificate of the client).");
	requestClass = &Q;
	Q.method("header", {{"name", "str"}, {"fallback?", "str"}}, "str", "One request header, by name in any case; fallback (default \"\") when it is absent.", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		auto it = items.find(Value::String(lowerStr(a.s(0))));
		return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
	});
	Q.method("has_header", {{"name", "str"}}, "bool", "True when the request has this header (name in any case).", [](Args &a) {
		return Value::Bool(static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items.count(Value::String(lowerStr(a.s(0)))) > 0);
	});
	Q.method("bytes", {}, "list[int]", "The body as bytes.", [](Args &a) { return bytesValue(a.self()->fields["body"].asString()); });

	Class &P = m.cls("ServerResponse", "The answer a server handler fills in. Fields you may change: status (int, default 200), body (str or list[int]), content_type (str), headers (dict from str to str). Methods do the rest: set_content, set_header, set_redirect, set_file, set_stream, set_events. In log and error functions it shows the answer as it stands.");
	serverResponseClass = &P;
	auto clearBody = [](InstanceObject *o) { o->fields.erase(HIDDEN_FILE); o->fields.erase(HIDDEN_STREAM); o->fields.erase(HIDDEN_EVENTS); };
	P.method("set_content", {{"body", "str | list[int]"}, {"content_type?", "str"}}, "None", "Set the body and its content type (default \"text/plain; charset=utf-8\"). For JSON use \"application/json\".", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f["body"] = a.v(0);
		f["content_type"] = Value::String(a.has(1) ? a.s(1) : "text/plain; charset=utf-8");
		return Value::None();
	});
	P.method("set_header", {{"name", "str"}, {"value", "str"}}, "None", "Set one header, replacing the same name.", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		for (auto it = items.begin(); it != items.end();) {
			if (it->first.type == ValueType::STRING && lowerStr(it->first.asString()) == lowerStr(a.s(0)))
				it = items.erase(it);
			else
				++it;
		}
		items[Value::String(a.s(0))] = a.v(1);
		return Value::None();
	});
	P.method("set_redirect", {{"url", "str"}, {"status?", "int"}}, "None", "Send the client to another url (status default 302).", [clearBody](Args &a) {
		long long st = a.has(1) ? a.i(1) : 302;
		if (st < 300 || st > 399)
			throw ValueError("Http.ServerResponse.set_redirect: status must be from 300 to 399", a.line, a.col);
		auto &f = a.self()->fields;
		clearBody(a.self());
		f["status"] = Value::Int(st);
		f["body"] = Value::String("");
		static_cast<DictObject *>(f["headers"].ref.get())->items[Value::String("Location")] = a.v(0);
		return Value::None();
	});
	P.method("set_file", {{"path", "str"}, {"content_type?", "str"}}, "None", "Answer with the content of a file, sent without loading it into the program. The content type comes from the extension unless given.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[HIDDEN_FILE] = a.v(0);
		f[HIDDEN_FILE_TYPE] = a.has(1) ? a.v(1) : Value::String("");
		return Value::None();
	});
	P.method("set_stream", {{"next", "function"}, {"content_type?", "str"}}, "None", "Answer with a body made piece by piece (chunked): next() is called again and again and returns a str or list[int]; None or \"\" ends the body. The pieces are sent as they are made.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[HIDDEN_STREAM] = a.v(0);
		f["content_type"] = Value::String(a.has(1) ? a.s(1) : "application/octet-stream");
		return Value::None();
	});
	P.method("set_events", {{"next", "function"}}, "None", "Answer with a stream of server-sent events: next() returns the next ServerEvent (or the text of one), or None to end the stream.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[HIDDEN_STREAM] = a.v(0);
		f[HIDDEN_EVENTS] = Value::Bool(true);
		f["content_type"] = Value::String("text/event-stream");
		static_cast<DictObject *>(f["headers"].ref.get())->items[Value::String("Cache-Control")] = Value::String("no-cache");
		return Value::None();
	});

	Class &S = m.cls("Server", "An HTTP or HTTPS server. Handlers are y-- functions handler(request, response): they read the Request and fill in the ServerResponse (status, body, content_type, headers, or one of its methods). They run on the program's thread, one at a time, so they may use any variable. An error in a handler is printed and the client gets a 500; the server goes on. The server stops, and its thread ends, when the last reference to it dies, or with close().");
	S.resource([](void *p) {
		auto *sp = static_cast<ServerP *>(p);
		stopServer(*sp);
		delete sp;
	});
	S.ctor({{"cert_pem?", "str"}, {"key_pem?", "str"}, {"client_ca_pem?", "str"}, {"key_password?", "str"}}, "A plain HTTP server; with a certificate and its private key as PEM text (see the Crypto library) an HTTPS server. With client_ca_pem every client must show a certificate signed by that authority (mutual TLS). key_password opens an encrypted key.", [](Args &a) -> void * {
		auto s = std::make_shared<ServerState>();
		if (a.has(0) != a.has(1) || (a.has(2) && !a.has(0)) || (a.has(3) && !a.has(0)))
			throw ArgumentError("Http.Server: give cert_pem and key_pem together (client_ca_pem and key_password only with them), or nothing", a.line, a.col);
		if (a.has(0)) {
			std::string cp = a.s(0), kp = a.s(1), ca = a.has(2) ? a.s(2) : "", pw = a.has(3) ? a.s(3) : "";
			BIO *cb = BIO_new_mem_buf(cp.data(), (int)cp.size()), *kb = BIO_new_mem_buf(kp.data(), (int)kp.size());
			X509 *cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
			EVP_PKEY *key = PEM_read_bio_PrivateKey(kb, nullptr, pw.empty() ? static_cast<pem_password_cb *>([](char *, int, int, void *) { return 0; }) : nullptr, pw.empty() ? nullptr : (void *)pw.c_str());
			BIO_free(cb);
			BIO_free(kb);
			X509_STORE *clients = a.has(2) ? storeFromPem(ca) : nullptr;
			bool badCa = a.has(2) && !clients;
			if (clients)
				X509_STORE_free(clients);
			bool match = cert && key && X509_check_private_key(cert, key) == 1;
			X509_free(cert);
			EVP_PKEY_free(key);
			ERR_clear_error();
			bool bad = !cert || !key || badCa || !match;
			if (!bad) {
				httplib::SSLServer::PemMemory pem{cp.c_str(), cp.size(), kp.c_str(), kp.size(), ca.empty() ? nullptr : ca.c_str(), ca.size(), pw.empty() ? nullptr : pw.c_str()};
				s->svr.reset(new httplib::SSLServer(pem));
			}
			if (bad || !s->svr->is_valid())
				throw ValueError(std::string("Http.Server: ") + (!cert ? "cert_pem is not a certificate in PEM form" : !key ? "key_pem is not a private key in PEM form (an encrypted key needs key_password)" : badCa ? "client_ca_pem holds no certificate in PEM form" : !match ? "the key does not belong to the certificate" : "the certificate and key were not accepted"), a.line, a.col);
			s->tls = true;
		} else
			s->svr.reset(new httplib::Server);
		return new ServerP(s);
	});
	auto self = [](Args &a) { return *a.handle<ServerP>(); };

	// the handler of a route: it fills in a ServerResponse
	auto route = [self](Args &a, const std::string &verb, const Value &pattern, const Value &fn) {
		ServerP s = self(a);
		size_t idx = addFn(s, fn);
		auto h = [s, idx](const httplib::Request &req, httplib::Response &res) { // on a worker thread: no y-- value is touched here
			Out o;
			bool ok = runOnProgram(s, idx, "the handler of " + req.method + " " + req.path, req, Reply(), {}, false, o);
			if (!ok) {
				bool stopped = !s->accepting;
				res.status = stopped ? 503 : 504;
				res.set_header("Connection", "close");
				res.set_content(stopped ? "The server was stopped" : "The program did not handle the request in 60 s (is it calling handle() or listen()?)", "text/plain; charset=utf-8");
				return;
			}
			applyReply(s, o.reply, res);
		};
		const std::string pat = pattern.asString();
		if (verb == "GET") s->svr->Get(pat, h);
		else if (verb == "POST") s->svr->Post(pat, h);
		else if (verb == "PUT") s->svr->Put(pat, h);
		else if (verb == "PATCH") s->svr->Patch(pat, h);
		else if (verb == "DELETE") s->svr->Delete(pat, h);
		else if (verb == "OPTIONS") s->svr->Options(pat, h);
		else
			throw ValueError("Http.Server.route: cannot route " + verb + " (use GET, POST, PUT, PATCH, DELETE or OPTIONS)", a.line, a.col);
		return Value::None();
	};
	S.method("route", {{"method", "Method"}, {"pattern", "str"}, {"handler", "function"}}, "None", "Answer requests of one method whose path matches pattern with handler(request, response). A part \":name\" matches one path segment and arrives in request.params; a pattern with regular-expression syntax gives request.matches. GET, POST, PUT, PATCH, DELETE and OPTIONS can be routed (a GET route also answers HEAD).", [route](Args &a) {
		return route(a, methodOf(a.v(0), "Http.Server.route", a.line, a.col), a.v(1), a.v(2));
	});
	for (const auto &verb : std::vector<std::pair<const char *, const char *>>{{"get", "GET"}, {"post", "POST"}, {"put", "PUT"}, {"patch", "PATCH"}, {"remove", "DELETE"}, {"options", "OPTIONS"}}) {
		std::string v = verb.second;
		S.method(verb.first, {{"pattern", "str"}, {"handler", "function"}}, "None", std::string("route(Method.") + verb.second + ", pattern, handler).", [route, v](Args &a) { return route(a, v, a.v(0), a.v(1)); });
	}

	// before_routing, before_handler: they may take the request over
	auto gate = [&S, self](const char *name, const char *doc, bool pre) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, pre, self](Args &a) {
			ServerP s = self(a);
			bool first;
			hookSlot(s, n, a.v(0), first);
			if (!first)
				return Value::None();
			size_t idx = s->hooks[n];
			auto h = [s, n, idx](const httplib::Request &req, httplib::Response &res) {
				Out o;
				bool ok = runOnProgram(s, idx, "the " + n + " function", req, Reply(), {}, true, o);
				if (!ok)
					return httplib::Server::HandlerResponse::Unhandled;
				if (o.code == 1) {
					applyReply(s, o.reply, res);
					return httplib::Server::HandlerResponse::Handled;
				}
				for (const auto &kv : o.reply.headers) // an unhandled request keeps the headers the function added
					res.set_header(kv.first, kv.second);
				return httplib::Server::HandlerResponse::Unhandled;
			};
			if (pre)
				s->svr->set_pre_routing_handler(h);
			else
				s->svr->set_pre_request_handler(h);
			return Value::None();
		});
	};
	gate("before_routing", "Run handler(request, response) for every request before a route is looked up (for login checks, CORS, redirects). Return HookResult.HANDLED after filling in the response, or HookResult.UNHANDLED (or None) to let the request go on; headers set on the response are kept then.", true);
	gate("before_handler", "Like before_routing, but it runs only when a route matched, just before its handler.", false);

	// after_routing, on_error, on_file_request: they change an answer that exists
	auto adjust = [&S, self](const char *name, const char *doc, int kind) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, kind, self](Args &a) {
			ServerP s = self(a);
			bool first;
			hookSlot(s, n, a.v(0), first);
			if (!first)
				return Value::None();
			size_t idx = s->hooks[n];
			auto h = [s, n, idx](const httplib::Request &req, httplib::Response &res) {
				Out o;
				bool ok = runOnProgram(s, idx, "the " + n + " function", req, seedOf(res), {}, false, o);
				if (ok)
					applyReply(s, o.reply, res);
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
	adjust("on_error", "Run handler(request, response) for every answer with status 400 or more (no route, a failed handler, a too large body); response shows the plain answer, change its body to send another page.", 0);
	adjust("after_routing", "Run handler(request, response) after the handler of every request; response is the answer about to be sent, add headers or change it.", 1);
	adjust("on_file_request", "Run handler(request, response) when a file of a mounted folder is sent (for example to add Cache-Control).", 2);

	auto logger = [&S, self](const char *name, const char *doc, bool pre) {
		std::string n = name;
		S.method(name, {{"handler", "function"}}, "None", doc, [n, pre, self](Args &a) {
			ServerP s = self(a);
			bool first;
			hookSlot(s, n, a.v(0), first);
			if (!first)
				return Value::None();
			size_t idx = s->hooks[n];
			auto h = [s, n, idx](const httplib::Request &req, const httplib::Response &res) {
				Out o;
				runOnProgram(s, idx, "the " + n + " function", req, seedOf(res), {}, false, o);
			};
			if (pre)
				s->svr->set_pre_compression_logger(h);
			else
				s->svr->set_logger(h);
			return Value::None();
		});
	};
	logger("on_log", "Run handler(request, response) after every answered request, for an access log (changes to response are ignored).", false);
	logger("on_log_uncompressed", "Like on_log, but it runs before the answer is compressed.", true);
	S.method("on_exception", {{"handler", "function"}}, "None", "Run handler(request, response, message) when a handler or hook raises an error, instead of the plain 500 page: fill in response. The error is printed too.", [self](Args &a) {
		bool first;
		hookSlot(self(a), "on_exception", a.v(0), first);
		return Value::None();
	});
	S.method("on_network_error", {{"handler", "function"}}, "None", "Run handler(message) when a connection fails below HTTP (a broken read, a bad TLS handshake).", [self](Args &a) {
		ServerP s = self(a);
		bool first;
		size_t idx = hookSlot(s, "on_network_error", a.v(0), first);
		if (first)
			s->svr->set_error_logger([s, idx](const httplib::Error &err, const httplib::Request *) {
				std::string why = httplib::to_string(err);
				postProgram([s, idx, why] {
					try {
						(*callFn)(s->fns[idx], {Value::String(why)}, 0, 0);
					} catch (const LangError &e) {
						fprintf(stderr, "[Http] the on_network_error function failed: %s: %s\n", e.type.c_str(), e.message.c_str());
					}
				});
			});
		return Value::None();
	});
	S.method("on_expect_continue", {{"handler", "function"}}, "None", "Run handler(request) when a client asks \"Expect: 100-continue\" before it sends a large body. Return the status: Status.CONTINUE to accept the body, or for example Status.EXPECTATION_FAILED or Status.PAYLOAD_TOO_LARGE to refuse.", [self](Args &a) {
		ServerP s = self(a);
		bool first;
		size_t idx = hookSlot(s, "on_expect_continue", a.v(0), first);
		if (first)
			s->svr->set_expect_100_continue_handler([s, idx](const httplib::Request &req, httplib::Response &res) {
				auto copy = std::make_shared<httplib::Request>(req);
				PeerInfo peer = peerOf(req);
				long long code = 100;
				bool ok = onProgram<long long>([s, idx, copy, peer] {
					try {
						Value v = (*callFn)(s->fns[idx], {requestValue(*copy, peer)}, 0, 0);
						return v.type == ValueType::INT && v.asInt() >= 100 && v.asInt() <= 599 ? v.asInt() : 100LL;
					} catch (const LangError &e) {
						fprintf(stderr, "[Http] the on_expect_continue function failed: %s: %s\n", e.type.c_str(), e.message.c_str());
						return 500LL;
					}
				}, code);
				if (ok && code != 100 && code != 417)
					res.status = (int)code; // any other status is the answer: the library sends the response as it stands
				return ok ? (int)code : 100;
			});
		return Value::None();
	});

	S.method("mount", {{"url_prefix", "str"}, {"folder", "str"}, {"headers?", "dict"}}, "None", "Serve the files of a folder under a url prefix (\"/\" for the whole site). headers are added to every file's answer.", [self](Args &a) {
		httplib::Headers h;
		if (a.has(2))
			for (const auto &kv : pairsOf(a.v(2), "Http.Server.mount: headers", a.line, a.col))
				h.emplace(kv.first, kv.second);
		if (!self(a)->svr->set_mount_point(a.s(0), a.s(1), h))
			throw FileNotFoundError("Http.Server.mount: '" + a.s(1) + "' is not a folder", a.line, a.col);
		return Value::None();
	});
	S.method("unmount", {{"url_prefix", "str"}}, "bool", "Stop serving a mounted folder. False when nothing was mounted there.", [self](Args &a) { return Value::Bool(self(a)->svr->remove_mount_point(a.s(0))); });
	S.method("set_mime_type", {{"extension", "str"}, {"content_type", "str"}}, "None", "The content type for files with an extension (without the dot), for example (\"wasm\", \"application/wasm\").", [self](Args &a) {
		self(a)->svr->set_file_extension_and_mimetype_mapping(a.s(0), a.s(1));
		return Value::None();
	});
	S.method("set_default_mime_type", {{"content_type", "str"}}, "None", "The content type for files with an unknown extension (default application/octet-stream).", [self](Args &a) {
		self(a)->svr->set_default_file_mimetype(a.s(0));
		return Value::None();
	});
	S.method("set_default_headers", {{"headers", "dict"}}, "None", "Headers added to every answer.", [self](Args &a) {
		httplib::Headers h;
		for (const auto &kv : pairsOf(a.v(0), "Http.Server.set_default_headers", a.line, a.col))
			h.emplace(kv.first, kv.second);
		self(a)->svr->set_default_headers(h);
		return Value::None();
	});
	S.method("set_max_body", {{"bytes", "int"}}, "None", "Refuse request bodies larger than this with status 413.", [self](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Server.set_max_body: bytes must not be negative", a.line, a.col);
		self(a)->svr->set_payload_max_length((size_t)a.i(0));
		return Value::None();
	});
	S.method("set_keep_alive", {{"max_requests", "int"}, {"idle_seconds", "int"}}, "None", "How many requests one connection may carry, and how long it may stay idle between them.", [self](Args &a) {
		if (a.i(0) < 1 || a.i(1) < 1)
			throw ValueError("Http.Server.set_keep_alive: both values must be at least 1", a.line, a.col);
		self(a)->svr->set_keep_alive_max_count((size_t)a.i(0));
		self(a)->svr->set_keep_alive_timeout((time_t)a.i(1));
		return Value::None();
	});
	auto timeoutSetter = [&S, self](const char *name, const char *doc, int which) {
		S.method(name, {{"seconds", "float"}}, "None", doc, [self, which, name](Args &a) {
			if (a.f(0) <= 0)
				throw ValueError(std::string("Http.Server.") + name + ": the seconds must be greater than 0", a.line, a.col);
			time_t sec = (time_t)a.f(0), usec = (time_t)((a.f(0) - (double)sec) * 1e6);
			if (which == 0)
				self(a)->svr->set_read_timeout(sec, usec);
			else if (which == 1)
				self(a)->svr->set_write_timeout(sec, usec);
			else
				self(a)->svr->set_idle_interval(sec, usec);
			return Value::None();
		});
	};
	timeoutSetter("set_read_timeout", "How long the server waits for a client to send.", 0);
	timeoutSetter("set_write_timeout", "How long the server waits for a client to take data.", 1);
	timeoutSetter("set_idle_interval", "How long between the checks of an idle connection.", 2);
	S.method("set_no_delay", {{"on", "bool"}}, "None", "Send small pieces at once instead of collecting them (TCP_NODELAY).", [self](Args &a) {
		self(a)->svr->set_tcp_nodelay(a.b(0));
		return Value::None();
	});
	S.method("set_family", {{"family", "Family"}}, "None", "Listen with IPv4 or IPv6 (default: either, as the host address says).", [self](Args &a) {
		self(a)->svr->set_address_family(a.i(0) == 4 ? AF_INET : a.i(0) == 6 ? AF_INET6 : AF_UNSPEC);
		return Value::None();
	});
	S.method("set_ipv6_only", {{"on", "bool"}}, "None", "With true an IPv6 server does not also take IPv4 clients.", [self](Args &a) {
		self(a)->svr->set_ipv6_v6only(a.b(0));
		return Value::None();
	});
	S.method("set_trusted_proxies", {{"addresses", "list[str]"}}, "None", "Addresses of reverse proxies in front of the server: for requests from them, request.remote_addr is the client named in X-Forwarded-For.", [self](Args &a) {
		self(a)->svr->set_trusted_proxies(strsOf(a.v(0)));
		return Value::None();
	});
	S.method("set_workers", {{"count", "int"}}, "None", "How many connections the server serves at the same time (each waits for the program in turn). Call before start.", [self](Args &a) {
		if (a.i(0) < 1 || a.i(0) > 1024)
			throw ValueError("Http.Server.set_workers: count must be from 1 to 1024", a.line, a.col);
		size_t n = (size_t)a.i(0);
		self(a)->svr->new_task_queue = [n] { return new httplib::ThreadPool(n); };
		return Value::None();
	});
	S.method("set_tls_versions", {{"lowest", "TlsVersion"}, {"highest?", "TlsVersion"}}, "None", "Allow only TLS versions from lowest to highest (default: 1.2 and up). HTTPS servers only.", [self](Args &a) {
		auto *ssl = dynamic_cast<httplib::SSLServer *>(self(a)->svr.get());
		if (!ssl)
			throw ValueError("Http.Server.set_tls_versions: this is not an HTTPS server", a.line, a.col);
		if (a.has(1) && a.i(1) < a.i(0))
			throw ValueError("Http.Server.set_tls_versions: highest is lower than lowest", a.line, a.col);
		SSL_CTX_set_min_proto_version(static_cast<SSL_CTX *>(ssl->tls_context()), (int)a.i(0));
		SSL_CTX_set_max_proto_version(static_cast<SSL_CTX *>(ssl->tls_context()), a.has(1) ? (int)a.i(1) : 0);
		return Value::None();
	});
	S.method("update_certificates", {{"cert_pem", "str"}, {"key_pem", "str"}, {"client_ca_pem?", "str"}, {"key_password?", "str"}}, "None", "Replace the certificate of a running HTTPS server; new connections use it.", [self](Args &a) {
		auto *ssl = dynamic_cast<httplib::SSLServer *>(self(a)->svr.get());
		if (!ssl)
			throw ValueError("Http.Server.update_certificates: this is not an HTTPS server", a.line, a.col);
		std::string cp = a.s(0), kp = a.s(1), ca = a.has(2) ? a.s(2) : "", pw = a.has(3) ? a.s(3) : "";
		if (!ssl->update_certs_pem(cp.c_str(), kp.c_str(), a.has(2) ? ca.c_str() : nullptr, a.has(3) ? pw.c_str() : nullptr)) {
			ERR_clear_error();
			throw ValueError("Http.Server.update_certificates: the certificate, key or authority was not accepted", a.line, a.col);
		}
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
		s->accepting = false;
		if (s->serving) { // listen() sees it and returns; the thread is joined when the server is closed
			s->serving = false;
			programQueue().sources--;
		}
		s->svr->stop();
		return Value::None();
	});
	S.method("port", {}, "int", "The port the server listens on (0 before start).", [self](Args &a) { return Value::Int(self(a)->port); });
	S.method("is_running", {}, "bool", "True between start and stop.", [self](Args &a) { return Value::Bool(self(a)->serving); });
	S.method("is_tls", {}, "bool", "True for an HTTPS server.", [self](Args &a) { return Value::Bool(self(a)->tls); });

	registerWebSocket(m, S);
}
