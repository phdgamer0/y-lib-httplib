// HTTP client and server.
// Threads: cpp-httplib serves each connection on a worker thread, but the y-- VM may only be used from the thread
// that runs the program. So a worker never touches a y-- value: it puts the request in a queue and waits; the
// program's thread takes it out (in listen() or handle()), runs the handler, and hands the reply back.
#include "common.hpp"
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <openssl/pem.h>
#include <thread>
using namespace ymmlib;

// ---------------------------------------------------------------------------------------------- server state
struct Reply {
	int status = 200;
	std::string body, type = "text/plain; charset=utf-8";
	httplib::Headers headers;
};
struct Job {
	size_t route; // index into ServerState::handlers
	httplib::Request req;
	std::promise<Reply> done;
};
struct ServerState {
	std::unique_ptr<httplib::Server> svr;
	std::vector<Value> handlers; // only read and written on the program's thread
	Value errorHandler;
	bool hasErrorHandler = false;
	std::thread thread;
	std::mutex mu;
	std::condition_variable cv;
	std::deque<std::shared_ptr<Job>> jobs;
	int port = 0;
	bool tls = false;
};
static std::vector<ServerState *> &running() { // servers of this process that are serving: only used on the program's thread
	static std::vector<ServerState *> r;
	return r;
}
static Class *requestClass = nullptr;
static std::unique_ptr<Caller> callFn;

static Value headersDict(const httplib::Headers &h) {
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
static Value requestValue(const httplib::Request &r) {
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
	f["method"] = Value::String(r.method);
	f["path"] = Value::String(r.path);
	f["body"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	f["query"] = dictOf(query);
	f["params"] = dictOf(params);
	f["form"] = dictOf(form);
	f["files"] = dictOf(files);
	f["remote"] = Value::String(r.remote_addr);
	return v;
}
// what a handler returned -> a reply; a bad value raises
static Reply replyOf(const Value &v, const std::string &where) {
	Reply r;
	if (v.type == ValueType::NONE) {
		r.status = 204;
		return r;
	}
	if (v.type == ValueType::STRING) {
		r.body = v.asString();
		return r;
	}
	if (v.type != ValueType::DICT)
		throw TypeError(where + " must return a str, None, or a dict with \"status\", \"body\", \"type\", \"headers\"; got " + typeOf(v), 0, 0);
	for (const auto &kv : static_cast<DictObject *>(v.ref.get())->items) {
		std::string k = kv.first.type == ValueType::STRING ? kv.first.asString() : "";
		const Value &x = kv.second;
		if (k == "status" && x.type == ValueType::INT && x.asInt() >= 100 && x.asInt() <= 599)
			r.status = (int)x.asInt();
		else if (k == "body" && (x.type == ValueType::STRING || x.type == ValueType::LIST))
			r.body = dataOf(x, where, 0, 0);
		else if (k == "type" && x.type == ValueType::STRING)
			r.type = x.asString();
		else if (k == "headers" && x.type == ValueType::DICT) {
			for (const auto &h : static_cast<DictObject *>(x.ref.get())->items) {
				if (h.first.type != ValueType::STRING || h.second.type != ValueType::STRING)
					throw TypeError(where + ": \"headers\" must be a dict from str to str", 0, 0);
				r.headers.emplace(h.first.asString(), h.second.asString());
			}
		} else
			throw ValueError(where + ": bad reply entry \"" + k + "\" (use \"status\": int 100 to 599, \"body\": str or list[int], \"type\": str, \"headers\": dict)", 0, 0);
	}
	return r;
}
// run the handlers of the requests that wait, on the program's thread; returns how many
static int pump(ServerState *s, double waitSeconds) {
	int n = 0;
	for (;;) {
		std::shared_ptr<Job> job;
		{
			std::unique_lock<std::mutex> lk(s->mu);
			if (s->jobs.empty() && n == 0 && waitSeconds > 0)
				s->cv.wait_for(lk, std::chrono::duration<double>(waitSeconds));
			if (s->jobs.empty())
				return n;
			job = s->jobs.front();
			s->jobs.pop_front();
		}
		Reply r;
		std::string where = "the handler of " + job->req.method + " " + job->req.path;
		try {
			r = replyOf((*callFn)(s->handlers[job->route], {requestValue(job->req)}, 0, 0), where);
		} catch (const LangError &e) { // the program goes on; the client gets a 500
			fprintf(stderr, "[Http] %s failed: %s: %s\n", where.c_str(), e.type.c_str(), e.message.c_str());
			r = Reply{500, "Internal Server Error", "text/plain; charset=utf-8", {}};
		}
		job->done.set_value(std::move(r));
		n++;
	}
}
// run a blocking client call. While it waits, the servers of this same program keep answering, so a program can
// call its own server without a second thread of y-- code.
template <class F> static auto blocking(F f) -> decltype(f()) {
	if (running().empty())
		return f();
	auto fut = std::async(std::launch::async, f);
	while (fut.wait_for(std::chrono::milliseconds(2)) != std::future_status::ready)
		for (ServerState *s : std::vector<ServerState *>(running()))
			pump(s, 0);
	return fut.get();
}
static void stopServer(ServerState *s) {
	auto &r = running();
	r.erase(std::remove(r.begin(), r.end(), s), r.end());
	if (s->svr)
		s->svr->stop();
	{ // requests that still wait get an answer, or their workers would hang
		std::lock_guard<std::mutex> lk(s->mu);
		for (auto &j : s->jobs)
			j->done.set_value(Reply{503, "Server stopped", "text/plain; charset=utf-8", {}});
		s->jobs.clear();
	}
	if (s->thread.joinable())
		s->thread.join();
}

// ---------------------------------------------------------------------------------------------- client
struct Url {
	std::string base, path; // "https://host:port", "/path?query"
};
static Url parseUrl(const std::string &u, const std::string &fn, int l, int c) {
	size_t scheme = u.find("://");
	if (scheme == std::string::npos || (u.compare(0, 7, "http://") != 0 && u.compare(0, 8, "https://") != 0))
		throw ValueError(fn + ": the url must start with http:// or https://, got '" + u + "'", l, c);
	size_t slash = u.find_first_of("/?#", scheme + 3);
	Url out{u.substr(0, slash), slash == std::string::npos ? "/" : u.substr(slash)};
	if (out.base.size() == scheme + 3)
		throw ValueError(fn + ": the url has no host: '" + u + "'", l, c);
	if (out.path[0] != '/')
		out.path = "/" + out.path;
	size_t frag = out.path.find('#');
	if (frag != std::string::npos)
		out.path.resize(frag);
	return out;
}
struct Options { // the optional dict of a request, checked
	httplib::Headers headers;
	std::string body, type, user, password, token, caFile, caPem, certFile, keyFile, saveTo;
	std::vector<std::pair<std::string, std::string>> query;
	double timeout = 30;
	bool follow = true, verify = true, hasBody = false;
};
static void strMap(const Value &v, const std::string &fn, const char *key, int l, int c, const std::function<void(const std::string &, const std::string &)> &add) {
	if (v.type != ValueType::DICT)
		throw TypeError(fn + ": option \"" + key + "\" must be a dict", l, c);
	for (const auto &kv : static_cast<DictObject *>(v.ref.get())->items) {
		if (kv.first.type != ValueType::STRING)
			throw TypeError(fn + ": the keys of \"" + std::string(key) + "\" must be str", l, c);
		add(kv.first.asString(), kv.second.type == ValueType::STRING ? kv.second.asString() : valueToString(kv.second));
	}
}
static Options optionsOf(Args &a, size_t i, const std::string &fn) {
	Options o;
	if (!a.has(i))
		return o;
	for (const auto &kv : static_cast<DictObject *>(a.v(i).ref.get())->items) {
		std::string k = kv.first.type == ValueType::STRING ? kv.first.asString() : "";
		const Value &x = kv.second;
		auto str = [&](std::string &dst) {
			if (x.type != ValueType::STRING)
				throw TypeError(fn + ": option \"" + k + "\" must be a str", a.line, a.col);
			dst = x.asString();
		};
		auto flag = [&](bool &dst) {
			if (x.type != ValueType::BOOL)
				throw TypeError(fn + ": option \"" + k + "\" must be a bool", a.line, a.col);
			dst = x.asBool();
		};
		if (k == "headers")
			strMap(x, fn, "headers", a.line, a.col, [&](const std::string &n, const std::string &v) { o.headers.emplace(n, v); });
		else if (k == "query")
			strMap(x, fn, "query", a.line, a.col, [&](const std::string &n, const std::string &v) { o.query.push_back({n, v}); });
		else if (k == "body") {
			if (x.type != ValueType::STRING && x.type != ValueType::LIST)
				throw TypeError(fn + ": option \"body\" must be a str or list[int]", a.line, a.col);
			o.body = dataOf(x, fn, a.line, a.col);
			o.hasBody = true;
		} else if (k == "timeout") {
			if (x.type != ValueType::INT && x.type != ValueType::FLOAT)
				throw TypeError(fn + ": option \"timeout\" must be a number of seconds", a.line, a.col);
			o.timeout = x.type == ValueType::INT ? (double)x.asInt() : x.asFloat();
			if (o.timeout <= 0)
				throw ValueError(fn + ": option \"timeout\" must be greater than 0", a.line, a.col);
		} else if (k == "type") str(o.type);
		else if (k == "user") str(o.user);
		else if (k == "password") str(o.password);
		else if (k == "token") str(o.token);
		else if (k == "caFile") str(o.caFile);
		else if (k == "caPem") str(o.caPem);
		else if (k == "certFile") str(o.certFile);
		else if (k == "keyFile") str(o.keyFile);
		else if (k == "follow") flag(o.follow);
		else if (k == "verify") flag(o.verify);
		else
			throw ValueError(fn + ": unknown option \"" + k + "\" (use headers, query, body, type, timeout, follow, verify, caFile, caPem, user, password, token, certFile, keyFile)", a.line, a.col);
	}
	return o;
}
static Class *responseClass = nullptr;
static Value responseValue(const httplib::Response &r) {
	Value v = responseClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["status"] = Value::Int(r.status);
	f["ok"] = Value::Bool(r.status >= 200 && r.status < 300);
	f["reason"] = Value::String(r.reason);
	f["body"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	return v;
}
// one request; raises IOError (no connection, TLS failure) or TimeoutError
static Value request(Args &a, const std::string &fn, std::string method, const std::string &url, Options o, const httplib::UploadFormDataItems *form = nullptr) {
	Url u = parseUrl(url, fn, a.line, a.col);
	for (const auto &q : o.query)
		u.path += std::string(u.path.find('?') == std::string::npos ? "?" : "&") + httplib::encode_uri_component(q.first) + "=" + httplib::encode_uri_component(q.second);
	if (!o.type.empty())
		o.headers.emplace("Content-Type", o.type);
	else if (o.hasBody)
		o.headers.emplace("Content-Type", "text/plain; charset=utf-8");
	struct Out {
		httplib::Error err = httplib::Error::Success;
		httplib::Response res;
		bool got = false, fileError = false;
	};
	Out out = blocking([&]() {
		Out r;
		std::unique_ptr<httplib::Client> cli(o.certFile.empty() ? new httplib::Client(u.base) : new httplib::Client(u.base, o.certFile, o.keyFile));
		time_t sec = (time_t)o.timeout, usec = (time_t)((o.timeout - (double)sec) * 1e6);
		cli->set_connection_timeout(sec, usec);
		cli->set_read_timeout(sec, usec);
		cli->set_write_timeout(sec, usec);
		cli->set_follow_location(o.follow);
		cli->enable_server_certificate_verification(o.verify);
		if (!o.caFile.empty())
			cli->set_ca_cert_path(o.caFile);
		if (!o.caPem.empty())
			cli->load_ca_cert_store(o.caPem.data(), o.caPem.size());
		if (!o.user.empty())
			cli->set_basic_auth(o.user, o.password);
		if (!o.token.empty())
			cli->set_bearer_token_auth(o.token);
		httplib::Result res;
		if (form)
			res = cli->Post(u.path, o.headers, *form);
		else {
			httplib::Request req;
			req.method = method;
			req.path = u.path;
			req.headers = o.headers;
			req.body = o.body;
			std::ofstream file;
			if (!o.saveTo.empty()) {
				file.open(o.saveTo, std::ios::binary);
				if (!file) {
					r.fileError = true;
					return r;
				}
				req.content_receiver = [&file](const char *d, size_t n, size_t, size_t) { return (bool)file.write(d, (std::streamsize)n); };
			}
			res = cli->send(req);
		}
		r.err = res.error();
		if (res) {
			r.res = *res;
			r.got = true;
		}
		return r;
	});
	if (out.fileError)
		throw IOError(fn + ": cannot write '" + o.saveTo + "'", a.line, a.col);
	if (!out.got) {
		std::string why = httplib::to_string(out.err);
		if (out.err == httplib::Error::ConnectionTimeout || out.err == httplib::Error::Read)
			throw TimeoutError(fn + ": no answer from " + u.base + " within " + std::to_string(o.timeout) + " s (" + why + ")", a.line, a.col);
		throw IOError(fn + ": request to " + u.base + " failed: " + why + (out.err == httplib::Error::SSLServerVerification || out.err == httplib::Error::SSLConnection ? " (the server's certificate was not accepted; pass \"caFile\" or \"caPem\" for a private authority)" : ""), a.line, a.col);
	}
	return responseValue(out.res);
}

// ---------------------------------------------------------------------------------------------- registration
void registerHttp(Module &m) {
	callFn.reset(new Caller(m.caller()));
	const char *optDoc = " options is a dict: \"headers\" (dict), \"query\" (dict, added to the url), \"timeout\" (seconds, default 30), \"follow\" (follow redirects, default true), \"verify\" (check the server's certificate, default true), \"caFile\" / \"caPem\" (a private certificate authority), \"user\" + \"password\" (basic auth), \"token\" (bearer auth), \"certFile\" + \"keyFile\" (client certificate), and for the general Request also \"body\" and \"type\".";

	Class &R = m.cls("Response", "The answer to a request. Fields: status (int), ok (true for 200 to 299), reason (str), body (str), headers (dict, names in lower case).");
	responseClass = &R;
	R.method("bytes", {}, "list[int]", "The body as bytes, for content that is not text.", [](Args &a) { return bytesValue(a.self()->fields["body"].asString()); });
	R.method("header", {{"name", "str"}, {"fallback?", "str"}}, "str", "One header, by name in any case; fallback (default \"\") when it is absent.", [](Args &a) {
		std::string n = a.s(0);
		for (char &ch : n)
			ch = (char)tolower((unsigned char)ch);
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		auto it = items.find(Value::String(n));
		return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
	});

	m.fn("Request", {{"method", "str"}, {"url", "str"}, {"options?", "dict"}}, "Response", std::string("Send any request (\"GET\", \"POST\", \"PROPFIND\", ...). Raises IOError when there is no connection and TimeoutError when no answer comes; a 404 or 500 is a normal Response.") + optDoc, [](Args &a) {
		std::string method = a.s(0);
		for (char &ch : method)
			ch = (char)toupper((unsigned char)ch);
		return request(a, "Http.Request", method, a.s(1), optionsOf(a, 2, "Http.Request"));
	});
	for (const char *name : {"Get", "Head", "Delete", "Options"}) {
		std::string up = name, fn = std::string("Http.") + name;
		for (char &ch : up)
			ch = (char)toupper((unsigned char)ch);
		m.fn(name, {{"url", "str"}, {"options?", "dict"}}, "Response", up + " a url. See Request for the options.", [up, fn](Args &a) { return request(a, fn, up, a.s(0), optionsOf(a, 1, fn)); });
	}
	for (const char *name : {"Post", "Put", "Patch"}) {
		std::string up = name, fn = std::string("Http.") + name;
		for (char &ch : up)
			ch = (char)toupper((unsigned char)ch);
		m.fn(name, {{"url", "str"}, {"body?", "str | list[int]"}, {"type?", "str"}, {"options?", "dict"}}, "Response", up + " a body to a url. type is the content type (default \"text/plain; charset=utf-8\"; for JSON pass \"application/json\"). See Request for the options.", [up, fn](Args &a) {
			Options o = optionsOf(a, 3, fn);
			if (a.has(1)) {
				o.body = dataOf(a.v(1), fn, a.line, a.col);
				o.hasBody = true;
			}
			if (a.has(2))
				o.type = a.s(2);
			return request(a, fn, up, a.s(0), o);
		});
	}
	m.fn("PostForm", {{"url", "str"}, {"fields", "dict"}, {"files?", "dict"}, {"options?", "dict"}}, "Response", "POST a multipart form. fields is a dict from name to text; files is a dict from name to a path of a file to upload.", [](Args &a) {
		httplib::UploadFormDataItems items;
		strMap(a.v(1), "Http.PostForm", "fields", a.line, a.col, [&](const std::string &n, const std::string &v) { items.push_back({n, v, "", ""}); });
		if (a.has(2))
			strMap(a.v(2), "Http.PostForm", "files", a.line, a.col, [&](const std::string &n, const std::string &path) {
				std::ifstream in(path, std::ios::binary);
				if (!in)
					throw FileNotFoundError("Http.PostForm: cannot open '" + path + "'", a.line, a.col);
				std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
				size_t slash = path.find_last_of("/\\");
				items.push_back({n, content, slash == std::string::npos ? path : path.substr(slash + 1), "application/octet-stream"});
			});
		return request(a, "Http.PostForm", "POST", a.s(0), optionsOf(a, 3, "Http.PostForm"), &items);
	});
	m.fn("Download", {{"url", "str"}, {"path", "str"}, {"options?", "dict"}}, "Response", "GET a url and write the body to a file as it arrives (the Response's body is then empty).", [](Args &a) {
		Options o = optionsOf(a, 2, "Http.Download");
		o.saveTo = a.s(1);
		return request(a, "Http.Download", "GET", a.s(0), o);
	});
	m.fn("EncodeUrl", {{"text", "str"}}, "str", "Percent-encode a text for use inside a url (one path part or one query value).", [](Args &a) { return Value::String(httplib::encode_uri_component(a.s(0))); });
	m.fn("DecodeUrl", {{"text", "str"}}, "str", "The reverse of EncodeUrl.", [](Args &a) { return Value::String(httplib::decode_uri_component(a.s(0))); });
	m.fn("Json", {{"text", "str"}, {"status?", "int"}}, "dict", "A handler result: JSON text with content type application/json.", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 200)}, {"body", a.v(0)}, {"type", Value::String("application/json")}});
	});
	m.fn("Html", {{"text", "str"}, {"status?", "int"}}, "dict", "A handler result: an HTML page.", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 200)}, {"body", a.v(0)}, {"type", Value::String("text/html; charset=utf-8")}});
	});
	m.fn("Redirect", {{"url", "str"}, {"status?", "int"}}, "dict", "A handler result: send the client to another url (status default 302).", [](Args &a) {
		return dictOf({{"status", Value::Int(a.has(1) ? a.i(1) : 302)}, {"body", Value::String("")}, {"headers", dictOf({{"Location", a.v(0)}})}});
	});

	Class &Q = m.cls("ServerRequest", "What a handler receives. Fields: method, path, body (str), headers (dict, lower-case names), query (dict of the ?a=b part), params (dict of the :name parts of the route), form and files (multipart: files maps a name to {\"filename\", \"type\", \"content\"}), remote (the client's address).");
	requestClass = &Q;

	Class &S = m.cls("Server", "An HTTP or HTTPS server. Handlers are y-- functions that take a ServerRequest and return a str (sent as text/plain), None (204), or a dict with \"status\", \"body\", \"type\", \"headers\" (see Json, Html, Redirect). They run on the program's thread, one at a time, so they may use any variable.");
	S.resource([](void *p) {
		auto *s = static_cast<ServerState *>(p);
		stopServer(s);
		delete s;
	});
	S.ctor({{"certPem?", "str"}, {"keyPem?", "str"}}, "A plain HTTP server; with a certificate and its private key as PEM text (see the Crypto library) an HTTPS server.", [](Args &a) -> void * {
		auto *s = new ServerState;
		if (a.has(0) != a.has(1)) {
			delete s;
			throw ArgumentError("Http.Server: give both certPem and keyPem, or neither", a.line, a.col);
		}
		if (a.has(0)) {
			std::string cp = a.s(0), kp = a.s(1);
			BIO *cb = BIO_new_mem_buf(cp.data(), (int)cp.size()), *kb = BIO_new_mem_buf(kp.data(), (int)kp.size());
			X509 *cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
			EVP_PKEY *key = PEM_read_bio_PrivateKey(kb, nullptr, [](char *, int, int, void *) { return 0; }, nullptr);
			BIO_free(cb);
			BIO_free(kb);
			if (cert && key)
				s->svr.reset(new httplib::SSLServer(cert, key));
			bool ok = cert && key && s->svr->is_valid();
			X509_free(cert);
			EVP_PKEY_free(key);
			if (!ok) {
				delete s;
				throw ValueError(std::string("Http.Server: ") + (!cert ? "certPem is not a certificate in PEM form" : !key ? "keyPem is not an unencrypted private key in PEM form" : "the key does not belong to the certificate"), a.line, a.col);
			}
			s->tls = true;
		} else
			s->svr.reset(new httplib::Server);
		return s;
	});
	auto route = [&S](const char *name, const char *verb) {
		std::string v = verb;
		S.method(name, {{"pattern", "str"}, {"handler", "function"}}, "None", std::string("Answer ") + verb + " requests whose path matches pattern. A part \":name\" matches one path segment and arrives in request.params.", [v](Args &a) {
			auto *s = a.handle<ServerState>();
			size_t idx = s->handlers.size();
			s->handlers.push_back(a.v(1));
			auto h = [s, idx](const httplib::Request &req, httplib::Response &res) { // on a worker thread: no y-- value is touched here
				auto job = std::make_shared<Job>();
				job->route = idx;
				job->req = req;
				auto fut = job->done.get_future();
				{
					std::lock_guard<std::mutex> lk(s->mu);
					s->jobs.push_back(job);
				}
				s->cv.notify_one();
				if (fut.wait_for(std::chrono::seconds(60)) != std::future_status::ready) {
					res.status = 504;
					res.set_content("The program did not handle the request in 60 s (is it calling handle() or listen()?)", "text/plain; charset=utf-8");
					return;
				}
				Reply r = fut.get();
				res.status = r.status;
				for (const auto &kv : r.headers)
					res.set_header(kv.first, kv.second);
				res.set_content(r.body, r.type);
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
	S.method("mount", {{"urlPrefix", "str"}, {"folder", "str"}}, "None", "Serve the files of a folder under a url prefix (\"/\" for the whole site).", [](Args &a) {
		if (!a.handle<ServerState>()->svr->set_mount_point(a.s(0), a.s(1)))
			throw FileNotFoundError("Http.Server.mount: '" + a.s(1) + "' is not a folder", a.line, a.col);
		return Value::None();
	});
	S.method("maxBody", {{"bytes", "int"}}, "None", "Refuse request bodies larger than this (default 8 MB) with status 413.", [](Args &a) {
		if (a.i(0) < 0)
			throw ValueError("Http.Server.maxBody: bytes must not be negative", a.line, a.col);
		a.handle<ServerState>()->svr->set_payload_max_length((size_t)a.i(0));
		return Value::None();
	});
	S.method("start", {{"host", "str"}, {"port", "int"}}, "int", "Begin to accept connections and return the port (port 0 picks a free one). Requests wait until the program calls handle() or makes a request of its own.", [](Args &a) {
		auto *s = a.handle<ServerState>();
		if (s->thread.joinable())
			throw ValueError("Http.Server.start: the server was already started", a.line, a.col);
		if (a.i(1) < 0 || a.i(1) > 65535)
			throw ValueError("Http.Server.start: port must be from 0 to 65535, got " + std::to_string(a.i(1)), a.line, a.col);
		s->port = a.i(1) == 0 ? s->svr->bind_to_any_port(a.s(0)) : (s->svr->bind_to_port(a.s(0), (int)a.i(1)) ? (int)a.i(1) : -1);
		if (s->port <= 0)
			throw IOError("Http.Server.start: cannot listen on " + a.s(0) + ":" + std::to_string(a.i(1)) + " (in use, or not allowed)", a.line, a.col);
		httplib::Server *svr = s->svr.get();
		s->thread = std::thread([svr] { svr->listen_after_bind(); });
		svr->wait_until_ready();
		running().push_back(s);
		return Value::Int(s->port);
	});
	S.method("handle", {{"wait?", "float"}}, "int", "Run the handlers of the requests that arrived; wait up to wait seconds (default 0) for the first one. Returns how many ran. Call it in the program's main loop.", [](Args &a) {
		return Value::Int(pump(a.handle<ServerState>(), a.has(0) ? a.f(0) : 0));
	});
	S.method("listen", {{"host", "str"}, {"port", "int"}}, "None", "start, then handle requests until a handler calls stop(). Blocks.", [](Args &a) {
		auto *s = a.handle<ServerState>();
		if (s->thread.joinable())
			throw ValueError("Http.Server.listen: the server was already started", a.line, a.col);
		s->port = a.i(1) == 0 ? s->svr->bind_to_any_port(a.s(0)) : (s->svr->bind_to_port(a.s(0), (int)a.i(1)) ? (int)a.i(1) : -1);
		if (s->port <= 0)
			throw IOError("Http.Server.listen: cannot listen on " + a.s(0) + ":" + std::to_string(a.i(1)) + " (in use, or not allowed)", a.line, a.col);
		httplib::Server *svr = s->svr.get();
		s->thread = std::thread([svr] { svr->listen_after_bind(); });
		svr->wait_until_ready();
		running().push_back(s);
		while (std::find(running().begin(), running().end(), s) != running().end())
			pump(s, 0.05);
		return Value::None();
	});
	S.method("stop", {}, "None", "Stop accepting connections. Safe to call from a handler; listen() then returns.", [](Args &a) {
		auto *s = a.handle<ServerState>();
		auto &r = running();
		r.erase(std::remove(r.begin(), r.end(), s), r.end()); // listen() sees it and returns; the thread is joined on close
		s->svr->stop();
		return Value::None();
	});
	S.method("port", {}, "int", "The port the server listens on (0 before start).", [](Args &a) { return Value::Int(a.handle<ServerState>()->port); });
	S.method("isRunning", {}, "bool", "True between start and stop.", [](Args &a) { // our own list: the library's flag drops only when its thread has ended
		return Value::Bool(std::find(running().begin(), running().end(), a.handle<ServerState>()) != running().end());
	});
	S.method("isTls", {}, "bool", "True for an HTTPS server.", [](Args &a) { return Value::Bool(a.handle<ServerState>()->tls); });
}
