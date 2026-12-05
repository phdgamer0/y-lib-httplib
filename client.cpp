// HTTP client: one-call functions, the persistent Client, response streams and server-sent events.
#include "state.hpp"
#include <openssl/pem.h>
using namespace ymmlib;

struct Url {
	std::string base, path; // "https://host:port", "/path?query"
};
static Url parseUrl(const std::string &u, const std::string &fn, int l, int c, const char *schemes = "http") {
	bool ws = std::string(schemes) == "ws";
	const char *plain = ws ? "ws://" : "http://", *secure = ws ? "wss://" : "https://";
	if (u.compare(0, strlen(plain), plain) != 0 && u.compare(0, strlen(secure), secure) != 0)
		throw ValueError(fn + ": the url must start with " + plain + " or " + secure + ", got '" + u + "'", l, c);
	size_t scheme = u.find("://"), slash = u.find_first_of("/?#", scheme + 3);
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

struct Options { // the optional dict of a request or of a Client, checked
	httplib::Headers headers;
	std::string body, type, user, password, token, caFile, caPem, certFile, keyFile, certPem, keyPem, saveTo, proxy, proxyUser, proxyPassword, proxyToken, interface;
	std::vector<std::pair<std::string, std::string>> query;
	std::map<std::string, std::string> hostMap;
	double timeout = 30, maxTime = 0;
	long long maxBody = -1, family = 0;
	bool follow = true, verify = true, hasBody = false, digest = false, compress = false, decompress = true, noDelay = false, keepAlive = false, pathEncode = true;
	std::vector<std::string> given; // the keys that were written
	bool has(const char *k) const { return std::find(given.begin(), given.end(), k) != given.end(); }
};
static const char *OPTION_NAMES = "headers, query, body, type, timeout, maxTime, follow, verify, caFile, caPem, certFile, keyFile, certPem, keyPem, user, password, digest, token, proxy, proxyUser, proxyPassword, proxyToken, compress, decompress, interface, family, hostMap, noDelay, keepAlive, maxBody, pathEncode";
static void strMap(const Value &v, const std::string &fn, const char *key, int l, int c, const std::function<void(const std::string &, const std::string &)> &add) {
	if (v.type != ValueType::DICT)
		throw TypeError(fn + ": \"" + key + "\" must be a dict", l, c);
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
		auto seconds = [&](double &dst) {
			if (x.type != ValueType::INT && x.type != ValueType::FLOAT)
				throw TypeError(fn + ": option \"" + k + "\" must be a number of seconds", a.line, a.col);
			dst = x.type == ValueType::INT ? (double)x.asInt() : x.asFloat();
			if (dst <= 0)
				throw ValueError(fn + ": option \"" + k + "\" must be greater than 0", a.line, a.col);
		};
		auto whole = [&](long long &dst, long long lo) {
			if (x.type != ValueType::INT || x.asInt() < lo)
				throw TypeError(fn + ": option \"" + k + "\" must be an int of at least " + std::to_string(lo), a.line, a.col);
			dst = x.asInt();
		};
		if (k == "headers") strMap(x, fn, "headers", a.line, a.col, [&](const std::string &n, const std::string &v) { o.headers.emplace(n, v); });
		else if (k == "query") strMap(x, fn, "query", a.line, a.col, [&](const std::string &n, const std::string &v) { o.query.push_back({n, v}); });
		else if (k == "hostMap") strMap(x, fn, "hostMap", a.line, a.col, [&](const std::string &n, const std::string &v) { o.hostMap[n] = v; });
		else if (k == "body") {
			if (x.type != ValueType::STRING && x.type != ValueType::LIST)
				throw TypeError(fn + ": option \"body\" must be a str or list[int]", a.line, a.col);
			o.body = dataOf(x, fn, a.line, a.col);
			o.hasBody = true;
		} else if (k == "timeout") seconds(o.timeout);
		else if (k == "maxTime") seconds(o.maxTime);
		else if (k == "maxBody") whole(o.maxBody, 0);
		else if (k == "family") {
			whole(o.family, 4);
			if (o.family != 4 && o.family != 6)
				throw ValueError(fn + ": option \"family\" must be 4 or 6", a.line, a.col);
		} else if (k == "type") str(o.type);
		else if (k == "user") str(o.user);
		else if (k == "password") str(o.password);
		else if (k == "token") str(o.token);
		else if (k == "caFile") str(o.caFile);
		else if (k == "caPem") str(o.caPem);
		else if (k == "certFile") str(o.certFile);
		else if (k == "keyFile") str(o.keyFile);
		else if (k == "certPem") str(o.certPem);
		else if (k == "keyPem") str(o.keyPem);
		else if (k == "proxy") str(o.proxy);
		else if (k == "proxyUser") str(o.proxyUser);
		else if (k == "proxyPassword") str(o.proxyPassword);
		else if (k == "proxyToken") str(o.proxyToken);
		else if (k == "interface") str(o.interface);
		else if (k == "follow") flag(o.follow);
		else if (k == "verify") flag(o.verify);
		else if (k == "digest") flag(o.digest);
		else if (k == "compress") flag(o.compress);
		else if (k == "decompress") flag(o.decompress);
		else if (k == "noDelay") flag(o.noDelay);
		else if (k == "keepAlive") flag(o.keepAlive);
		else if (k == "pathEncode") flag(o.pathEncode);
		else
			throw ValueError(fn + ": unknown option \"" + k + "\" (use " + OPTION_NAMES + ")", a.line, a.col);
		o.given.push_back(k);
	}
	if (o.certFile.empty() != o.keyFile.empty() || o.certPem.empty() != o.keyPem.empty() || (!o.certFile.empty() && !o.certPem.empty()))
		throw ValueError(fn + ": a client certificate is \"certFile\" with \"keyFile\", or \"certPem\" with \"keyPem\"", a.line, a.col);
	if (o.digest && o.user.empty())
		throw ValueError(fn + ": option \"digest\" needs \"user\" and \"password\"", a.line, a.col);
	if ((!o.proxyUser.empty() || !o.proxyToken.empty()) && o.proxy.empty())
		throw ValueError(fn + ": proxy authentication needs \"proxy\": \"host:port\"", a.line, a.col);
	return o;
}
// the options that belong to a connection, set once on a client
static std::unique_ptr<httplib::Client> makeClient(const std::string &base, const Options &o, const std::string &fn, int l, int c) {
	std::unique_ptr<httplib::Client> cli;
	if (!o.certPem.empty()) {
		// the library reads a client certificate from files only: the PEM text goes through two private temporary files
		std::string paths[2];
		const std::string *texts[2] = {&o.certPem, &o.keyPem};
		for (int i = 0; i < 2; i++) {
			char name[] = "/tmp/ymm-http-XXXXXX";
			int fd = mkstemp(name); // created with mode 0600
			bool ok = fd >= 0 && write(fd, texts[i]->data(), texts[i]->size()) == (ssize_t)texts[i]->size();
			if (fd >= 0)
				close(fd);
			paths[i] = fd >= 0 ? name : "";
			if (!ok) {
				for (const auto &p : paths)
					if (!p.empty())
						unlink(p.c_str());
				throw IOError(fn + ": cannot write a temporary file for the client certificate", l, c);
			}
		}
		cli.reset(new httplib::Client(base, paths[0], paths[1]));
		unlink(paths[0].c_str());
		unlink(paths[1].c_str());
	} else
		cli.reset(o.certFile.empty() ? new httplib::Client(base) : new httplib::Client(base, o.certFile, o.keyFile));
	time_t sec = (time_t)o.timeout, usec = (time_t)((o.timeout - (double)sec) * 1e6);
	cli->set_connection_timeout(sec, usec);
	cli->set_read_timeout(sec, usec);
	cli->set_write_timeout(sec, usec);
	if (o.maxTime > 0)
		cli->set_max_timeout((time_t)(o.maxTime * 1000));
	cli->set_follow_location(o.follow);
	cli->enable_server_certificate_verification(o.verify);
	cli->set_compress(o.compress);
	cli->set_decompress(o.decompress);
	cli->set_tcp_nodelay(o.noDelay);
	cli->set_keep_alive(o.keepAlive);
	cli->set_path_encode(o.pathEncode);
	if (o.maxBody >= 0)
		cli->set_payload_max_length((size_t)o.maxBody);
	if (o.family)
		cli->set_address_family(o.family == 4 ? AF_INET : AF_INET6);
	if (!o.interface.empty())
		cli->set_interface(o.interface);
	if (!o.hostMap.empty())
		cli->set_hostname_addr_map(o.hostMap);
	if (!o.caFile.empty())
		cli->set_ca_cert_path(o.caFile);
	if (!o.caPem.empty())
		cli->load_ca_cert_store(o.caPem.data(), o.caPem.size());
	if (!o.user.empty()) {
		if (o.digest)
			cli->set_digest_auth(o.user, o.password);
		else
			cli->set_basic_auth(o.user, o.password);
	}
	if (!o.token.empty())
		cli->set_bearer_token_auth(o.token);
	if (!o.proxy.empty()) {
		size_t colon = o.proxy.rfind(':');
		int port = colon == std::string::npos ? 0 : atoi(o.proxy.c_str() + colon + 1);
		if (port <= 0 || port > 65535)
			throw ValueError(fn + ": option \"proxy\" must be \"host:port\", got '" + o.proxy + "'", l, c);
		cli->set_proxy(o.proxy.substr(0, colon), port);
		if (!o.proxyUser.empty())
			cli->set_proxy_basic_auth(o.proxyUser, o.proxyPassword);
		if (!o.proxyToken.empty())
			cli->set_proxy_bearer_token_auth(o.proxyToken);
	}
	return cli;
}
Class *responseClass = nullptr;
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
[[noreturn]] static void failRequest(Args &a, const std::string &fn, httplib::Error err, const std::string &base, double timeout) {
	std::string why = httplib::to_string(err);
	if (err == httplib::Error::ConnectionTimeout || err == httplib::Error::Read || err == httplib::Error::Timeout)
		throw TimeoutError(fn + ": no answer from " + base + " within " + std::to_string(timeout) + " s (" + why + ")", a.line, a.col);
	throw IOError(fn + ": request to " + base + " failed: " + why + (err == httplib::Error::SSLServerVerification || err == httplib::Error::SSLConnection ? " (the server's certificate was not accepted; pass \"caFile\" or \"caPem\" for a private authority)" : ""), a.line, a.col);
}
static std::string pathWithQuery(std::string path, const Options &o) {
	for (const auto &q : o.query)
		path += std::string(path.find('?') == std::string::npos ? "?" : "&") + httplib::encode_uri_component(q.first) + "=" + httplib::encode_uri_component(q.second);
	return path;
}
// one request on a client; raises IOError (no connection, TLS failure) or TimeoutError
static Value send(Args &a, const std::string &fn, httplib::Client &cli, const std::string &base, const std::string &method, std::string path, Options o, const httplib::UploadFormDataItems *form = nullptr) {
	path = pathWithQuery(path, o);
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
		httplib::Result res;
		if (form)
			res = cli.Post(path, o.headers, *form);
		else {
			httplib::Request req;
			req.method = method;
			req.path = path;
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
			res = cli.send(req);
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
	if (!out.got)
		failRequest(a, fn, out.err, base, o.timeout);
	return responseValue(out.res);
}
static Value request(Args &a, const std::string &fn, const std::string &method, const std::string &url, const Options &o, const httplib::UploadFormDataItems *form = nullptr) {
	Url u = parseUrl(url, fn, a.line, a.col);
	auto cli = makeClient(u.base, o, fn, a.line, a.col);
	return send(a, fn, *cli, u.base, method, u.path, o, form);
}
static httplib::UploadFormDataItems formItems(Args &a, size_t fields, size_t files, const std::string &fn) {
	httplib::UploadFormDataItems items;
	strMap(a.v(fields), fn, "fields", a.line, a.col, [&](const std::string &n, const std::string &v) { items.push_back({n, v, "", ""}); });
	if (a.has(files))
		strMap(a.v(files), fn, "files", a.line, a.col, [&](const std::string &n, const std::string &path) {
			std::ifstream in(path, std::ios::binary);
			if (!in)
				throw FileNotFoundError(fn + ": cannot open '" + path + "'", a.line, a.col);
			std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
			size_t slash = path.find_last_of("/\\");
			items.push_back({n, content, slash == std::string::npos ? path : path.substr(slash + 1), "application/octet-stream"});
		});
	return items;
}
static std::string upperCase(std::string s) {
	for (char &ch : s)
		ch = (char)toupper((unsigned char)ch);
	return s;
}

// ------------------------------------------------------------------------------------------- persistent client
struct ClientState {
	std::unique_ptr<httplib::Client> cli;
	std::string base;
	double timeout;
};
// per call, a persistent client takes only what belongs to one request
static Options callOptions(Args &a, size_t i, const std::string &fn) {
	Options o = optionsOf(a, i, fn);
	for (const auto &k : o.given)
		if (k != "headers" && k != "query" && k != "body" && k != "type")
			throw ValueError(fn + ": option \"" + k + "\" belongs to the connection: give it to Http.Client(...). A call takes headers, query, body, type", a.line, a.col);
	return o;
}

// ------------------------------------------------------------------------------------------- streams
struct StreamState {
	std::unique_ptr<httplib::Client> owned; // when made from a url
	httplib::Client *cli = nullptr;
	httplib::ClientImpl::StreamHandle handle;
	std::string base, pending, path, lastId; // pending: bytes read but not yet given out (server-sent events)
	httplib::Headers headers;
	double timeout = 30;
	bool ended = false, reconnect = false;
	int retryMs = 3000;
};
static bool openStream(StreamState *s, const std::string &method, const Options &o) {
	httplib::Headers h = s->headers;
	if (!s->lastId.empty())
		h.emplace("Last-Event-ID", s->lastId);
	std::string type = !o.type.empty() ? o.type : o.hasBody ? "text/plain; charset=utf-8" : "";
	s->handle = blocking([&] { return s->cli->open_stream(method, s->path, {}, h, o.body, type); });
	s->ended = false;
	return s->handle.is_valid();
}
// up to n more bytes; "" at the end of the body
static std::string readSome(Args &a, StreamState *s, size_t n, const std::string &fn) {
	if (s->ended)
		return "";
	std::string buf(n, '\0');
	ssize_t got = blocking([&] { return s->handle.read(&buf[0], n); });
	if (got < 0 || s->handle.has_read_error()) {
		httplib::Error e = s->handle.get_read_error();
		if (e == httplib::Error::Read || e == httplib::Error::Timeout || e == httplib::Error::ConnectionTimeout)
			throw TimeoutError(fn + ": nothing arrived from " + s->base + " within " + std::to_string(s->timeout) + " s", a.line, a.col);
		throw IOError(fn + ": the stream from " + s->base + " broke: " + httplib::to_string(e), a.line, a.col);
	}
	if (got == 0)
		s->ended = true;
	buf.resize((size_t)got);
	return buf;
}

void registerClient(Module &m) {
	const char *optDoc = " options is a dict; connection: \"timeout\" (seconds per step, default 30), \"maxTime\" (seconds for the whole request), \"follow\" (follow redirects, default true), \"verify\" (check the server's certificate, default true), \"caFile\" / \"caPem\" (a private certificate authority), \"certFile\" + \"keyFile\" or \"certPem\" + \"keyPem\" (client certificate), \"user\" + \"password\" (basic auth; with \"digest\": true digest auth), \"token\" (bearer auth), \"proxy\": \"host:port\" with \"proxyUser\" + \"proxyPassword\" or \"proxyToken\", \"compress\" (compress the request body), \"decompress\" (default true), \"interface\" (local network interface), \"family\" (4 or 6), \"hostMap\" (dict from host name to address), \"noDelay\", \"keepAlive\", \"maxBody\" (largest accepted answer in bytes), \"pathEncode\"; per request: \"headers\" (dict), \"query\" (dict, added to the url), \"body\", \"type\".";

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
		return request(a, "Http.Request", upperCase(a.s(0)), a.s(1), optionsOf(a, 2, "Http.Request"));
	});
	for (const char *name : {"Get", "Head", "Delete", "Options"}) {
		std::string up = upperCase(name), fn = std::string("Http.") + name;
		m.fn(name, {{"url", "str"}, {"options?", "dict"}}, "Response", up + " a url. See Request for the options.", [up, fn](Args &a) { return request(a, fn, up, a.s(0), optionsOf(a, 1, fn)); });
	}
	for (const char *name : {"Post", "Put", "Patch"}) {
		std::string up = upperCase(name), fn = std::string("Http.") + name;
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
		auto items = formItems(a, 1, 2, "Http.PostForm");
		return request(a, "Http.PostForm", "POST", a.s(0), optionsOf(a, 3, "Http.PostForm"), &items);
	});
	m.fn("Download", {{"url", "str"}, {"path", "str"}, {"options?", "dict"}}, "Response", "GET a url and write the body to a file as it arrives (the Response's body is then empty).", [](Args &a) {
		Options o = optionsOf(a, 2, "Http.Download");
		o.saveTo = a.s(1);
		return request(a, "Http.Download", "GET", a.s(0), o);
	});
	m.fn("EncodeUrl", {{"text", "str"}}, "str", "Percent-encode a text for use inside a url (one path part or one query value).", [](Args &a) { return Value::String(httplib::encode_uri_component(a.s(0))); });
	m.fn("DecodeUrl", {{"text", "str"}}, "str", "The reverse of EncodeUrl.", [](Args &a) { return Value::String(httplib::decode_uri_component(a.s(0))); });
	m.fn("Range", {{"first", "int"}, {"last?", "int"}}, "str", "The value of a Range header for bytes first to last (to the end when last is absent; a negative first means the last -first bytes). Use it as {\"headers\": {\"Range\": Http.Range(0, 99)}}; the answer has status 206.", [](Args &a) {
		if (a.has(1) && a.i(1) < a.i(0))
			throw ValueError("Http.Range: last is before first", a.line, a.col);
		return Value::String("bytes=" + (a.i(0) < 0 ? std::to_string(a.i(0)) : std::to_string(a.i(0)) + "-" + (a.has(1) ? std::to_string(a.i(1)) : "")));
	});
	m.fn("Features", {}, "list[str]", "What this build of the library can do: \"tls\", and the compressions \"gzip\", \"brotli\", \"zstd\".", [](Args &) {
		std::vector<Value> f{Value::String("tls")};
#ifdef CPPHTTPLIB_ZLIB_SUPPORT
		f.push_back(Value::String("gzip"));
#endif
#ifdef CPPHTTPLIB_BROTLI_SUPPORT
		f.push_back(Value::String("brotli"));
#endif
#ifdef CPPHTTPLIB_ZSTD_SUPPORT
		f.push_back(Value::String("zstd"));
#endif
		return Value::List(f);
	});

	Class &C = m.cls("Client", "A connection to one server that stays open between requests, with its options set once. Paths are given without the host: client.Get(\"/items\").");
	C.resource([](void *p) { delete static_cast<ClientState *>(p); });
	C.ctor({{"baseUrl", "str"}, {"options?", "dict"}}, std::string("baseUrl is \"http://host\" or \"https://host:port\". \"headers\" here are sent with every request.") + optDoc, [](Args &a) -> void * {
		Url u = parseUrl(a.s(0), "Http.Client", a.line, a.col);
		Options o = optionsOf(a, 1, "Http.Client");
		for (const char *k : {"body", "type", "query"})
			if (o.has(k))
				throw ValueError(std::string("Http.Client: option \"") + k + "\" belongs to one request, not to the connection", a.line, a.col);
		if (!o.has("keepAlive"))
			o.keepAlive = true;
		auto cli = makeClient(u.base, o, "Http.Client", a.line, a.col);
		cli->set_default_headers(o.headers);
		return new ClientState{std::move(cli), u.base, o.timeout};
	});
	C.method("Request", {{"method", "str"}, {"path", "str"}, {"options?", "dict"}}, "Response", "Send any request on this connection. A call's options are \"headers\", \"query\", \"body\", \"type\".", [](Args &a) {
		auto *s = a.handle<ClientState>();
		Options o = callOptions(a, 2, "Http.Client.Request");
		o.timeout = s->timeout;
		return send(a, "Http.Client.Request", *s->cli, s->base, upperCase(a.s(0)), a.s(1), o);
	});
	for (const char *name : {"Get", "Head", "Delete", "Options"}) {
		std::string up = upperCase(name), fn = std::string("Http.Client.") + name;
		C.method(name, {{"path", "str"}, {"options?", "dict"}}, "Response", up + " a path on this connection.", [up, fn](Args &a) {
			auto *s = a.handle<ClientState>();
			Options o = callOptions(a, 1, fn);
			o.timeout = s->timeout;
			return send(a, fn, *s->cli, s->base, up, a.s(0), o);
		});
	}
	for (const char *name : {"Post", "Put", "Patch"}) {
		std::string up = upperCase(name), fn = std::string("Http.Client.") + name;
		C.method(name, {{"path", "str"}, {"body?", "str | list[int]"}, {"type?", "str"}, {"options?", "dict"}}, "Response", up + " a body to a path on this connection.", [up, fn](Args &a) {
			auto *s = a.handle<ClientState>();
			Options o = callOptions(a, 3, fn);
			o.timeout = s->timeout;
			if (a.has(1)) {
				o.body = dataOf(a.v(1), fn, a.line, a.col);
				o.hasBody = true;
			}
			if (a.has(2))
				o.type = a.s(2);
			return send(a, fn, *s->cli, s->base, up, a.s(0), o);
		});
	}
	C.method("PostForm", {{"path", "str"}, {"fields", "dict"}, {"files?", "dict"}, {"options?", "dict"}}, "Response", "POST a multipart form on this connection.", [](Args &a) {
		auto *s = a.handle<ClientState>();
		auto items = formItems(a, 1, 2, "Http.Client.PostForm");
		Options o = callOptions(a, 3, "Http.Client.PostForm");
		o.timeout = s->timeout;
		return send(a, "Http.Client.PostForm", *s->cli, s->base, "POST", a.s(0), o, &items);
	});
	C.method("Download", {{"path", "str"}, {"file", "str"}, {"options?", "dict"}}, "Response", "GET a path and write the body to a file as it arrives.", [](Args &a) {
		auto *s = a.handle<ClientState>();
		Options o = callOptions(a, 2, "Http.Client.Download");
		o.timeout = s->timeout;
		o.saveTo = a.s(1);
		return send(a, "Http.Client.Download", *s->cli, s->base, "GET", a.s(0), o);
	});
	C.method("isConnected", {}, "bool", "True while the connection of the last request is still open.", [](Args &a) { return Value::Bool(a.handle<ClientState>()->cli->is_socket_open() != 0); });
	C.method("host", {}, "str", "The server's host name.", [](Args &a) { return Value::String(a.handle<ClientState>()->cli->host()); });
	C.method("port", {}, "int", "The server's port.", [](Args &a) { return Value::Int(a.handle<ClientState>()->cli->port()); });

	Class &T = m.cls("ResponseStream", "The answer to a request whose body is read piece by piece. Fields: status, ok, headers. Made by Http.Stream.");
	T.resource([](void *p) { delete static_cast<StreamState *>(p); });
	Class *tp = &T;
	auto makeStream = [](Args &a, const std::string &fn, const std::string &method, const std::string &url, const Options &o, Class *cls, bool events) {
		Url u = parseUrl(url, fn, a.line, a.col);
		std::unique_ptr<StreamState> s(new StreamState);
		s->owned = makeClient(u.base, o, fn, a.line, a.col);
		s->cli = s->owned.get();
		s->base = u.base;
		s->path = pathWithQuery(u.path, o);
		s->headers = o.headers;
		s->timeout = o.timeout;
		if (events)
			s->headers.emplace("Accept", "text/event-stream");
		if (!openStream(s.get(), method, o))
			failRequest(a, fn, s->handle.error, u.base, o.timeout);
		int status = s->handle.response->status;
		Value headers = headersDict(s->handle.response->headers);
		StreamState *raw = s.release();
		Value v = cls->make(raw);
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["status"] = Value::Int(status);
		f["ok"] = Value::Bool(status >= 200 && status < 300);
		f["headers"] = headers;
		return std::make_pair(v, raw);
	};
	m.fn("Stream", {{"url", "str"}, {"options?", "dict"}, {"method?", "str"}}, "ResponseStream", "Send a request (default GET) and return as soon as the headers arrive; the body is then read with read(). For large or endless answers.", [makeStream, tp](Args &a) {
		Options o = optionsOf(a, 1, "Http.Stream");
		return makeStream(a, "Http.Stream", a.has(2) ? upperCase(a.s(2)) : "GET", a.s(0), o, tp, false).first;
	});
	T.method("read", {{"size?", "int"}}, "str", "The next piece of the body, up to size bytes (default 8192). \"\" at the end.", [](Args &a) {
		if (a.has(0) && (a.i(0) < 1 || a.i(0) > (1 << 26)))
			throw ValueError("Http.ResponseStream.read: size must be from 1 to 67108864", a.line, a.col);
		return Value::String(readSome(a, a.handle<StreamState>(), a.has(0) ? (size_t)a.i(0) : 8192, "Http.ResponseStream.read"));
	});
	T.method("readBytes", {{"size?", "int"}}, "list[int]", "The next piece of the body as bytes. An empty list at the end.", [](Args &a) {
		if (a.has(0) && (a.i(0) < 1 || a.i(0) > (1 << 26)))
			throw ValueError("Http.ResponseStream.readBytes: size must be from 1 to 67108864", a.line, a.col);
		return bytesValue(readSome(a, a.handle<StreamState>(), a.has(0) ? (size_t)a.i(0) : 8192, "Http.ResponseStream.readBytes"));
	});
	T.method("readAll", {}, "str", "The rest of the body.", [](Args &a) {
		auto *s = a.handle<StreamState>();
		std::string all, piece;
		while (!(piece = readSome(a, s, 65536, "Http.ResponseStream.readAll")).empty())
			all += piece;
		return Value::String(all);
	});
	T.method("ended", {}, "bool", "True once the whole body was read.", [](Args &a) { return Value::Bool(a.handle<StreamState>()->ended); });

	Class &E = m.cls("EventStream", "Server-sent events from a url. Fields: status, ok, headers. Made by Http.Events.");
	E.resource([](void *p) { delete static_cast<StreamState *>(p); });
	Class *ep = &E;
	m.fn("Events", {{"url", "str"}, {"options?", "dict"}, {"reconnect?", "bool"}}, "EventStream", "Open a stream of server-sent events (text/event-stream). With reconnect true, a stream that ends is opened again from the last event id.", [makeStream, ep](Args &a) {
		Options o = optionsOf(a, 1, "Http.Events");
		auto made = makeStream(a, "Http.Events", "GET", a.s(0), o, ep, true);
		made.second->reconnect = a.has(2) && a.b(2);
		return made.first;
	});
	E.method("next", {}, "dict", "The next event: {\"event\": str (\"message\" unless the server names one), \"data\": str, \"id\": str}. None when the stream has ended. Waits for an event; raises TimeoutError after the \"timeout\" option.", [](Args &a) {
		auto *s = a.handle<StreamState>();
		std::string event = "message", data, id = s->lastId;
		bool any = false;
		for (;;) {
			size_t nl = s->pending.find('\n');
			if (nl == std::string::npos) {
				std::string more = readSome(a, s, 4096, "Http.EventStream.next");
				if (more.empty()) {
					if (!s->reconnect)
						return Value::None();
					std::this_thread::sleep_for(std::chrono::milliseconds(s->retryMs));
					if (!openStream(s, "GET", Options()))
						throw IOError("Http.EventStream.next: cannot reconnect to " + s->base, a.line, a.col);
					s->pending.clear();
					continue;
				}
				s->pending += more;
				continue;
			}
			std::string line = s->pending.substr(0, nl);
			s->pending.erase(0, nl + 1);
			if (!line.empty() && line.back() == '\r')
				line.pop_back();
			if (line.empty()) { // a blank line ends one event
				if (!any)
					continue;
				if (!data.empty() && data.back() == '\n')
					data.pop_back();
				s->lastId = id;
				return dictOf({{"event", Value::String(event)}, {"data", Value::String(data)}, {"id", Value::String(id)}});
			}
			if (line[0] == ':')
				continue; // a comment, used as a keep-alive
			size_t colon = line.find(':');
			std::string field = line.substr(0, colon), value = colon == std::string::npos ? "" : line.substr(colon + 1);
			if (!value.empty() && value[0] == ' ')
				value.erase(0, 1);
			if (field == "event") event = value, any = true;
			else if (field == "data") data += value + "\n", any = true;
			else if (field == "id") id = value, any = true;
			else if (field == "retry" && atoi(value.c_str()) > 0) s->retryMs = atoi(value.c_str());
		}
	});
	E.method("lastId", {}, "str", "The id of the last event received.", [](Args &a) { return Value::String(a.handle<StreamState>()->lastId); });
}
