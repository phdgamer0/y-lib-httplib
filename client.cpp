// HTTP client: Http.get(...) for scripts, Http.Client for a session (keep-alive, TLS, redirects), streams and server-sent events.
// A call parks the task while it waits, so a server of the same program (or other tasks) keeps running.
#include "http.hpp"
#include "wire.hpp"
#include <algorithm>
#include <fstream>
using namespace ymmlib;
using clk = std::chrono::steady_clock;

Class *responseClass = nullptr;

struct Cfg {
	Hdrs headers;
	std::string user, password, token, caPem, caFile, certPem, keyPem;
	double timeout = 30, connectTimeout = -1;
	size_t maxBody = 256u << 20;
	bool follow = true, verify = true;
	int maxRedirects = 5, family = 0, minTls = 0, maxTls = 0;
};
struct Result {
	int status = 0;
	std::string reason, body, version;
	Hdrs headers;
};
struct ClientState {
	std::string base, scheme, host, prefix;
	int port = 80;
	bool tls = false;
	Cfg cfg;
	std::unique_ptr<net::Conn> conn;
	std::shared_ptr<net::TlsContext> tctx;
	std::string tctxKey;
	std::string connHost; // host:port the open connection goes to
};
using ClientP = std::shared_ptr<ClientState>;
struct NetFail {
	bool timeout;
	std::string text;
};
static clk::time_point after(double s) { return s < 0 ? clk::time_point::max() : clk::now() + std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(s)); }

static std::shared_ptr<net::TlsContext> tlsFor(ClientState &c) {
	std::string key = std::to_string(c.cfg.verify) + "|" + c.cfg.caPem + "|" + c.cfg.caFile + "|" + c.cfg.certPem + "|" + std::to_string(c.cfg.minTls) + std::to_string(c.cfg.maxTls);
	if (!c.tctx || key != c.tctxKey) {
		std::string err;
		c.tctx = net::make_client_ctx(c.cfg.verify, c.cfg.caPem, c.cfg.caFile, c.cfg.minTls, c.cfg.maxTls, c.cfg.certPem, c.cfg.keyPem, err);
		if (!c.tctx)
			throw NetFail{false, err};
		c.tctxKey = key;
	}
	return c.tctx;
}
static void ensureConn(ClientState &c, const std::string &scheme, const std::string &host, int port, bool &reused) {
	std::string key = scheme + "://" + host + ":" + std::to_string(port);
	reused = false;
	if (c.conn && c.connHost == key && c.conn->fd >= 0) {
		reused = true;
		return;
	}
	c.conn.reset();
	std::string err;
	bool to = false;
	auto conn = net::connect_tcp(host, port, c.cfg.connectTimeout >= 0 ? c.cfg.connectTimeout : c.cfg.timeout, err, to, c.cfg.family);
	if (!conn)
		throw NetFail{to, err};
	if (scheme == "https") {
		auto ctx = tlsFor(c);
		conn->deadline = after(c.cfg.timeout);
		if (!net::tls_client(*conn, *ctx, host, c.cfg.verify)) {
			bool t = conn->timed;
			throw NetFail{t, "TLS to " + host + " failed: " + (t ? "timed out" : conn->why)};
		}
		conn->deadline = clk::time_point::max();
	}
	c.conn = std::move(conn);
	c.connHost = key;
}
static std::string requestBytes(const ClientState &c, const std::string &method, const Url &u, const Hdrs &extra, const std::string &body, bool hasBody) {
	std::string r = method + " " + u.path + " HTTP/1.1\r\n";
	bool defPort = (u.scheme == "http" && u.port == 80) || (u.scheme == "https" && u.port == 443);
	r += "Host: " + (u.ipv6 ? "[" + u.host + "]" : u.host) + (defPort ? "" : ":" + std::to_string(u.port)) + "\r\n";
	auto has = [&](const char *n) { return extra.find(n) || c.cfg.headers.find(n); };
	if (!has("user-agent"))
		r += "User-Agent: y--http\r\n";
	if (!has("accept"))
		r += "Accept: */*\r\n";
#ifdef YHTTP_ZLIB
	if (!has("accept-encoding"))
		r += "Accept-Encoding: gzip\r\n";
#endif
	if (!c.cfg.token.empty() && !has("authorization"))
		r += "Authorization: Bearer " + c.cfg.token + "\r\n";
	else if (!c.cfg.user.empty() && !has("authorization"))
		r += "Authorization: Basic " + base64(c.cfg.user + ":" + c.cfg.password) + "\r\n";
	for (const auto &kv : c.cfg.headers.v)
		if (!extra.find(lowerStr(kv.first)))
			r += kv.first + ": " + kv.second + "\r\n";
	for (const auto &kv : extra.v)
		r += kv.first + ": " + kv.second + "\r\n";
	if (hasBody || method == "POST" || method == "PUT" || method == "PATCH")
		r += "Content-Length: " + std::to_string(body.size()) + "\r\n";
	r += "\r\n";
	return r;
}
// one exchange on the open connection. `keepOpen` says whether the connection can be used again.
static Result exchange(ClientState &c, const std::string &method, const Url &u, const Hdrs &extra, const std::string &body, bool &keepOpen) {
	std::string head = requestBytes(c, method, u, extra, body, !body.empty());
	net::Conn &cn = *c.conn;
	cn.idle = c.cfg.timeout < 0 ? -1 : c.cfg.timeout;
	cn.deadline = after(c.cfg.timeout);
	cn.timed = false;
	std::string out = head;
	out += body;
	if (!cn.write_all(out.data(), out.size()))
		throw NetFail{cn.timed, cn.timed ? "the request timed out" : "cannot send the request: " + (cn.why.empty() ? "connection closed" : cn.why)};
	ParkStream st{&cn};
	beast::flat_buffer buf;
	http::response_parser<http::string_body> p;
	p.body_limit((std::uint64_t)c.cfg.maxBody);
	p.header_limit(1u << 16);
	if (method == "HEAD")
		p.skip(true);
	bec ec;
	http::read(st, buf, p, ec);
	if (ec) {
		bool t = ec == beast::error::timeout;
		throw NetFail{t, t ? "the response timed out" : ec == http::error::end_of_stream || ec == boost::asio::error::eof ? "the connection closed before the answer (end of stream)" : "bad response: " + ec.message()};
	}
	auto &m = p.get();
	Result r;
	r.status = (int)m.result_int();
	r.reason = std::string(m.reason());
	r.version = m.version() == 11 ? "HTTP/1.1" : "HTTP/1.0";
	for (const auto &f : m)
		r.headers.add(std::string(f.name_string()), std::string(f.value()));
	r.body = std::move(m.body());
	keepOpen = m.keep_alive() && !p.need_eof();
	if (lowerStr(r.headers.get("content-encoding")) == "gzip") {
		bool ok;
		std::string d = gunzip(r.body, ok);
		if (ok) {
			r.body = d;
			r.headers.v.erase(std::remove_if(r.headers.v.begin(), r.headers.v.end(), [](const std::pair<std::string, std::string> &kv) { auto l = lowerStr(kv.first); return l == "content-encoding" || l == "content-length"; }), r.headers.v.end());
		}
	}
	cn.deadline = clk::time_point::max();
	return r;
}
static std::string resolveLocation(const Url &from, const std::string &loc) {
	if (loc.find("://") != std::string::npos)
		return loc;
	std::string base = from.scheme + "://" + (from.ipv6 ? "[" + from.host + "]" : from.host) + ((from.scheme == "http" && from.port == 80) || (from.scheme == "https" && from.port == 443) ? "" : ":" + std::to_string(from.port));
	if (!loc.empty() && loc[0] == '/')
		return base + loc;
	std::string dir = from.path.substr(0, from.path.find('?'));
	dir = dir.substr(0, dir.rfind('/') + 1);
	return base + dir + loc;
}
static Result perform(ClientState &c, std::string method, const std::string &url, Hdrs extra, std::string body, int l, int ln, bool &keepOpenOut) {
	(void)l;
	(void)ln;
	std::string cur = url;
	for (int hop = 0;; hop++) {
		Url u;
		if (!parseUrl(cur, u) || (u.scheme != "http" && u.scheme != "https"))
			throw ValueError("Http: '" + cur + "' is not an http or https url", 0, 0);
		for (const auto &kv : extra.v)
			if (!validHeaderName(kv.first) || !validHeaderValue(kv.second))
				throw ValueError("Http: the header '" + kv.first + "' has a bad name or a value with a line break", 0, 0);
		Result r;
		bool keep = false;
		for (int attempt = 0;; attempt++) {
			bool reused = false;
			ensureConn(c, u.scheme, u.host, u.port, reused);
			try {
				r = exchange(c, method, u, extra, body, keep);
				break;
			} catch (const NetFail &f) {
				c.conn.reset();
				if (reused && attempt == 0 && !f.timeout && (method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "DELETE" || method == "PUT")) // a kept connection the server had closed
					continue;
				throw;
			}
		}
		keepOpenOut = keep;
		if (!keep)
			c.conn.reset();
		if (c.cfg.follow && hop < c.cfg.maxRedirects && (r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308) && r.headers.find("location")) {
			std::string next = resolveLocation(u, r.headers.get("location"));
			Url nu;
			if (!parseUrl(next, nu) || (nu.scheme != "http" && nu.scheme != "https"))
				return r;
			if (r.status == 303 || ((r.status == 301 || r.status == 302) && method == "POST")) {
				method = method == "HEAD" ? "HEAD" : "GET";
				body.clear();
				extra.v.erase(std::remove_if(extra.v.begin(), extra.v.end(), [](const std::pair<std::string, std::string> &kv) { auto name = lowerStr(kv.first); return name == "content-type" || name == "content-length"; }), extra.v.end());
			}
			if (nu.host != u.host || nu.port != u.port || nu.scheme != u.scheme) { // another place: the credentials stay here
				extra.v.erase(std::remove_if(extra.v.begin(), extra.v.end(), [](const std::pair<std::string, std::string> &kv) { auto name = lowerStr(kv.first); return name == "authorization" || name == "cookie"; }), extra.v.end());
				if (u.scheme == "https" && nu.scheme == "http")
					return r; // never downgrade to plain text
			}
			cur = next;
			continue;
		}
		return r;
	}
}

// ---- values
static Value responseValue(const Result &r) {
	Value v = responseClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["status"] = Value::Int(r.status);
	f["ok"] = Value::Bool(r.status >= 200 && r.status < 300);
	f["reason"] = Value::String(r.reason);
	f["body"] = Value::String(r.body);
	f["text"] = Value::String(r.body);
	f["headers"] = headersDict(r.headers);
	f["trailers"] = Value::Dict(ValueMap());
	f["location"] = Value::String(r.headers.get("location"));
	f["version"] = Value::String(r.version);
	return v;
}
static std::string withQuery(const std::string &path, const Value *q, const std::string &fn, int l, int c) {
	if (!q || q->type != ValueType::DICT)
		return path;
	std::string out;
	for (const auto &kv : pairsOf(*q, fn, l, c))
		out += std::string(out.empty() ? "" : "&") + urlEncode(kv.first) + "=" + urlEncode(kv.second);
	return out.empty() ? path : path + (path.find('?') == std::string::npos ? "?" : "&") + out;
}
static Hdrs headersOf(const Value *v, const std::string &fn, int l, int c) {
	Hdrs h;
	if (v && v->type == ValueType::DICT)
		for (const auto &kv : pairsOf(*v, fn, l, c))
			h.add(kv.first, kv.second);
	return h;
}
[[noreturn]] static void fail(const NetFail &f, const std::string &fn, int l, int c) {
	if (f.timeout)
		throw TimeoutError(fn + ": " + f.text, l, c);
	throw IOError(fn + ": " + f.text, l, c);
}
static Value run(ClientState &cs, const std::string &fn, const std::string &method, const std::string &url, Hdrs h, std::string body, Args &a) {
	for (const auto &kv : h.v)
		if (!validHeaderName(kv.first) || !validHeaderValue(kv.second))
			throw ValueError(fn + ": the header '" + kv.first + "' has a bad name or a value with a line break", a.line, a.col);
	Result r;
	bool keepOpen;
	try {
		r = perform(cs, method, url, std::move(h), std::move(body), a.line, a.col, keepOpen);
	} catch (const NetFail &f) {
		fail(f, fn, a.line, a.col);
	}
	return responseValue(r);
}
static std::string fullUrl(const ClientState &c, const std::string &path, const std::string &fn, int l, int cc) {
	if (path.find("://") != std::string::npos)
		return path;
	if (path.empty() || path[0] != '/')
		throw ValueError(fn + ": the path starts with \"/\" (got '" + path + "')", l, cc);
	return c.base + c.prefix + path;
}
static void setBase(ClientState &c, const std::string &url, const std::string &fn, int l, int cc) {
	Url u;
	if (!parseUrl(url, u) || (u.scheme != "http" && u.scheme != "https"))
		throw ValueError(fn + ": '" + url + "' is not an http or https url", l, cc);
	c.scheme = u.scheme;
	c.host = u.host;
	c.port = u.port;
	c.tls = u.scheme == "https";
	bool defPort = (u.scheme == "http" && u.port == 80) || (u.scheme == "https" && u.port == 443);
	c.base = u.scheme + "://" + (u.ipv6 ? "[" + u.host + "]" : u.host) + (defPort ? "" : ":" + std::to_string(u.port));
	c.prefix = u.path == "/" ? "" : u.path;
	while (!c.prefix.empty() && c.prefix.back() == '/')
		c.prefix.pop_back();
	if (!u.user.empty()) {
		c.cfg.user = u.user;
		c.cfg.password = u.password;
	}
}

// ---- streams: the body piece by piece
struct StreamState {
	ClientState cs; // its own connection
	ParkStream st{nullptr};
	beast::flat_buffer buf;
	http::response_parser<http::buffer_body> p;
	bool ended = false, started = false;
	std::string pending; // events: text not yet a whole event
	Result head;
	double timeout = 30;
};
using StreamP = std::shared_ptr<StreamState>;
static StreamP openStream(ClientP &cp, const std::string &fn, const std::string &url, const Hdrs &h, Args &a) {
	auto s = std::make_shared<StreamState>();
	s->cs.cfg = cp->cfg;
	s->cs.base = cp->base;
	s->timeout = cp->cfg.timeout;
	Url u;
	if (!parseUrl(url, u))
		throw ValueError(fn + ": bad url", a.line, a.col);
	try {
		bool reused;
		ensureConn(s->cs, u.scheme, u.host, u.port, reused);
		std::string head = requestBytes(s->cs, "GET", u, h, "", false);
		net::Conn &cn = *s->cs.conn;
		cn.idle = s->timeout;
		cn.deadline = after(s->timeout);
		if (!cn.write_all(head.data(), head.size()))
			throw NetFail{cn.timed, "cannot send the request"};
		s->st.c = &cn;
		s->p.body_limit(boost::none);
		bec ec;
		http::read_header(s->st, s->buf, s->p, ec);
		if (ec)
			throw NetFail{ec == beast::error::timeout, "bad or no response: " + ec.message()};
		cn.deadline = clk::time_point::max();
		auto &m = s->p.get();
		s->head.status = (int)m.result_int();
		s->head.reason = std::string(m.reason());
		s->head.version = m.version() == 11 ? "HTTP/1.1" : "HTTP/1.0";
		for (const auto &f : m)
			s->head.headers.add(std::string(f.name_string()), std::string(f.value()));
		s->ended = s->p.is_done();
	} catch (const NetFail &f) {
		fail(f, fn, a.line, a.col);
	}
	return s;
}
// up to `max` bytes; "" at the end of the body
static std::string readPiece(StreamState &s, size_t max, const std::string &fn, int l, int c) {
	if (s.ended)
		return "";
	char tmp[16384];
	if (max > sizeof tmp)
		max = sizeof tmp;
	s.p.get().body().data = tmp;
	s.p.get().body().size = max;
	bec ec;
	s.cs.conn->deadline = after(s.timeout);
	size_t n = http::read_some(s.st, s.buf, s.p, ec);
	(void)n;
	size_t got = max - s.p.get().body().size;
	if (ec == http::error::need_buffer)
		ec = {};
	if (ec == http::error::end_of_stream || ec == boost::asio::error::eof) {
		s.ended = true;
		ec = {};
	}
	if (ec)
		fail(NetFail{ec == beast::error::timeout, ec == beast::error::timeout ? "timed out waiting for the next piece" : ec.message()}, fn, l, c);
	if (s.p.is_done())
		s.ended = true;
	return std::string(tmp, got);
}

void registerClient(Module &m) {
	Class &R = m.cls("Response", "What a client call returns. Fields: status (int), ok (status 200 to 299), reason, body and text (the body as str), headers (dict, lower-case names), location, version. A 404 or 500 is a normal Response; a failed connection raises IOError or TimeoutError.");
	responseClass = &R;
	R.property("status", "int", "The status code.", true);
	R.property("ok", "bool", "True for a status from 200 to 299.", true);
	R.property("reason", "str", "The reason phrase.", true);
	R.property("body", "str", "The body as text.", true);
	R.property("text", "str", "The body as text (same as body).", true);
	R.property("location", "str", "The Location header (\"\" when there is none).", true);
	R.property("version", "str", "HTTP/1.1 or HTTP/1.0.", true);
	R.property("headers", "any", "The headers: a dict from lower-case name to value (a repeated header is joined with \", \").", true);
	R.property("trailers", "any", "The trailers of a chunked answer (same form as headers).", true);
	R.method("header", {{"name", "str"}, {"fallback?", "str"}}, "str", "One header, by name in any case; fallback (default \"\") when it is absent.", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		auto it = items.find(Value::String(lowerStr(a.s(0))));
		return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
	});
	R.method("has_header", {{"name", "str"}}, "bool", "True when the answer has this header.", [](Args &a) {
		return Value::Bool(static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items.count(Value::String(lowerStr(a.s(0)))) > 0);
	});
	R.method("bytes", {}, "bytes", "The body as bytes.", [](Args &a) { return bytesOrStr(a.self()->fields["body"].asString()); });
	R.method("json", {}, "any", "The body parsed as JSON (a ParseError or ValueError for text that is not JSON).", [](Args &a) { return jsonParse(a.self()->fields["body"].asString(), a.line, a.col); });
	R.method("raise_for_status", {}, "None", "Raise IOError when the status is 400 or more.", [](Args &a) {
		long long st = a.self()->fields["status"].asInt();
		if (st >= 400)
			throw IOError("HTTP " + std::to_string(st) + " " + reasonOf((int)st), a.line, a.col);
		return Value::None();
	});

	// module functions for scripts: one request on a fresh connection
	auto script = [&m](const char *name, const char *verb, bool body) {
		std::vector<Param> ps{{"url", "str"}};
		if (body) {
			ps.push_back({"body", "str | bytes | list[int]"});
			ps.push_back({"content_type?", "str"});
		}
		ps.push_back({"headers?", "dict"});
		std::string V = verb;
		m.fn(name, ps, "Response", "One " + V + " request to a full url (http or https; a failed certificate check raises IOError). Redirects are followed. Use Http.Client for several requests to one server.", [V, body](Args &a) {
			ClientState cs;
			cs.cfg.timeout = 30;
			size_t hi = body ? 3 : 1;
			Hdrs h = headersOf(a.has(hi) ? &a.v(hi) : nullptr, "Http." + lowerStr(V), a.line, a.col);
			std::string payload;
			if (body) {
				payload = dataOf(a.v(1), "Http." + lowerStr(V), a.line, a.col);
				if (!h.find("content-type"))
					h.add("Content-Type", a.has(2) ? a.s(2) : "text/plain; charset=utf-8");
			}
			return run(cs, "Http." + lowerStr(V), V, a.s(0), h, payload, a);
		});
	};
	script("get", "GET", false);
	script("head", "HEAD", false);
	script("remove", "DELETE", false);
	script("post", "POST", true);
	script("put", "PUT", true);
	script("patch", "PATCH", true);
	m.fn("post_json", {{"url", "str"}, {"value", "json"}, {"headers?", "dict"}}, "Response", "POST a value as JSON (content type application/json).", [](Args &a) {
		ClientState cs;
		Hdrs h = headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.post_json", a.line, a.col);
		h.set("Content-Type", "application/json");
		return run(cs, "Http.post_json", "POST", a.s(0), h, jsonStringify(a.v(1), a.line, a.col), a);
	});
	m.fn("post_form", {{"url", "str"}, {"fields", "dict"}, {"headers?", "dict"}}, "Response", "POST a dict as an urlencoded form.", [](Args &a) {
		ClientState cs;
		Hdrs h = headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.post_form", a.line, a.col);
		h.set("Content-Type", "application/x-www-form-urlencoded");
		std::string body;
		for (const auto &kv : pairsOf(a.v(1), "Http.post_form", a.line, a.col))
			body += std::string(body.empty() ? "" : "&") + urlEncode(kv.first) + "=" + urlEncode(kv.second);
		return run(cs, "Http.post_form", "POST", a.s(0), h, body, a);
	});

	Class &C = m.cls("Client", "A session with one server: Http.Client(\"https://example.org/api\"). The connection is kept between calls (keep-alive) and made again when the server closed it. Calls wait for the answer (the task parks, other tasks run). An https url checks the certificate and the host name unless set_verify(false).");
	C.resource([](void *p) { delete static_cast<ClientP *>(p); });
	C.ctor({{"url", "str"}}, "A client for a server; the path of the url is put before every path.", [](Args &a) -> void * {
		auto c = std::make_shared<ClientState>();
		setBase(*c, a.s(0), "Http.Client", a.line, a.col);
		return new ClientP(c);
	});
	auto self = [](Args &a) { return *a.handle<ClientP>(); };
	for (const char *verb : {"get", "head", "options"}) {
		std::string V = upperStr(verb);
		C.method(verb, {{"path", "str"}, {"query?", "dict"}, {"headers?", "dict"}}, "Response", V + " request. The query dict becomes ?a=b.", [self, V](Args &a) {
			ClientP c = self(a);
			std::string url = withQuery(fullUrl(*c, a.s(0), "Http.Client." + lowerStr(V), a.line, a.col), a.has(1) ? &a.v(1) : nullptr, "Http.Client." + lowerStr(V), a.line, a.col);
			return run(*c, "Http.Client." + lowerStr(V), V, url, headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col), "", a);
		});
	}
	auto withBody = [&](const char *name, const char *verb) {
		std::string V = verb;
		C.method(name, {{"path", "str"}, {"body?", "str | bytes | list[int]"}, {"content_type?", "str"}, {"headers?", "dict"}, {"query?", "dict"}}, "Response", V + " request with a body (content type default text/plain).", [self, V](Args &a) {
			ClientP c = self(a);
			std::string url = withQuery(fullUrl(*c, a.s(0), "Http.Client." + lowerStr(V), a.line, a.col), a.has(4) ? &a.v(4) : nullptr, "Http.Client." + lowerStr(V), a.line, a.col);
			Hdrs h = headersOf(a.has(3) ? &a.v(3) : nullptr, "Http.Client", a.line, a.col);
			std::string body = a.has(1) ? dataOf(a.v(1), "Http.Client." + lowerStr(V), a.line, a.col) : "";
			if (!h.find("content-type") && a.has(1))
				h.add("Content-Type", a.has(2) ? a.s(2) : "text/plain; charset=utf-8");
			return run(*c, "Http.Client." + lowerStr(V), V, url, h, body, a);
		});
	};
	withBody("post", "POST");
	withBody("put", "PUT");
	withBody("patch", "PATCH");
	withBody("remove", "DELETE");
	C.method("request", {{"method", "Method | str"}, {"path", "str"}, {"body?", "str | bytes | list[int]"}, {"content_type?", "str"}, {"headers?", "dict"}, {"query?", "dict"}}, "Response", "Any method.", [self](Args &a) {
		ClientP c = self(a);
		std::string verb = methodOf(a.v(0), "Http.Client.request", a.line, a.col);
		std::string url = withQuery(fullUrl(*c, a.s(1), "Http.Client.request", a.line, a.col), a.has(5) ? &a.v(5) : nullptr, "Http.Client.request", a.line, a.col);
		Hdrs h = headersOf(a.has(4) ? &a.v(4) : nullptr, "Http.Client", a.line, a.col);
		if (!h.find("content-type") && a.has(2))
			h.add("Content-Type", a.has(3) ? a.s(3) : "text/plain; charset=utf-8");
		return run(*c, "Http.Client.request", verb, url, h, a.has(2) ? dataOf(a.v(2), "Http.Client.request", a.line, a.col) : "", a);
	});
	C.method("post_json", {{"path", "str"}, {"value", "json"}, {"headers?", "dict"}}, "Response", "POST a value as JSON.", [self](Args &a) {
		ClientP c = self(a);
		Hdrs h = headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col);
		h.set("Content-Type", "application/json");
		return run(*c, "Http.Client.post_json", "POST", fullUrl(*c, a.s(0), "Http.Client.post_json", a.line, a.col), h, jsonStringify(a.v(1), a.line, a.col), a);
	});
	C.method("post_form", {{"path", "str"}, {"fields", "dict"}, {"headers?", "dict"}}, "Response", "POST a dict as an urlencoded form.", [self](Args &a) {
		ClientP c = self(a);
		Hdrs h = headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col);
		h.set("Content-Type", "application/x-www-form-urlencoded");
		std::string body;
		for (const auto &kv : pairsOf(a.v(1), "Http.Client.post_form", a.line, a.col))
			body += std::string(body.empty() ? "" : "&") + urlEncode(kv.first) + "=" + urlEncode(kv.second);
		return run(*c, "Http.Client.post_form", "POST", fullUrl(*c, a.s(0), "Http.Client.post_form", a.line, a.col), h, body, a);
	});
	C.method("post_multipart", {{"path", "str"}, {"items", "list[FormItem]"}, {"headers?", "dict"}}, "Response", "POST a multipart form: a list of FormItem.", [self](Args &a) {
		ClientP c = self(a);
		std::vector<FormPart> parts;
		for (const auto &e : static_cast<ListObject *>(a.v(1).ref.get())->elements) {
			auto &f = static_cast<InstanceObject *>(e.ref.get())->fields;
			FormPart p;
			p.name = f["name"].asString();
			p.content = f["content"].asString();
			p.filename = f["filename"].asString();
			p.type = f["content_type"].asString();
			p.file = !p.filename.empty();
			if (p.name.find_first_of("\"\r\n") != std::string::npos || p.filename.find_first_of("\"\r\n") != std::string::npos)
				throw ValueError("Http.Client.post_multipart: a name or file name with a quote or a line break", a.line, a.col);
			parts.push_back(p);
		}
		std::string boundary = "----y--" + std::to_string((unsigned long long)clk::now().time_since_epoch().count());
		Hdrs h = headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col);
		h.set("Content-Type", "multipart/form-data; boundary=" + boundary);
		return run(*c, "Http.Client.post_multipart", "POST", fullUrl(*c, a.s(0), "Http.Client.post_multipart", a.line, a.col), h, multipartBody(parts, boundary), a);
	});
	C.method("download", {{"path", "str"}, {"file", "str"}, {"headers?", "dict"}}, "Response", "GET a body straight into a file (the Response has no body). A status of 400 or more raises IOError and leaves no file.", [self](Args &a) {
		ClientP c = self(a);
		StreamP s = openStream(c, "Http.Client.download", fullUrl(*c, a.s(0), "Http.Client.download", a.line, a.col), headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col), a);
		if (s->head.status >= 400)
			throw IOError("Http.Client.download: HTTP " + std::to_string(s->head.status), a.line, a.col);
		std::ofstream out(a.s(1), std::ios::binary);
		if (!out)
			throw IOError("Http.Client.download: cannot write '" + a.s(1) + "'", a.line, a.col);
		for (;;) {
			std::string d = readPiece(*s, 16384, "Http.Client.download", a.line, a.col);
			if (d.empty() && s->ended)
				break;
			out.write(d.data(), (std::streamsize)d.size());
		}
		return responseValue(s->head);
	});
	Class &RS = m.cls("ResponseStream", "A body read piece by piece: client.stream(path). Fields status, ok, headers.");
	RS.resource([](void *p) { delete static_cast<StreamP *>(p); });
	C.method("stream", {{"path", "str"}, {"query?", "dict"}, {"headers?", "dict"}}, "ResponseStream", "GET and return as soon as the headers are in; read the body with read().", [self, &RS](Args &a) {
		ClientP c = self(a);
		std::string url = withQuery(fullUrl(*c, a.s(0), "Http.Client.stream", a.line, a.col), a.has(1) ? &a.v(1) : nullptr, "Http.Client.stream", a.line, a.col);
		StreamP s = openStream(c, "Http.Client.stream", url, headersOf(a.has(2) ? &a.v(2) : nullptr, "Http.Client", a.line, a.col), a);
		Value v = RS.make(new StreamP(s));
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["status"] = Value::Int(s->head.status);
		f["ok"] = Value::Bool(s->head.status >= 200 && s->head.status < 300);
		f["headers"] = headersDict(s->head.headers);
		return v;
	});
	auto stream = [](Args &a) { return *a.handle<StreamP>(); };
	RS.method("read", {{"max?", "int"}}, "str", "The next piece of the body (at most max bytes, default 16384); \"\" at the end.", [stream](Args &a) {
		StreamP s = stream(a);
		return Value::String(readPiece(*s, a.has(0) ? (size_t)std::max(1LL, a.i(0)) : 16384, "Http.ResponseStream.read", a.line, a.col));
	});
	RS.method("read_bytes", {{"max?", "int"}}, "bytes", "Like read, as bytes.", [stream](Args &a) {
		StreamP s = stream(a);
		return bytesOrStr(readPiece(*s, a.has(0) ? (size_t)std::max(1LL, a.i(0)) : 16384, "Http.ResponseStream.read_bytes", a.line, a.col));
	});
	RS.method("read_all", {}, "str", "The rest of the body.", [stream](Args &a) {
		StreamP s = stream(a);
		std::string out;
		while (!s->ended)
			out += readPiece(*s, 16384, "Http.ResponseStream.read_all", a.line, a.col);
		return Value::String(out);
	});
	RS.method("ended", {}, "bool", "True when the whole body was read.", [stream](Args &a) { return Value::Bool(stream(a)->ended); });

	Class &ES = m.cls("EventStream", "Server-sent events: client.events(path). Fields status, headers.");
	ES.resource([](void *p) { delete static_cast<StreamP *>(p); });
	C.method("events", {{"path", "str"}, {"headers?", "dict"}}, "EventStream", "GET an event stream (text/event-stream); read it with next().", [self, &ES](Args &a) {
		ClientP c = self(a);
		Hdrs h = headersOf(a.has(1) ? &a.v(1) : nullptr, "Http.Client", a.line, a.col);
		h.set("Accept", "text/event-stream");
		StreamP s = openStream(c, "Http.Client.events", fullUrl(*c, a.s(0), "Http.Client.events", a.line, a.col), h, a);
		Value v = ES.make(new StreamP(s));
		auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
		f["status"] = Value::Int(s->head.status);
		f["headers"] = headersDict(s->head.headers);
		return v;
	});
	ES.method("next", {}, "ServerEvent | None", "The next event, or None when the stream ended.", [stream](Args &a) {
		StreamP s = stream(a);
		for (;;) {
			size_t end;
			while ((end = s->pending.find("\n\n")) == std::string::npos && (end = s->pending.find("\r\n\r\n")) == std::string::npos) {
				if (s->ended)
					return Value::None();
				s->pending += readPiece(*s, 4096, "Http.EventStream.next", a.line, a.col);
			}
			size_t sep = s->pending.compare(end, 4, "\r\n\r\n") == 0 ? 4 : 2;
			std::string block = s->pending.substr(0, end);
			s->pending.erase(0, end + sep);
			std::string data, event, id;
			long long retry = 0;
			bool any = false;
			size_t i = 0;
			while (i <= block.size()) {
				size_t nl = block.find('\n', i);
				std::string line = block.substr(i, nl == std::string::npos ? std::string::npos : nl - i);
				if (!line.empty() && line.back() == '\r')
					line.pop_back();
				if (!line.empty() && line[0] != ':') {
					size_t c = line.find(':');
					std::string k = line.substr(0, c), v = c == std::string::npos ? "" : line.substr(c + 1);
					if (!v.empty() && v[0] == ' ')
						v.erase(0, 1);
					if (k == "data")
						data += (any ? "\n" : "") + v, any = true;
					else if (k == "event")
						event = v;
					else if (k == "id")
						id = v;
					else if (k == "retry")
						retry = std::atoll(v.c_str());
				}
				if (nl == std::string::npos)
					break;
				i = nl + 1;
			}
			if (any || !event.empty())
				return eventValue(data, event, id, retry);
		}
	});

	auto setter = [&](const char *name, std::vector<Param> ps, const char *doc, std::function<void(ClientState &, Args &)> f) {
		C.method(name, ps, "None", doc, [self, f](Args &a) {
			ClientP c = self(a);
			f(*c, a);
			return Value::None();
		});
	};
	setter("set_timeout", {{"seconds", "float"}, {"connect?", "float"}}, "Seconds a connect, a send or one wait for the answer may take (default 30; a negative value waits for ever). TimeoutError when it runs out.", [](ClientState &c, Args &a) {
		c.cfg.timeout = a.f(0);
		c.cfg.connectTimeout = a.has(1) ? a.f(1) : -1;
	});
	setter("set_verify", {{"on", "bool"}}, "Check the server's certificate and host name (default true). false turns both off: only for tests.", [](ClientState &c, Args &a) { c.cfg.verify = a.b(0); });
	setter("set_ca_pem", {{"pem", "str"}}, "Trust this certificate authority (PEM text) instead of the system's.", [](ClientState &c, Args &a) { c.cfg.caPem = a.s(0); });
	setter("set_ca_file", {{"path", "str"}}, "Trust the certificates of a PEM file instead of the system's.", [](ClientState &c, Args &a) { c.cfg.caFile = a.s(0); });
	setter("set_certificate", {{"cert_pem", "str"}, {"key_pem", "str"}}, "Show this certificate to servers that ask for one (mutual TLS).", [](ClientState &c, Args &a) {
		c.cfg.certPem = a.s(0);
		c.cfg.keyPem = a.s(1);
	});
	setter("set_bearer_token", {{"token", "str"}}, "Send Authorization: Bearer <token> with every request.", [](ClientState &c, Args &a) {
		if (!validHeaderValue(a.s(0)))
			throw ValueError("Http.Client.set_bearer_token: a line break in the token", a.line, a.col);
		c.cfg.token = a.s(0);
	});
	setter("set_basic_auth", {{"user", "str"}, {"password", "str"}}, "Send Authorization: Basic with every request.", [](ClientState &c, Args &a) {
		c.cfg.user = a.s(0);
		c.cfg.password = a.s(1);
	});
	setter("set_default_headers", {{"headers", "dict"}}, "Headers sent with every request (a request's own header of the same name wins).", [](ClientState &c, Args &a) { c.cfg.headers = headersOf(&a.v(0), "Http.Client.set_default_headers", a.line, a.col); });
	setter("set_follow_redirects", {{"on", "bool"}, {"max?", "int"}}, "Follow 301, 302, 303, 307 and 308 (default true, at most 5). A redirect to another host drops Authorization and Cookie; https to http is never followed.", [](ClientState &c, Args &a) {
		c.cfg.follow = a.b(0);
		if (a.has(1))
			c.cfg.maxRedirects = (int)a.i(1);
	});
	setter("set_max_body", {{"bytes", "int"}}, "The largest answer body accepted (default 256 MiB); a bigger one raises IOError.", [](ClientState &c, Args &a) { c.cfg.maxBody = (size_t)std::max(0LL, a.i(0)); });
	setter("set_family", {{"family", "Family"}}, "Use IPv4 or IPv6 only.", [](ClientState &c, Args &a) { c.cfg.family = a.i(0) == 4 ? 4 : a.i(0) == 6 ? 6 : 0; });
	setter("set_tls_versions", {{"lowest", "TlsVersion"}, {"highest?", "TlsVersion"}}, "Limit the TLS protocol versions.", [](ClientState &c, Args &a) {
		c.cfg.minTls = (int)a.i(0);
		c.cfg.maxTls = a.has(1) ? (int)a.i(1) : 0;
	});
}
