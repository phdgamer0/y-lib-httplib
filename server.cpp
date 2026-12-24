// HTTP server: one y-- task per connection (keep-alive loop inside), Beast's parser, our own response writer.
#include "server.hpp"
#include "wire.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#ifndef _WIN32
#include <unistd.h>
#endif
using namespace ymmlib;
namespace fs = std::filesystem;
using clk = std::chrono::steady_clock;

Class *requestClass = nullptr, *serverResponseClass = nullptr;
static const char *H_FILE = " file", *H_FILE_TYPE = " file_type", *H_STREAM = " stream", *H_EVENTS = " events", *H_COOKIES = " cookies";

ServerState::~ServerState() {
	if (lfd >= 0)
		net::close_fd(lfd);
	for (int i = 0; i < 2; i++)
		if (wake[i] >= 0)
			net::close_fd(wake[i]);
}

// ---- values: a request in, a response out (objects of the calling worker)
Value headersDict(const Hdrs &h) {
	ValueMap out;
	for (const auto &kv : h.v) {
		Value key = Value::String(lowerStr(kv.first));
		auto it = out.find(key);
		out[key] = Value::String(it == out.end() ? kv.second : it->second.asString() + ", " + kv.second);
	}
	return Value::Dict(out);
}
Value paramsDict(const Params &p) {
	ValueMap out;
	for (const auto &kv : p)
		out.emplace(Value::String(kv.first), Value::String(kv.second)); // the first one wins
	return Value::Dict(out);
}
Value formItemValue(const FormPart &p) {
	Value v = formItemClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["name"] = Value::String(p.name);
	f["content"] = Value::String(p.content);
	f["filename"] = Value::String(p.filename);
	f["content_type"] = Value::String(p.type);
	return v;
}
Value requestValue(const ReqData &r) {
	Value v = requestClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f.reserve(23); // no rehashing while the fields go in
	ValueMap files;
	for (const auto &p : r.files)
		files.emplace(Value::String(p.name), formItemValue(p));
	std::vector<Value> matches, ranges;
	for (const auto &m : r.matches)
		matches.push_back(Value::String(m));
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
	f["query"] = paramsDict(r.query);
	f["params"] = paramsDict(r.params);
	f["cookies"] = paramsDict(r.cookies);
	f["matches"] = Value::List(matches);
	f["form"] = paramsDict(r.form);
	f["files"] = Value::Dict(files);
	f["is_multipart"] = Value::Bool(r.multipart);
	f["ranges"] = Value::List(ranges);
	f["remote_addr"] = Value::String(r.remote_addr);
	f["remote_port"] = Value::Int(r.remote_port);
	f["local_addr"] = Value::String(r.local_addr);
	f["local_port"] = Value::Int(r.local_port);
	f["sni"] = Value::String(r.sni);
	if (r.has_cert) {
		Value c = certClass->make(nullptr);
		auto &cf = static_cast<InstanceObject *>(c.ref.get())->fields;
		cf["name"] = Value::String(r.cert_cn);
		cf["issuer"] = Value::String(r.cert_issuer);
		cf["serial"] = Value::String(r.cert_serial);
		cf["names"] = strList(r.cert_names);
		f["client_cert"] = c;
	} else
		f["client_cert"] = Value::None();
	return v;
}
static Value responseValue(const ReplyData &seed) {
	Value v = serverResponseClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	ValueMap h;
	for (const auto &kv : seed.headers.v)
		h[Value::String(kv.first)] = Value::String(kv.second);
	f["status"] = Value::Int(seed.status);
	f["body"] = Value::String(seed.body);
	f["content_type"] = Value::String(seed.type);
	f["headers"] = Value::Dict(h);
	return v;
}
// what the handler left in the response; a wrong field raises
static ReplyData readResponse(const Value &res, const std::string &where) {
	ReplyData r;
	auto &f = static_cast<InstanceObject *>(res.ref.get())->fields;
	auto get = [&](const char *k) -> const Value * {
		auto it = f.find(k);
		return it == f.end() ? nullptr : &it->second;
	};
	const Value *x = get("status");
	if (!x || x->type != ValueType::INT || x->asInt() < 100 || x->asInt() > 599)
		throw ValueError(where + ": response.status must be an int from 100 to 599" + (x ? ", got " + valueToString(*x) : ""), 0, 0);
	r.status = (int)x->asInt();
	x = get("body");
	if (!x || (x->type != ValueType::STRING && x->type != ValueType::LIST && x->type != ValueType::BYTES))
		throw TypeError(where + ": response.body must be a str, bytes or list[int]" + (x ? ", got " + typeOf(*x) : ""), 0, 0);
	r.body = dataOf(*x, where, 0, 0);
	x = get("content_type");
	if (!x || x->type != ValueType::STRING)
		throw TypeError(where + ": response.content_type must be a str", 0, 0);
	r.type = x->asString();
	x = get("headers");
	if (!x || x->type != ValueType::DICT)
		throw TypeError(where + ": response.headers must be a dict from str to str", 0, 0);
	for (const auto &h : static_cast<DictObject *>(x->ref.get())->items) {
		if (h.first.type != ValueType::STRING || h.second.type != ValueType::STRING)
			throw TypeError(where + ": response.headers must be a dict from str to str", 0, 0);
		const std::string &n = h.first.asString(), &v = h.second.asString();
		if (!validHeaderName(n) || !validHeaderValue(v))
			throw ValueError(where + ": the header '" + n + "' has a bad name or a value with a line break", 0, 0);
		if (lowerStr(n) == "content-type")
			r.type = v;
		else
			r.headers.add(n, v);
	}
	if (!validHeaderValue(r.type))
		throw ValueError(where + ": response.content_type has a line break", 0, 0);
	if ((x = get(H_FILE)) && x->type == ValueType::STRING) {
		r.file = x->asString();
		r.fileType = (x = get(H_FILE_TYPE)) && x->type == ValueType::STRING ? x->asString() : "";
	}
	if ((x = get(H_STREAM)) && isFn(*x)) {
		r.stream = keep(*x);
		r.events = get(H_EVENTS) != nullptr;
	}
	if ((x = get(H_COOKIES)) && x->type == ValueType::LIST)
		for (const auto &c : static_cast<ListObject *>(x->ref.get())->elements)
			r.cookies.push_back(c.asString());
	return r;
}

// ---- routing
static std::vector<std::string> splitPath(const std::string &p) {
	std::vector<std::string> out;
	size_t i = 0;
	while (i <= p.size()) {
		size_t sl = p.find('/', i);
		std::string seg = p.substr(i, sl == std::string::npos ? std::string::npos : sl - i);
		if (!seg.empty())
			out.push_back(seg);
		if (sl == std::string::npos)
			break;
		i = sl + 1;
	}
	return out;
}
void addRoute(ServerState &s, const std::string &method, const std::string &pattern, const Value &fn, bool ws, int l, int c) {
	Route r;
	r.method = method;
	r.pattern = pattern;
	r.fn = keep(fn);
	r.ws = ws;
	if (pattern.empty() || pattern[0] != '/')
		throw ValueError("Http.Server: a route pattern starts with \"/\" (got '" + pattern + "')", l, c);
	if (pattern.find('(') != std::string::npos) {
		try {
			r.rx.reset(new std::regex("^" + pattern + "$"));
		} catch (const std::regex_error &e) {
			throw ValueError("Http.Server: bad regular expression in '" + pattern + "': " + e.what(), l, c);
		}
	} else {
		r.segs = splitPath(pattern);
		r.rest = !r.segs.empty() && r.segs.back() == "*";
	}
	s.routes.push_back(std::move(r));
}
static bool matchRoute(const Route &r, const std::string &path, ReqData &rq) {
	if (r.rx) {
		std::smatch m;
		if (!std::regex_match(path, m, *r.rx))
			return false;
		rq.matches.clear();
		for (size_t i = 1; i < m.size(); i++)
			rq.matches.push_back(m[i].str());
		return true;
	}
	std::vector<std::string> ps = splitPath(path);
	size_t n = r.segs.size() - (r.rest ? 1 : 0);
	if (r.rest ? ps.size() < n : ps.size() != n)
		return false;
	Params params;
	for (size_t i = 0; i < n; i++) {
		if (r.segs[i][0] == ':')
			params.emplace_back(r.segs[i].substr(1), urlDecode(ps[i], false));
		else if (r.segs[i] != ps[i])
			return false;
	}
	if (r.rest) {
		std::string tail;
		for (size_t i = n; i < ps.size(); i++)
			tail += (tail.empty() ? "" : "/") + urlDecode(ps[i], false);
		params.emplace_back("*", tail);
	}
	rq.params = std::move(params);
	return true;
}

// ---- static files and files from a handler
static bool safeJoin(const std::string &root, const std::string &rel, fs::path &out) {
	if (rel.find('\0') != std::string::npos || rel.find('\\') != std::string::npos)
		return false;
	for (const auto &seg : splitPath(rel))
		if (seg == ".." || seg == ".")
			return false;
	std::error_code ec;
	fs::path base = fs::weakly_canonical(root, ec);
	if (ec)
		return false;
	fs::path full = fs::weakly_canonical(base / fs::path(rel).relative_path(), ec);
	if (ec)
		return false;
	auto b = base.begin(), f = full.begin();
	for (; b != base.end(); ++b, ++f)
		if (f == full.end() || *b != *f)
			return false; // outside the folder (also through a symbolic link)
	out = full;
	return true;
}
static bool fileReply(const std::string &path, const std::string &type, ReplyData &r) {
	std::error_code ec;
	if (!fs::is_regular_file(path, ec))
		return false;
	r.file = path;
	r.fileType = type.empty() ? mimeOf(path) : type;
	return true;
}

// ---- writing a response
static void parseRange(const std::string &h, long long size, std::vector<std::pair<long long, long long>> &out) {
	if (h.rfind("bytes=", 0) != 0)
		return;
	size_t i = 6;
	while (i < h.size()) {
		size_t comma = h.find(',', i);
		std::string part = h.substr(i, comma == std::string::npos ? std::string::npos : comma - i);
		size_t d = part.find('-');
		if (d != std::string::npos) {
			std::string a = part.substr(0, d), b = part.substr(d + 1);
			a.erase(0, a.find_first_not_of(' '));
			try {
				long long first = a.empty() ? size - std::stoll(b) : std::stoll(a), last = a.empty() || b.empty() ? size - 1 : std::stoll(b);
				out.push_back({std::max(0LL, first), std::min(last, size - 1)});
			} catch (...) {
			}
		}
		if (comma == std::string::npos)
			break;
		i = comma + 1;
	}
}
static bool noBodyStatus(int s) { return s == 204 || s == 304 || (s >= 100 && s < 200); }
static std::string headBlock(const ServerState &s, const ReplyData &r, long long length, bool chunked, bool keepAlive) {
	std::string h;
	h.reserve(256);
	h += "HTTP/1.1 " + std::to_string(r.status) + " " + reasonOf(r.status) + "\r\n";
	h += "Date: " + httpDate() + "\r\n";
	bool hasType = r.headers.find("content-type") != nullptr;
	if (!hasType && !noBodyStatus(r.status) && (length != 0 || chunked) && !r.type.empty())
		h += "Content-Type: " + r.type + "\r\n";
	for (const auto &kv : s.defaultHeaders)
		if (!r.headers.find(lowerStr(kv.first)))
			h += kv.first + ": " + kv.second + "\r\n";
	for (const auto &kv : r.headers.v)
		h += kv.first + ": " + kv.second + "\r\n";
	for (const auto &c : r.cookies)
		h += "Set-Cookie: " + c + "\r\n";
	if (chunked)
		h += "Transfer-Encoding: chunked\r\n";
	else if (!noBodyStatus(r.status))
		h += "Content-Length: " + std::to_string(length) + "\r\n";
	h += keepAlive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
	return h;
}
static bool writeChunk(net::Conn &c, const std::string &d) {
	if (d.empty())
		return true;
	char hex[24];
	int n = snprintf(hex, sizeof hex, "%zx\r\n", d.size());
	std::string out(hex, (size_t)n);
	out += d;
	out += "\r\n";
	return c.write_all(out.data(), out.size());
}
static std::string describe(const LangError &e) { return e.type + ": " + e.message; }
static std::string pieceOf(const Value &v, bool events, bool &end) {
	end = false;
	if (v.type == ValueType::NONE) {
		end = true;
		return "";
	}
	if (events && v.type == ValueType::INSTANCE)
		return eventText(v, "the events function", 0, 0);
	if (v.type == ValueType::STRING || v.type == ValueType::LIST || v.type == ValueType::BYTES) {
		std::string d = dataOf(v, "the stream function", 0, 0);
		end = d.empty() && !events;
		return d;
	}
	throw TypeError("a stream function must return a str, bytes, list[int]" + std::string(events ? ", ServerEvent" : "") + " or None; got " + typeOf(v), 0, 0);
}
// the next piece of a streamed body from the y-- function. false: the body ends (or the function failed)
static bool nextPiece(const ReplyData &r, std::string &piece) {
	try {
		GVal f, out;
		{
			ConcBridgeGuard g;
			f.v = r.stream->v;
		}
		out.v = callY(f.v, {});
		ConcBridgeGuard g;
		bool end;
		piece = pieceOf(out.v, r.events, end);
		return !end;
	} catch (const LangError &e) {
		if (e.type == "CancelledError")
			throw;
		fprintf(stderr, "[Http] a stream function failed: %s\n", describe(e).c_str());
	}
	return false;
}
// returns false when the connection must close
static bool writeReply(ServerState &s, net::Conn &c, ReplyData &r, const ReqData &rq, bool keepAlive) {
	const bool head = rq.method == "HEAD";
	c.idle = s.writeTimeout;
	if (!r.file.empty()) {
		std::error_code ec;
		auto size = (long long)fs::file_size(r.file, ec);
		std::ifstream in(r.file, std::ios::binary);
		if (ec || !in) {
			r.file.clear();
			r.status = 404;
			r.body = "Not Found";
			r.type = "text/plain; charset=utf-8";
		} else {
			r.type = r.fileType;
			long long first = 0, last = size - 1;
			bool partial = false;
			if (const std::string *rg = rq.headers.find("range")) {
				std::vector<std::pair<long long, long long>> v;
				parseRange(*rg, size, v);
				if (v.size() == 1 && v[0].first <= v[0].second && v[0].first < size) {
					first = v[0].first;
					last = v[0].second;
					partial = true;
				} else {
					r.status = 416;
					r.headers.set("Content-Range", "bytes */" + std::to_string(size));
					r.file.clear();
					r.body = "";
				}
			}
			if (!r.file.empty()) {
				r.headers.set("Accept-Ranges", "bytes");
				std::string etag = "\"" + std::to_string(size) + "-" + std::to_string((long long)fs::last_write_time(r.file, ec).time_since_epoch().count()) + "\"";
				r.headers.set("ETag", etag);
				const std::string *inm = rq.headers.find("if-none-match");
				if (inm && *inm == etag && !partial) {
					r.status = 304;
					r.file.clear();
					r.body = "";
				}
			}
			if (!r.file.empty()) {
				if (partial) {
					r.status = 206;
					r.headers.set("Content-Range", "bytes " + std::to_string(first) + "-" + std::to_string(last) + "/" + std::to_string(size));
				}
				long long len = last - first + 1;
				std::string h = headBlock(s, r, len, false, keepAlive);
				if (!c.write_all(h.data(), h.size()))
					return false;
				if (head)
					return keepAlive;
				in.seekg(first);
				std::string buf(65536, '\0');
				for (long long left = len; left > 0;) {
					in.read(&buf[0], (std::streamsize)std::min<long long>(left, (long long)buf.size()));
					auto got = in.gcount();
					if (got <= 0 || !c.write_all(buf.data(), (size_t)got))
						return false;
					left -= got;
				}
				return keepAlive;
			}
		}
	}
	if (r.stream) {
		r.chunked = rq.version != "HTTP/1.0";
		if (r.events) {
			r.headers.set("Cache-Control", "no-cache");
			r.type = "text/event-stream";
		}
		std::string h = headBlock(s, r, 0, r.chunked, keepAlive && r.chunked);
		if (!c.write_all(h.data(), h.size()))
			return false;
		if (head)
			return keepAlive && r.chunked;
		std::string piece;
		while (nextPiece(r, piece)) {
			c.idle = s.writeTimeout;
			if (!(r.chunked ? writeChunk(c, piece) : c.write_all(piece.data(), piece.size())))
				return false;
		}
		c.idle = s.writeTimeout;
		if (r.chunked)
			return c.write_all("0\r\n\r\n", 5) && keepAlive;
		return false;
	}
	const bool noBody = noBodyStatus(r.status);
	std::string out = headBlock(s, r, (long long)r.body.size(), false, keepAlive);
	if (!head && !noBody && r.body.size() < 65536)
		out += r.body;
	if (!c.write_all(out.data(), out.size()))
		return false;
	if (!head && !noBody && r.body.size() >= 65536 && !c.write_all(r.body.data(), r.body.size()))
		return false;
	return keepAlive;
}

// ---- running the y-- side of one request
struct Invoked {
	ReplyData r;
	bool failed = false;
	std::string error;
};
static Invoked invoke(const YValP &fn, const ReqData &rq, const ReplyData &seed, const std::string &what, const std::string &errText = "") {
	Invoked o;
	// No bridge lock: these objects are this worker's own (the VM links an object into a list of its thread) and the classes are only read.
	// Holding it here made every request of every worker wait for one lock.
	const Value reqv = requestValue(rq), resv = responseValue(seed);
	try {
		if (errText.empty())
			callY(fn->v, {reqv, resv});
		else
			callY(fn->v, {reqv, resv, Value::String(errText)});
		o.r = readResponse(resv, what);
	} catch (const LangError &e) {
		if (e.type == "CancelledError")
			throw;
		o.failed = true;
		o.error = describe(e);
	} catch (const std::exception &e) {
		o.failed = true;
		o.error = e.what();
	}
	return o;
}
static ReplyData plain(int status, const std::string &text) {
	ReplyData r;
	r.status = status;
	r.body = text.empty() ? reasonOf(status) : text;
	return r;
}
static void routeRequest(ServerState &s, ReqData &rq, ReplyData &out, const Route *&ws) {
	ws = nullptr;
	auto hook = [&](const char *name) -> const YValP * {
		auto it = s.hooks.find(name);
		return it == s.hooks.end() ? nullptr : &it->second;
	};
	// a hook gets the request and the answer as it stands; it returns HookResult.HANDLED when it filled the answer in
	auto runHook = [&](const char *name, ReplyData &seed, bool &handled, bool &failed, bool takeAnswer) {
		const YValP *h = hook(name);
		handled = false;
		failed = false;
		if (!h)
			return;
		const Value reqv = requestValue(rq), resv = responseValue(seed); // this worker's own objects: no bridge lock (see invoke)
		try {
			const Value ret = callY((*h)->v, {reqv, resv});
			handled = ret.type == ValueType::INT && ret.asInt() == 1;
			if (handled || takeAnswer)
				seed = readResponse(resv, std::string("Http.Server.") + name);
		} catch (const LangError &e) {
			if (e.type == "CancelledError")
				throw;
			fprintf(stderr, "[Http] %s failed: %s\n", name, describe(e).c_str());
			failed = true;
		}
	};
	bool handled, failed;
	ReplyData seed;
	runHook("before_routing", seed, handled, failed, false);
	if (handled) {
		out = seed;
		return;
	}
	const Route *found = nullptr;
	std::set<std::string> allowed;
	for (const auto &r : s.routes) {
		if (!matchRoute(r, rq.path, rq))
			continue;
		if (r.ws ? (rq.method == "GET") : (r.method == rq.method || (rq.method == "HEAD" && r.method == "GET"))) {
			found = &r;
			rq.matched_route = r.pattern;
			break;
		}
		allowed.insert(r.method);
	}
	if (found && found->ws) {
		ws = found;
		return;
	}
	if (!found && (rq.method == "GET" || rq.method == "HEAD"))
		for (const auto &m : s.mounts) {
			std::string pre = m.prefix == "/" ? "" : m.prefix;
			if (!(pre.empty() || rq.path == pre || rq.path.compare(0, pre.size() + 1, pre + "/") == 0))
				continue;
			fs::path p;
			if (!safeJoin(m.dir, rq.path.substr(pre.size()), p))
				continue;
			std::error_code ec;
			if (fs::is_directory(p, ec))
				p /= "index.html";
			ReplyData fa;
			if (fileReply(p.string(), "", fa)) {
				std::string ext = p.extension().string();
				auto it = s.mimes.find(lowerStr(ext.empty() ? "" : ext.substr(1)));
				if (it != s.mimes.end())
					fa.fileType = it->second;
				out = fa;
				return;
			}
		}
	runHook("before_handler", seed, handled, failed, false);
	if (handled) {
		out = seed;
		return;
	}
	if (!found) {
		out = allowed.empty() ? plain(404, "") : plain(405, "");
		if (!allowed.empty()) {
			std::string al;
			for (const auto &m : allowed)
				al += (al.empty() ? "" : ", ") + m;
			out.headers.set("Allow", al);
		}
	} else {
		Invoked o = invoke(found->fn, rq, ReplyData(), "the handler of " + rq.method + " " + rq.path);
		if (o.failed) {
			fprintf(stderr, "[Http] the handler of %s %s failed: %s\n", rq.method.c_str(), rq.path.c_str(), o.error.c_str());
			out = plain(500, "");
			if (const YValP *h = hook("on_exception")) {
				Invoked e = invoke(*h, rq, out, "on_exception", o.error);
				if (!e.failed)
					out = e.r;
			}
		} else
			out = o.r;
	}
	if (hook("after_routing")) {
		seed = out;
		runHook("after_routing", seed, handled, failed, true);
		if (!failed)
			out = seed;
	}
	if (out.status >= 400 && out.body.empty() && out.file.empty() && !out.stream) {
		if (hook("on_error")) {
			seed = out;
			runHook("on_error", seed, handled, failed, true);
			if (!failed)
				out = seed;
		}
		if (out.body.empty() && out.file.empty() && !out.stream)
			out.body = reasonOf(out.status);
	}
}

// ---- one connection
static void answerAndClose(ServerState &s, net::Conn &c, int status, const std::string &text) {
	ReplyData r = plain(status, text);
	ReqData rq;
	c.deadline = clk::now() + std::chrono::seconds(2);
	writeReply(s, c, r, rq, false);
}
static clk::time_point after(double seconds) { return clk::now() + std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(seconds)); }
static void serveConn(ServerP sp, std::shared_ptr<net::Conn> cp) {
	ServerState &s = *sp;
	net::Conn &c = *cp;
	ConnRec rec;
	rec.c = &c;
	{
		std::lock_guard<std::mutex> lk(s.mu);
		s.conns.insert(&rec);
	}
	s.nconn++;
	struct Done {
		ServerState &s;
		ConnRec &rec;
		~Done() {
			{
				std::lock_guard<std::mutex> lk(s.mu);
				s.conns.erase(&rec);
			}
			s.nconn--;
		}
	} done{s, rec};
	try {
		if (s.nconn.load() > (int)s.maxConnections) {
			answerAndClose(s, c, 503, "Too many connections");
			return;
		}
		if (s.tls) {
			c.deadline = after(s.headerTimeout);
			if (!net::tls_server(c, *s.ctx))
				return;
			c.deadline = clk::time_point::max();
		}
		ParkStream st{&c};
		beast::flat_buffer buf(s.maxHeader + 4096);
		for (size_t nreq = 0; !s.stopping; nreq++) {
			rec.busy = false;
			if (s.stopping)
				break;
			if (buf.size() == 0) { // idle: wait for the first byte of the next request
				c.deadline = clk::time_point::max();
				c.idle = nreq == 0 ? s.headerTimeout : s.keepAlive;
				if (!c.wait(false))
					break;
			}
			rec.busy = true;
			c.idle = s.readTimeout;
			c.deadline = after(s.headerTimeout);
			http::request_parser<http::string_body> parser;
			parser.header_limit((std::uint32_t)s.maxHeader);
			parser.body_limit((std::uint64_t)s.maxBody);
			bec ec;
			http::read_header(st, buf, parser, ec);
			if (ec) {
				if (ec == http::error::end_of_stream || ec == boost::asio::error::eof || ec == boost::asio::error::connection_reset)
					break;
				if (ec == beast::error::timeout)
					answerAndClose(s, c, 408, "");
				else if (ec == http::error::header_limit)
					answerAndClose(s, c, 431, "");
				else if (ec == http::error::body_limit)
					answerAndClose(s, c, 413, "");
				else
					answerAndClose(s, c, 400, "");
				break;
			}
			auto &msg = parser.get();
			const bool hasCL = msg.find(http::field::content_length) != msg.end(), hasTE = msg.find(http::field::transfer_encoding) != msg.end();
			if (hasCL && hasTE) { // request smuggling: refuse, do not guess which one a proxy in front used
				answerAndClose(s, c, 400, "Content-Length together with Transfer-Encoding");
				break;
			}
			ReqData rq;
			rq.method = std::string(msg.method_string());
			rq.target = std::string(msg.target());
			rq.version = msg.version() == 11 ? "HTTP/1.1" : "HTTP/1.0";
			if (rq.target.empty() || (rq.target[0] != '/' && rq.target != "*")) { // absolute-form is not served
				answerAndClose(s, c, 400, "");
				break;
			}
			size_t q = rq.target.find('?');
			rq.path = urlDecode(rq.target.substr(0, q), false);
			if (rq.path.find('\0') != std::string::npos) {
				answerAndClose(s, c, 400, "");
				break;
			}
			if (q != std::string::npos) {
				rq.query_text = rq.target.substr(q + 1);
				rq.query = parseQuery(rq.query_text);
			}
			for (const auto &f : msg)
				rq.headers.add(std::string(f.name_string()), std::string(f.value()));
			if (const std::string *ck = rq.headers.find("cookie")) {
				size_t i = 0;
				while (i < ck->size()) {
					size_t semi = ck->find(';', i);
					std::string part = ck->substr(i, semi == std::string::npos ? std::string::npos : semi - i);
					part.erase(0, part.find_first_not_of(' '));
					size_t eq = part.find('=');
					if (eq != std::string::npos)
						rq.cookies.emplace_back(part.substr(0, eq), part.substr(eq + 1));
					if (semi == std::string::npos)
						break;
					i = semi + 1;
				}
			}
			std::string conn = lowerStr(rq.headers.get("connection"));
			rq.keepAlive = rq.version == "HTTP/1.1" ? conn.find("close") == std::string::npos : conn.find("keep-alive") != std::string::npos;
			rq.remote_addr = c.peer_ip;
			rq.remote_port = c.peer_port;
			rq.local_addr = c.local_ip;
			rq.local_port = c.local_port;
			rq.sni = c.sni;
			if (c.peer_cert) {
				rq.has_cert = true;
				rq.cert_cn = c.peer_cn;
				rq.cert_issuer = c.peer_issuer;
				rq.cert_serial = c.peer_serial;
				rq.cert_names = c.peer_names;
			}
			// a body: Expect: 100-continue is answered once the headers are within the limits
			if (!parser.is_done()) {
				if (beast::iequals(std::string(msg[http::field::expect]), "100-continue")) {
					unsigned long long n = 0;
					if (hasCL) {
						try {
							n = std::stoull(std::string(msg[http::field::content_length]));
						} catch (...) {
						}
					}
					if (n > s.maxBody) {
						answerAndClose(s, c, 413, "");
						break;
					}
					static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
					if (!c.write_all(cont, sizeof cont - 1))
						break;
				}
				c.deadline = after(std::max(s.readTimeout * 4, 30.0));
				http::read(st, buf, parser, ec);
				if (ec) {
					if (ec == http::error::body_limit)
						answerAndClose(s, c, 413, "");
					else if (ec == beast::error::timeout)
						answerAndClose(s, c, 408, "");
					else if (ec != boost::asio::error::eof && ec != boost::asio::error::connection_reset)
						answerAndClose(s, c, 400, "");
					break;
				}
			}
			c.deadline = clk::time_point::max();
			rq.body = std::move(msg.body());
			std::string ctype = lowerStr(rq.headers.get("content-type"));
			if (ctype.rfind("application/x-www-form-urlencoded", 0) == 0)
				rq.form = parseQuery(rq.body);
			else if (ctype.rfind("multipart/form-data", 0) == 0) {
				size_t b = ctype.find("boundary=");
				if (b != std::string::npos) {
					std::string boundary = rq.headers.get("content-type").substr(b + 9);
					if (!boundary.empty() && boundary[0] == '"')
						boundary = boundary.substr(1, boundary.find('"', 1) - 1);
					rq.multipart = true;
					if (!parseMultipart(rq.body, boundary, rq)) {
						answerAndClose(s, c, 400, "bad multipart body");
						break;
					}
				}
			}
			ReplyData reply;
			const Route *wsr = nullptr;
			routeRequest(s, rq, reply, wsr);
			if (wsr) {
				std::string left((const char *)buf.cdata().data(), buf.size());
				wsUpgrade(sp, c, rq, *wsr, left);
				break; // the connection belongs to the WebSocket until it ends
			}
			s.served++;
			bool ka = rq.keepAlive && !s.stopping && nreq + 1 < s.maxRequests;
			if (!writeReply(s, c, reply, rq, ka))
				break;
			if (s.hooks.count("on_log"))
				invoke(s.hooks["on_log"], rq, reply, "on_log");
		}
	} catch (const LangError &e) {
		if (e.type != "CancelledError")
			fprintf(stderr, "[Http] a connection ended: %s\n", describe(e).c_str());
	}
}

// ---- starting and stopping
ServerP startServer(const ServerP &s, const std::string &host, int port, std::string &error) {
	if (s->running) {
		error = "the server is running already";
		return nullptr;
	}
	int bound = 0;
	int fd = net::listen_tcp(host, port, 1024, true, error, bound, s->family);
	if (fd < 0)
		return nullptr;
	s->lfd = fd;
	s->port = bound;
	s->stopping = false;
	s->running = true;
#ifndef _WIN32
	if (s->wake[0] < 0 && ::pipe(s->wake) == 0) {
		net::set_nonblocking(s->wake[0]);
		net::set_nonblocking(s->wake[1]);
	}
#endif
	concSpawn([s] {
		try {
			for (;;) {
				bool closed = false;
				std::string err;
				auto c = net::accept_on(s->lfd, s->stopping, closed, err);
				if (!c) {
					if (closed || s->stopping) {
						if (getenv("YHTTP_DEBUG")) fprintf(stderr, "[Http] accept loop ends: closed=%d stopping=%d err=%s\n", (int)closed, (int)s->stopping.load(), err.c_str());
						break;
					}
					concWaitFdFor(s->wake[0], false, 0.05, 0, 0); // out of descriptors: a short pause
					continue;
				}
				std::shared_ptr<net::Conn> cp(std::move(c));
				concSpawn([s, cp] {
					try {
						serveConn(s, cp);
					} catch (...) { // a cancel at the end of the program
					}
				});
			}
		} catch (...) {
			if (getenv("YHTTP_DEBUG")) fprintf(stderr, "[Http] accept loop: exception\n");
		}
		s->running = false;
#ifndef _WIN32
		if (s->wake[1] >= 0) {
			char b = 1;
			(void)!::write(s->wake[1], &b, 1); // wakes a listen() that waits
		}
#endif
	});
	return s;
}
void stopServer(const ServerP &s, double grace) {
	if (s->lfd < 0 && !s->running)
		return;
	s->stopping = true;
	if (s->lfd >= 0)
#ifdef _WIN32
		shutdown(s->lfd, SD_BOTH);
#else
		::shutdown(s->lfd, SHUT_RDWR);
#endif
	wsCloseAll(*s);
	auto until = after(grace);
	bool forced = false;
	for (;;) {
		{
			std::lock_guard<std::mutex> lk(s->mu);
			for (ConnRec *r : s->conns)
				if (!r->busy || forced)
					r->c->shutdown_read(); // an idle connection ends now; a busy one finishes its request first
		}
		if (s->nconn.load() == 0)
			break;
		if (!forced && clk::now() > until)
			forced = true;
		if (forced && clk::now() > until + std::chrono::seconds(2))
			break;
		int fd = s->wake[0] >= 0 ? s->wake[0] : s->lfd;
		if (fd < 0 || concWaitFdFor(fd, false, 0.002, 0, 0) < 0)
			std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	s->running = false;
	if (s->lfd >= 0) {
		net::close_fd(s->lfd);
		s->lfd = -1;
	}
	if (s->wake[1] >= 0) {
		char b = 1;
#ifndef _WIN32
		(void)!::write(s->wake[1], &b, 1);
#endif
	}
}

// ---- the classes
static const std::string TEXT = "text/plain; charset=utf-8";
void registerServer(Module &m) {
	Class &Q = m.cls("Request", "What a server handler receives. Fields: method (an Http.Method, or the str of an unknown verb), path (decoded), target (path with query), version, matched_route, body (str), headers and trailers (dicts, lower-case names), query (dict of the ?a=b part), params (dict of the :name parts of the route; \"*\" for the rest of a /dir/* route), cookies (dict), matches (list of the groups of a regular-expression route), form (dict of the text fields of a urlencoded or multipart form), files (dict from field name to FormItem), is_multipart, ranges, remote_addr, remote_port, local_addr, local_port, sni (the host name a TLS client asked for), client_cert (None, or the PeerCertificate of the client).");
	requestClass = &Q;
	for (const char *n : {"path", "target", "version", "matched_route", "body", "remote_addr", "local_addr", "sni"})
		Q.property(n, "str", std::string("Request field ") + n + ".", true);
	for (const char *n : {"remote_port", "local_port"})
		Q.property(n, "int", std::string("Request field ") + n + ".", true);
	Q.property("is_multipart", "bool", "True for a multipart/form-data body.", true);
	for (const char *n : {"method", "headers", "trailers", "query", "params", "cookies", "matches", "form", "files", "ranges", "client_cert"})
		Q.property(n, "any", std::string("Request field ") + n + " (see the class text).", true);
	Q.method("header", {{"name", "str"}, {"fallback?", "str"}}, "str", "One request header, by name in any case; fallback (default \"\") when it is absent.", [](Args &a) {
		auto &items = static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items;
		auto it = items.find(Value::String(lowerStr(a.s(0))));
		return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
	});
	Q.method("has_header", {{"name", "str"}}, "bool", "True when the request has this header (name in any case).", [](Args &a) {
		return Value::Bool(static_cast<DictObject *>(a.self()->fields["headers"].ref.get())->items.count(Value::String(lowerStr(a.s(0)))) > 0);
	});
	for (const char *f : {"query", "params", "cookies", "form"}) { // the dicts, for typed code that cannot index an "any"
		std::string fn = std::string(f) == "query" ? "query_value" : std::string(f) == "params" ? "param" : std::string(f) == "cookies" ? "cookie" : "form_value";
		std::string field = f;
		Q.method(fn, {{"name", "str"}, {"fallback?", "str"}}, "str", "One entry of request." + field + " (fallback, default \"\", when it is absent).", [field](Args &a) {
			auto &items = static_cast<DictObject *>(a.self()->fields[field].ref.get())->items;
			auto it = items.find(Value::String(a.s(0)));
			return it != items.end() ? it->second : Value::String(a.has(1) ? a.s(1) : "");
		});
	}
	Q.method("bytes", {}, "bytes", "The body as bytes.", [](Args &a) { return bytesOrStr(a.self()->fields["body"].asString()); });
	Q.method("json", {}, "any", "The body parsed as JSON (a ValueError for text that is not JSON).", [](Args &a) { return jsonParse(a.self()->fields["body"].asString(), a.line, a.col); });

	Class &P = m.cls("ServerResponse", "The answer a server handler fills in. Fields you may change: status (int, default 200), body (str, bytes or list[int]), content_type (str), headers (dict from str to str). Methods do the rest: set_content, set_json, set_header, set_cookie, set_redirect, set_file, set_stream, set_events.");
	serverResponseClass = &P;
	P.property("status", "int", "The status code (default 200).", false);
	P.property("body", "any", "The body: str, bytes or list[int].", false);
	P.property("content_type", "str", "The Content-Type header value.", false);
	P.property("headers", "any", "The extra headers: a dict from str to str.", false);
	auto clearBody = [](InstanceObject *o) {
		o->fields.erase(H_FILE);
		o->fields.erase(H_STREAM);
		o->fields.erase(H_EVENTS);
	};
	P.method("set_content", {{"body", "str | bytes | list[int]"}, {"content_type?", "str"}}, "None", "Set the body and its content type (default \"text/plain; charset=utf-8\").", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f["body"] = a.v(0);
		f["content_type"] = Value::String(a.has(1) ? a.s(1) : TEXT);
		return Value::None();
	});
	P.method("set_json", {{"value", "json"}, {"status?", "int"}}, "None", "Answer with a value as JSON text (content type application/json) and, when given, this status.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f["body"] = Value::String(jsonStringify(a.v(0), a.line, a.col));
		f["content_type"] = Value::String("application/json");
		if (a.has(1))
			f["status"] = a.v(1);
		return Value::None();
	});
	P.method("set_header", {{"name", "str"}, {"value", "str"}}, "None", "Set one header, replacing the same name. A name or value with a line break raises ValueError.", [](Args &a) {
		if (!validHeaderName(a.s(0)) || !validHeaderValue(a.s(1)))
			throw ValueError("Http.ServerResponse.set_header: a header name has letters, digits and -_.~!#$%&'*+^`| only, and a value has no line break", a.line, a.col);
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
	P.method("set_cookie", {{"name", "str"}, {"value", "str"}, {"max_age?", "int"}, {"path?", "str"}, {"http_only?", "bool"}, {"secure?", "bool"}, {"same_site?", "str"}}, "None", "Add a Set-Cookie header. path defaults to \"/\"; same_site is \"Lax\", \"Strict\" or \"None\".", [](Args &a) {
		std::string n = a.s(0), v = a.s(1), path = a.has(3) ? a.s(3) : "/", ss = a.has(6) ? a.s(6) : "";
		if (!validHeaderName(n) || v.find_first_of(";\r\n ,\"") != std::string::npos || path.find_first_of(";\r\n") != std::string::npos || ss.find_first_of(";\r\n") != std::string::npos)
			throw ValueError("Http.ServerResponse.set_cookie: the name must be a token and the value must not hold ; , space, a quote or a line break (use Http.url_encode)", a.line, a.col);
		std::string line = n + "=" + v + "; Path=" + path;
		if (a.has(2))
			line += "; Max-Age=" + std::to_string(a.i(2));
		if (a.has(4) && a.b(4))
			line += "; HttpOnly";
		if (a.has(5) && a.b(5))
			line += "; Secure";
		if (!ss.empty())
			line += "; SameSite=" + ss;
		auto &f = a.self()->fields;
		if (!f.count(H_COOKIES))
			f[H_COOKIES] = Value::List({});
		static_cast<ListObject *>(f[H_COOKIES].ref.get())->elements.push_back(Value::String(line));
		return Value::None();
	});
	P.method("set_redirect", {{"url", "str"}, {"status?", "int"}}, "None", "Send the client to another url (status default 302).", [clearBody](Args &a) {
		long long st = a.has(1) ? a.i(1) : 302;
		if (st < 300 || st > 399)
			throw ValueError("Http.ServerResponse.set_redirect: status must be from 300 to 399", a.line, a.col);
		if (!validHeaderValue(a.s(0)))
			throw ValueError("Http.ServerResponse.set_redirect: the url has a line break", a.line, a.col);
		auto &f = a.self()->fields;
		clearBody(a.self());
		f["status"] = Value::Int(st);
		f["body"] = Value::String("");
		static_cast<DictObject *>(f["headers"].ref.get())->items[Value::String("Location")] = a.v(0);
		return Value::None();
	});
	P.method("set_file", {{"path", "str"}, {"content_type?", "str"}}, "None", "Answer with the content of a file, sent in pieces without loading it into the program (Range and ETag are served). The content type comes from the extension unless given.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[H_FILE] = a.v(0);
		f[H_FILE_TYPE] = a.has(1) ? a.v(1) : Value::String("");
		return Value::None();
	});
	P.method("set_stream", {{"next", "function"}, {"content_type?", "str"}}, "None", "Answer with a body made piece by piece (chunked): next() is called again and again and returns a str, bytes or list[int]; None or \"\" ends the body. A piece is sent when it is made; the connection's task waits meanwhile, so other requests are served.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[H_STREAM] = a.v(0);
		f["content_type"] = Value::String(a.has(1) ? a.s(1) : "application/octet-stream");
		return Value::None();
	});
	P.method("set_events", {{"next", "function"}}, "None", "Answer with a stream of server-sent events: next() returns the next ServerEvent (or the text of one), or None to end the stream.", [clearBody](Args &a) {
		auto &f = a.self()->fields;
		clearBody(a.self());
		f[H_STREAM] = a.v(0);
		f[H_EVENTS] = Value::Bool(true);
		f["content_type"] = Value::String("text/event-stream");
		return Value::None();
	});

	Class &S = m.cls("Server", "An HTTP or HTTPS server. Handlers are y-- functions handler(request, response). Every connection is a y-- task (keep-alive loop inside), so in a native program every worker serves requests and a handler may use tasks, channels and the other libraries. A handler that fails gives the client a 500; the server goes on. The server stops when the last reference dies, or with stop().");
	S.resource([](void *p) {
		auto *sp = static_cast<ServerP *>(p);
		stopServer(*sp, 0.5);
		delete sp;
	});
	S.ctor({{"cert_pem?", "str"}, {"key_pem?", "str"}, {"client_ca_pem?", "str"}, {"key_password?", "str"}}, "A plain HTTP server; with a certificate and its private key as PEM text (see the Crypto library) an HTTPS server. With client_ca_pem every client must show a certificate signed by that authority (mutual TLS). key_password opens an encrypted key.", [](Args &a) -> void * {
		auto s = std::make_shared<ServerState>();
		if (a.has(0) != a.has(1) || (a.has(2) && !a.has(0)) || (a.has(3) && !a.has(0)))
			throw ArgumentError("Http.Server: give cert_pem and key_pem together (client_ca_pem and key_password only with them), or nothing", a.line, a.col);
		if (a.has(0)) {
			std::string err;
			s->ctx = net::make_server_ctx(a.s(0), a.s(1), a.has(2) ? a.s(2) : "", a.has(3) ? a.s(3) : "", 0, 0, err);
			if (!s->ctx)
				throw ValueError("Http.Server: " + err, a.line, a.col);
			s->tls = true;
		}
		return new ServerP(s);
	});
	auto self = [](Args &a) { return *a.handle<ServerP>(); };
	auto route = [self](Args &a, const std::string &verb, size_t pi, size_t fi) {
		ServerP s = self(a);
		if (s->running)
			throw ValueError("Http.Server: routes are added before the server starts", a.line, a.col);
		addRoute(*s, verb, a.s(pi), a.v(fi), false, a.line, a.col);
		return Value::None();
	};
	for (const char *verb : {"get", "post", "put", "patch", "options", "head"}) {
		std::string V = upperStr(verb);
		S.method(verb, {{"pattern", "str"}, {"handler", "function"}}, "None", "Route " + V + " requests whose path matches the pattern (\"/users/:id\" fills request.params; \"/files/*\" takes the rest; a pattern with ( ) is a regular expression whose groups go to request.matches) to handler(request, response).", [route, V](Args &a) { return route(a, V, 0, 1); });
	}
	S.method("remove", {{"pattern", "str"}, {"handler", "function"}}, "None", "Route DELETE requests (delete is a keyword).", [route](Args &a) { return route(a, "DELETE", 0, 1); });
	S.method("route", {{"method", "Method | str"}, {"pattern", "str"}, {"handler", "function"}}, "None", "Route any method (an Http.Method member or a str such as \"PROPFIND\").", [route](Args &a) { return route(a, methodOf(a.v(0), "Http.Server.route", a.line, a.col), 1, 2); });
	S.method("mount", {{"prefix", "str"}, {"dir", "str"}}, "None", "Serve the files of a folder under a url prefix (GET and HEAD; index.html for a folder; Range and ETag). A path that leaves the folder (\"..\", a symbolic link out of it) is never served.", [self](Args &a) {
		ServerP s = self(a);
		if (a.s(0).empty() || a.s(0)[0] != '/')
			throw ValueError("Http.Server.mount: the prefix starts with \"/\"", a.line, a.col);
		std::error_code ec;
		if (!fs::is_directory(a.s(1), ec))
			throw ValueError("Http.Server.mount: '" + a.s(1) + "' is not a folder", a.line, a.col);
		std::string pre = a.s(0);
		while (pre.size() > 1 && pre.back() == '/')
			pre.pop_back();
		s->mounts.push_back({pre, a.s(1)});
		return Value::None();
	});
	for (const char *hook : {"before_routing", "before_handler", "after_routing", "on_error", "on_exception", "on_log"}) {
		std::string n = hook;
		std::string doc = n == "before_routing" || n == "before_handler" ? "A function (request, response) called " + std::string(n == "before_routing" ? "before the route is looked up" : "before the route's handler") + " (middleware). It returns Http.HookResult.HANDLED when it filled the response in; then nothing else runs for the request."
			: n == "on_exception" ? "A function (request, response, error_text) that builds the page when a handler failed (status 500 to start with)."
			: n == "on_error" ? "A function (request, response) that may change an answer with a status of 400 or more and no body."
			: n == "after_routing" ? "A function (request, response) that may change the answer after the handler."
			: "A function (request, response) called after the answer was sent; it only looks.";
		S.method(hook, {{"handler", "function"}}, "None", doc, [self, n](Args &a) {
			self(a)->hooks[n] = keep(a.v(0));
			return Value::None();
		});
	}
	S.method("use", {{"middleware", "function"}}, "None", "Alias of before_handler: a middleware (request, response) that returns Http.HookResult.HANDLED to answer by itself.", [self](Args &a) {
		self(a)->hooks["before_handler"] = keep(a.v(0));
		return Value::None();
	});
	auto cfg = [&](const char *name, const char *type, const char *doc, std::function<void(ServerState &, Args &)> f) {
		S.method(name, {{"value", type}}, "None", doc, [self, f](Args &a) {
			f(*self(a), a);
			return Value::None();
		});
	};
	cfg("set_max_body", "int", "The largest request body in bytes (default 8 MiB). A bigger one is answered with 413.", [](ServerState &s, Args &a) { s.maxBody = (size_t)std::max(0LL, a.i(0)); });
	cfg("set_max_header", "int", "The largest request head (request line and headers) in bytes (default 16 KiB); a bigger one is answered with 431.", [](ServerState &s, Args &a) { s.maxHeader = (size_t)std::max(256LL, a.i(0)); });
	cfg("set_max_connections", "int", "The most connections at the same time (default 10000); one more is answered with 503 and closed.", [](ServerState &s, Args &a) { s.maxConnections = (size_t)std::max(1LL, a.i(0)); });
	cfg("set_keep_alive", "float", "Seconds an idle keep-alive connection is kept (default 5).", [](ServerState &s, Args &a) { s.keepAlive = a.f(0); });
	cfg("set_header_timeout", "float", "Seconds a client has to send a whole request head (default 10); a slow one gets 408.", [](ServerState &s, Args &a) { s.headerTimeout = a.f(0); });
	cfg("set_read_timeout", "float", "Seconds the server waits for the next piece of a request body (default 30).", [](ServerState &s, Args &a) { s.readTimeout = a.f(0); });
	cfg("set_write_timeout", "float", "Seconds one write may wait for a slow client (default 30).", [](ServerState &s, Args &a) { s.writeTimeout = a.f(0); });
	cfg("set_max_requests", "int", "Requests served on one connection before it is closed (default 1000).", [](ServerState &s, Args &a) { s.maxRequests = (size_t)std::max(1LL, a.i(0)); });
	cfg("set_family", "Family", "Http.Family.IPV4, IPV6 or ANY (default) for the listening socket.", [](ServerState &s, Args &a) { s.family = a.i(0) == 4 ? 4 : a.i(0) == 6 ? 6 : 0; });
	cfg("set_default_headers", "dict", "Headers added to every answer that does not set them itself (a dict from str to str).", [](ServerState &s, Args &a) {
		s.defaultHeaders.clear();
		for (const auto &kv : pairsOf(a.v(0), "Http.Server.set_default_headers", a.line, a.col)) {
			if (!validHeaderName(kv.first) || !validHeaderValue(kv.second))
				throw ValueError("Http.Server.set_default_headers: bad header '" + kv.first + "'", a.line, a.col);
			s.defaultHeaders.push_back(kv);
		}
	});
	S.method("set_mime_type", {{"extension", "str"}, {"content_type", "str"}}, "None", "The content type served for files with this extension (\"md\", \"text/markdown\").", [self](Args &a) {
		self(a)->mimes[lowerStr(a.s(0))] = a.s(1);
		return Value::None();
	});
	S.method("update_certificates", {{"cert_pem", "str"}, {"key_pem", "str"}, {"key_password?", "str"}}, "None", "Replace the certificate of a running HTTPS server; new connections use it.", [self](Args &a) {
		ServerP s = self(a);
		if (!s->tls)
			throw ValueError("Http.Server.update_certificates: this is not an HTTPS server", a.line, a.col);
		std::string err;
		if (!net::update_server_cert(*s->ctx, a.s(0), a.s(1), a.has(2) ? a.s(2) : "", err))
			throw ValueError("Http.Server.update_certificates: " + err, a.line, a.col);
		return Value::None();
	});
	S.method("start", {{"host", "str"}, {"port", "int"}}, "int", "Start serving in the background (the connection tasks run beside the program) and return the port (port 0 picks a free one).", [self](Args &a) {
		ServerP s = self(a);
		std::string err;
		if (!startServer(s, a.s(0), (int)a.i(1), err))
			throw IOError("Http.Server.start: " + err, a.line, a.col);
		return Value::Int(s->port);
	});
	S.method("listen", {{"host", "str"}, {"port", "int"}}, "None", "Start serving and wait here until stop() is called (by a handler or another task).", [self](Args &a) {
		ServerP s = self(a);
		std::string err;
		if (!startServer(s, a.s(0), (int)a.i(1), err))
			throw IOError("Http.Server.listen: " + err, a.line, a.col);
		while (s->running && !s->stopping) {
			int r = concWaitFdFor(s->wake[0], false, -1, a.line, a.col);
			if (r < 0)
				std::this_thread::sleep_for(std::chrono::milliseconds(20));
		}
		if (getenv("YHTTP_DEBUG")) fprintf(stderr, "[Http] listen returns: running=%d stopping=%d\n", (int)s->running.load(), (int)s->stopping.load());
		return Value::None();
	});
	S.method("stop", {{"grace?", "float"}}, "None", "Stop gracefully: no new connections, idle connections end now, requests in progress finish (up to grace seconds, default 5; then the rest are cut).", [self](Args &a) {
		stopServer(self(a), a.has(0) ? a.f(0) : self(a)->grace);
		return Value::None();
	});
	S.method("port", {}, "int", "The port the server listens on (0 before it started).", [self](Args &a) { return Value::Int(self(a)->port); });
	S.method("is_running", {}, "bool", "True while the server accepts connections.", [self](Args &a) { return Value::Bool(self(a)->running.load()); });
	S.method("is_tls", {}, "bool", "True for an HTTPS server.", [self](Args &a) { return Value::Bool(self(a)->tls); });
	S.method("connection_count", {}, "int", "The number of open connections.", [self](Args &a) { return Value::Int(self(a)->nconn.load()); });
	S.method("served", {}, "int", "The number of requests answered so far.", [self](Args &a) { return Value::Int(self(a)->served.load()); });
	registerWebSocket(m, S);
}
