#include "state.hpp"
#include <csignal>
#include <fstream>
using namespace ymmlib;

std::thread::id programThread;
Class *formItemClass = nullptr, *eventClass = nullptr, *certClass = nullptr;

const std::vector<std::pair<std::string, long long>> METHODS = {{"GET", 0}, {"HEAD", 1}, {"POST", 2}, {"PUT", 3}, {"DELETE", 4}, {"PATCH", 5}, {"OPTIONS", 6}, {"CONNECT", 7}, {"TRACE", 8}};
std::string methodName(long long v) {
	for (const auto &m : METHODS)
		if (m.second == v)
			return m.first;
	return "";
}
std::string methodOf(const Value &v, const std::string &fn, int l, int c) {
	if (v.type == ValueType::INT) {
		std::string n = methodName(v.asInt());
		if (n.empty())
			throw ValueError(fn + ": " + std::to_string(v.asInt()) + " is not an Http.Method", l, c);
		return n;
	}
	std::string s = upperStr(v.asString());
	if (s.empty() || s.find_first_of(" \t\r\n") != std::string::npos)
		throw ValueError(fn + ": '" + v.asString() + "' is not a method name", l, c);
	return s;
}
Value methodValue(const std::string &verb) {
	for (const auto &m : METHODS)
		if (m.first == verb)
			return Value::Int(m.second);
	return Value::String(verb);
}

static Value invokeY(const Value &fn, const std::vector<Value> &args, bool &good, const char *what) {
	try {
		Value v = (*callFn)(fn, args, 0, 0);
		good = true;
		return v;
	} catch (const LangError &e) {
		fprintf(stderr, "[Http] %s failed: %s: %s\n", what, e.type.c_str(), e.message.c_str());
		good = false;
		return Value::None();
	}
}
Value callY(const Value &fn, const std::vector<Value> &args, bool &ok, const char *what) {
	if (std::this_thread::get_id() == programThread)
		return invokeY(fn, args, ok, what);
	struct R {
		Value v;
		bool good = false;
	};
	R r;
	// everything is copied into the task: it may still be queued when this call gives up
	std::function<R()> f = [fn, args, what]() {
		R x;
		x.v = invokeY(fn, args, x.good, what);
		return x;
	};
	ok = onProgram<R>(f, r) && r.good;
	return r.v;
}

Value headersDict(const httplib::Headers &h) {
	std::unordered_map<Value, Value, ValueHash, ValueEqual> out;
	for (const auto &kv : h) {
		Value key = Value::String(lowerStr(kv.first));
		auto it = out.find(key);
		out[key] = Value::String(it == out.end() ? kv.second : it->second.asString() + ", " + kv.second); // a repeated header is joined
	}
	return Value::Dict(out);
}
Value formItemValue(const std::string &name, const std::string &content, const std::string &filename, const std::string &type) {
	Value v = formItemClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["name"] = Value::String(name);
	f["content"] = Value::String(content);
	f["filename"] = Value::String(filename);
	f["content_type"] = Value::String(type);
	return v;
}
Value eventValue(const std::string &data, const std::string &event, const std::string &id, long long retry) {
	Value v = eventClass->make(nullptr);
	auto &f = static_cast<InstanceObject *>(v.ref.get())->fields;
	f["data"] = Value::String(data);
	f["event"] = Value::String(event);
	f["id"] = Value::String(id);
	f["retry"] = Value::Int(retry);
	return v;
}
std::string eventText(const Value &ev, const std::string &where, int l, int c) {
	if (ev.type != ValueType::INSTANCE)
		throw TypeError(where + ": expected a ServerEvent, got " + typeOf(ev), l, c);
	auto &f = static_cast<InstanceObject *>(ev.ref.get())->fields;
	auto str = [&](const char *k) { auto it = f.find(k); return it != f.end() && it->second.type == ValueType::STRING ? it->second.asString() : std::string(); };
	auto num = [&](const char *k) { auto it = f.find(k); return it != f.end() && it->second.type == ValueType::INT ? it->second.asInt() : 0LL; };
	std::string out, event = str("event"), id = str("id"), d = str("data");
	if (!event.empty() && event != "message")
		out += "event: " + event + "\n";
	if (!id.empty())
		out += "id: " + id + "\n";
	if (num("retry") > 0)
		out += "retry: " + std::to_string(num("retry")) + "\n";
	for (size_t start = 0;;) { // every line of the data gets its own "data:" field
		size_t nl = d.find('\n', start);
		out += "data: " + d.substr(start, nl == std::string::npos ? std::string::npos : nl - start) + "\n";
		if (nl == std::string::npos)
			break;
		start = nl + 1;
	}
	return out + "\n";
}

void registerEnums(Module &m) {
	std::vector<std::pair<std::string, long long>> methods = METHODS;
	m.enumeration("Method", "HTTP request methods. Where a method is asked, a str such as \"PROPFIND\" is accepted too.", methods);
	m.enumeration("Status", "HTTP status codes.", {
		{"CONTINUE", 100}, {"SWITCHING_PROTOCOLS", 101}, {"PROCESSING", 102}, {"EARLY_HINTS", 103},
		{"OK", 200}, {"CREATED", 201}, {"ACCEPTED", 202}, {"NON_AUTHORITATIVE_INFORMATION", 203}, {"NO_CONTENT", 204}, {"RESET_CONTENT", 205}, {"PARTIAL_CONTENT", 206}, {"MULTI_STATUS", 207}, {"ALREADY_REPORTED", 208}, {"IM_USED", 226},
		{"MULTIPLE_CHOICES", 300}, {"MOVED_PERMANENTLY", 301}, {"FOUND", 302}, {"SEE_OTHER", 303}, {"NOT_MODIFIED", 304}, {"USE_PROXY", 305}, {"TEMPORARY_REDIRECT", 307}, {"PERMANENT_REDIRECT", 308},
		{"BAD_REQUEST", 400}, {"UNAUTHORIZED", 401}, {"PAYMENT_REQUIRED", 402}, {"FORBIDDEN", 403}, {"NOT_FOUND", 404}, {"METHOD_NOT_ALLOWED", 405}, {"NOT_ACCEPTABLE", 406}, {"PROXY_AUTHENTICATION_REQUIRED", 407}, {"REQUEST_TIMEOUT", 408}, {"CONFLICT", 409}, {"GONE", 410}, {"LENGTH_REQUIRED", 411}, {"PRECONDITION_FAILED", 412}, {"PAYLOAD_TOO_LARGE", 413}, {"URI_TOO_LONG", 414}, {"UNSUPPORTED_MEDIA_TYPE", 415}, {"RANGE_NOT_SATISFIABLE", 416}, {"EXPECTATION_FAILED", 417}, {"IM_A_TEAPOT", 418}, {"MISDIRECTED_REQUEST", 421}, {"UNPROCESSABLE_CONTENT", 422}, {"LOCKED", 423}, {"FAILED_DEPENDENCY", 424}, {"TOO_EARLY", 425}, {"UPGRADE_REQUIRED", 426}, {"PRECONDITION_REQUIRED", 428}, {"TOO_MANY_REQUESTS", 429}, {"REQUEST_HEADER_FIELDS_TOO_LARGE", 431}, {"UNAVAILABLE_FOR_LEGAL_REASONS", 451},
		{"INTERNAL_SERVER_ERROR", 500}, {"NOT_IMPLEMENTED", 501}, {"BAD_GATEWAY", 502}, {"SERVICE_UNAVAILABLE", 503}, {"GATEWAY_TIMEOUT", 504}, {"HTTP_VERSION_NOT_SUPPORTED", 505}, {"VARIANT_ALSO_NEGOTIATES", 506}, {"INSUFFICIENT_STORAGE", 507}, {"LOOP_DETECTED", 508}, {"NOT_EXTENDED", 510}, {"NETWORK_AUTHENTICATION_REQUIRED", 511}});
	m.enumeration("Family", "Which IP version a client or server uses.", {{"ANY", 0}, {"IPV4", 4}, {"IPV6", 6}});
	m.enumeration("TlsVersion", "TLS protocol versions, for set_tls_versions.", {{"TLS1_2", 0x0303}, {"TLS1_3", 0x0304}});
	m.enumeration("HookResult", "What a before_routing or before_handler function returns: HANDLED when it filled in the response, UNHANDLED to let the request go on.", {{"UNHANDLED", 0}, {"HANDLED", 1}});
	m.enumeration("WebSocketEvent", "What happened on a WebSocket connection (the second argument of a WebSocket handler, and the type of a message).", {{"OPEN", 0}, {"TEXT", 1}, {"BINARY", 2}, {"CLOSE", 3}});
	m.enumeration("CloseCode", "WebSocket close codes (a code from 3000 to 4999 is also accepted where one is asked).", {{"NORMAL", 1000}, {"GOING_AWAY", 1001}, {"PROTOCOL_ERROR", 1002}, {"UNSUPPORTED_DATA", 1003}, {"NO_STATUS", 1005}, {"ABNORMAL", 1006}, {"INVALID_PAYLOAD", 1007}, {"POLICY_VIOLATION", 1008}, {"MESSAGE_TOO_BIG", 1009}, {"MANDATORY_EXTENSION", 1010}, {"INTERNAL_ERROR", 1011}});
	m.enumeration("Feature", "What a build of the library can do (see features()).", {{"TLS", 0}, {"GZIP", 1}, {"BROTLI", 2}, {"ZSTD", 3}});
}

static void registerFunctions(Module &m) {
	m.fn("url_encode", {{"text", "str"}}, "str", "Percent-encode a text for use inside a url (one path part or one query value).", [](Args &a) { return Value::String(httplib::encode_uri_component(a.s(0))); });
	m.fn("url_decode", {{"text", "str"}}, "str", "The reverse of url_encode.", [](Args &a) { return Value::String(httplib::decode_uri_component(a.s(0))); });
	m.fn("path_encode", {{"text", "str"}}, "str", "Percent-encode a whole url path: the \"/\" signs stay.", [](Args &a) { return Value::String(httplib::encode_uri(a.s(0))); });
	m.fn("path_decode", {{"text", "str"}}, "str", "The reverse of path_encode.", [](Args &a) { return Value::String(httplib::decode_uri(a.s(0))); });
	m.fn("encode_query", {{"params", "dict"}}, "str", "A dict as the query part of a url: \"a=1&b=x%20y\" (without the question mark). A value that is not a str is written as text.", [](Args &a) {
		std::string out;
		for (const auto &kv : pairsOf(a.v(0), "Http.encode_query", a.line, a.col))
			out += std::string(out.empty() ? "" : "&") + httplib::encode_uri_component(kv.first) + "=" + httplib::encode_uri_component(kv.second);
		return Value::String(out);
	});
	m.fn("parse_query", {{"query", "str"}}, "dict", "The reverse of encode_query: \"a=1&b=x%20y\" as {\"a\": \"1\", \"b\": \"x y\"}. A repeated name keeps its first value.", [](Args &a) {
		httplib::Params p;
		std::string q = a.s(0);
		if (!q.empty() && q[0] == '?')
			q.erase(0, 1);
		httplib::detail::parse_query_text(q, p);
		std::unordered_map<Value, Value, ValueHash, ValueEqual> out;
		for (const auto &kv : p)
			out.emplace(Value::String(kv.first), Value::String(kv.second));
		return Value::Dict(out);
	});
	m.fn("status_text", {{"status", "int"}}, "str", "The standard reason phrase of a status code (\"Not Found\" for 404); \"\" for an unknown code.", [](Args &a) { return Value::String(httplib::status_message((int)a.i(0))); });
	m.fn("guess_mime_type", {{"path", "str"}}, "str", "The content type for a file name or path by its extension; \"application/octet-stream\" when unknown.", [](Args &a) { return Value::String(httplib::detail::find_content_type(a.s(0), {}, "application/octet-stream")); });
	m.fn("range_header", {{"first", "int"}, {"last?", "int"}}, "str", "The value of a Range header for bytes first to last (to the end when last is absent; a negative first means the last -first bytes). Use it as headers {\"Range\": Http.range_header(0, 99)}; the answer has status 206.", [](Args &a) {
		if (a.has(1) && a.i(1) < a.i(0))
			throw ValueError("Http.range_header: last is before first", a.line, a.col);
		return Value::String("bytes=" + (a.i(0) < 0 ? std::to_string(a.i(0)) : std::to_string(a.i(0)) + "-" + (a.has(1) ? std::to_string(a.i(1)) : "")));
	});
	m.fn("features", {}, "list[Feature]", "What this build of the library can do: Feature.TLS, and the compressions Feature.GZIP, Feature.BROTLI, Feature.ZSTD that were installed when it was built.", [](Args &) {
		std::vector<Value> f{Value::Int(0)};
#ifdef CPPHTTPLIB_ZLIB_SUPPORT
		f.push_back(Value::Int(1));
#endif
#ifdef CPPHTTPLIB_BROTLI_SUPPORT
		f.push_back(Value::Int(2));
#endif
#ifdef CPPHTTPLIB_ZSTD_SUPPORT
		f.push_back(Value::Int(3));
#endif
		return Value::List(f);
	});
	m.fn("version", {}, "str", "The version of cpp-httplib this library is built on.", [](Args &) { return Value::String(CPPHTTPLIB_VERSION); });
}

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	programThread = std::this_thread::get_id();
#ifndef _WIN32
	signal(SIGPIPE, SIG_IGN); // a write to a closed TLS connection must be an error, not the end of the program
#endif
	Module m(env, symbols, "Http", "HTTP and HTTPS client and server, WebSocket (cpp-httplib). A server's handlers run on the thread of the program, one at a time.");
	callFn.reset(new Caller(m.caller()));
	registerEnums(m);
	registerFunctions(m);

	Class &F = m.cls("FormItem", "One part of a multipart form: the fields name, content (str), filename and content_type. A server's request.files holds them; post_multipart takes a list of them.");
	formItemClass = &F;
	F.ctor({{"name", "str"}, {"content", "str | list[int]"}, {"filename?", "str"}, {"content_type?", "str"}}, "A form part. content is a str or bytes; give a filename for a file upload (content_type then defaults to application/octet-stream).", [](Args &a) -> void * {
		bool file = a.has(2);
		auto &f = a.self()->fields;
		f["name"] = a.v(0);
		f["content"] = Value::String(dataOf(a.v(1), "Http.FormItem", a.line, a.col));
		f["filename"] = Value::String(file ? a.s(2) : "");
		f["content_type"] = Value::String(a.has(3) ? a.s(3) : file ? "application/octet-stream" : "");
		return nullptr;
	});
	F.staticFn("from_file", {{"name", "str"}, {"path", "str"}, {"content_type?", "str"}}, "FormItem", "A file upload read from disk; the file name sent is the last part of path.", [](Args &a) {
		std::ifstream in(a.s(1), std::ios::binary);
		if (!in)
			throw FileNotFoundError("Http.FormItem.from_file: cannot open '" + a.s(1) + "'", a.line, a.col);
		std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		std::string path = a.s(1);
		size_t slash = path.find_last_of("/\\");
		return formItemValue(a.s(0), content, slash == std::string::npos ? path : path.substr(slash + 1), a.has(2) ? a.s(2) : "application/octet-stream");
	});
	F.method("bytes", {}, "list[int]", "The content as bytes.", [](Args &a) { return bytesValue(a.self()->fields["content"].asString()); });

	Class &E = m.cls("ServerEvent", "One server-sent event: the fields data (str), event (the name, \"\" for none), id and retry (milliseconds, 0 for none). Made by the program for set_events, and returned by an EventStream.");
	eventClass = &E;
	E.ctor({{"data", "str"}, {"event?", "str"}, {"id?", "str"}, {"retry?", "int"}}, "An event to send. A data text with several lines is sent as several data fields.", [](Args &a) -> void * {
		auto &f = a.self()->fields;
		f["data"] = a.v(0);
		f["event"] = Value::String(a.has(1) ? a.s(1) : "");
		f["id"] = Value::String(a.has(2) ? a.s(2) : "");
		f["retry"] = Value::Int(a.has(3) ? a.i(3) : 0);
		return nullptr;
	});
	E.method("text", {}, "str", "The event as it goes over the wire (\"event: x\\ndata: y\\n\\n\").", [](Args &a) { return Value::String(eventText(a.all[0], "Http.ServerEvent.text", a.line, a.col)); });

	Class &C = m.cls("PeerCertificate", "The certificate a TLS client showed to a server (mutual TLS). Fields: name (the common name), issuer, serial, names (the subject alternative names).");
	certClass = &C;

	registerClient(m);
	registerServer(m);
	m.finish();
}
