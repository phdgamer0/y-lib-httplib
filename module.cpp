// Module setup: enums, plain functions, the small value classes, the helpers the other files use.
#include "server.hpp"
#include <boost/version.hpp>
#include <csignal>
#include <fstream>
using namespace ymmlib;

std::unique_ptr<Caller> callFn;
Module *g_module = nullptr;
Class *formItemClass = nullptr, *eventClass = nullptr, *certClass = nullptr;

Value callY(const Value &fn, const std::vector<Value> &args) {
	if (fn.type == ValueType::NATIVE_FUNCTION) // a native program: the function value gives the bridge lock back by itself
		return static_cast<NativeFunctionObject *>(fn.ref.get())->func(args, 0, 0);
	return (*callFn)(fn, args, 0, 0);
}
static const std::vector<std::pair<std::string, long long>> METHODS = {{"GET", 0}, {"HEAD", 1}, {"POST", 2}, {"PUT", 3}, {"DELETE", 4}, {"PATCH", 5}, {"OPTIONS", 6}, {"CONNECT", 7}, {"TRACE", 8}};
static std::string methodName(long long v) {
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
	if (s.empty() || !validHeaderName(s))
		throw ValueError(fn + ": '" + v.asString() + "' is not a method name", l, c);
	return s;
}
Value methodValue(const std::string &verb) {
	for (const auto &m : METHODS)
		if (m.first == verb)
			return Value::Int(m.second);
	return Value::String(verb);
}
Value bytesOrStr(const std::string &s) { return bytesBuilt(s); }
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
// JSON through the Json module's public functions (the installed library when there is one, else the built-in): one namespace lookup per process
static Value jsonCall(const char *fn, const std::vector<Value> &args, int l, int c) {
	static Value ns;
	ConcBridgeGuard g;
	if (ns.type != ValueType::CLASS)
		ns = callFn->module("Json");
	auto &sf = static_cast<ClassObject *>(ns.ref.get())->staticFields;
	auto it = sf.find(fn);
	if (it == sf.end() || it->second.type != ValueType::NATIVE_FUNCTION)
		throw ImportError(std::string("Http: the Json module has no function ") + fn, l, c);
	return static_cast<NativeFunctionObject *>(it->second.ref.get())->func(args, l, c);
}
Value jsonParse(const std::string &text, int l, int c) { return jsonCall("parse", {Value::String(text)}, l, c); }
std::string jsonStringify(const Value &v, int l, int c) { return jsonCall("stringify", {v}, l, c).asString(); }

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
	m.enumeration("Feature", "What a build of the library can do (see features()).", {{"TLS", 0}, {"GZIP", 1}});
}


void registerFunctions(Module &m) {
	m.fn("url_encode", {{"text", "str"}}, "str", "Percent-encode a text for use inside a url (one path part or one query value).", [](Args &a) { return Value::String(urlEncode(a.s(0))); });
	m.fn("url_decode", {{"text", "str"}}, "str", "The reverse of url_encode (a + is a space).", [](Args &a) { return Value::String(urlDecode(a.s(0), true)); });
	m.fn("path_encode", {{"text", "str"}}, "str", "Percent-encode a whole url path: the \"/\" signs stay.", [](Args &a) { return Value::String(urlEncode(a.s(0), true)); });
	m.fn("path_decode", {{"text", "str"}}, "str", "The reverse of path_encode.", [](Args &a) { return Value::String(urlDecode(a.s(0), false)); });
	m.fn("encode_query", {{"params", "dict"}}, "str", "A dict as the query part of a url: \"a=1&b=x%20y\" (without the question mark). A value that is not a str is written as text.", [](Args &a) {
		std::string out;
		for (const auto &kv : pairsOf(a.v(0), "Http.encode_query", a.line, a.col))
			out += std::string(out.empty() ? "" : "&") + urlEncode(kv.first) + "=" + urlEncode(kv.second);
		return Value::String(out);
	});
	m.fn("parse_query", {{"query", "str"}}, "dict", "The reverse of encode_query: \"a=1&b=x%20y\" as {\"a\": \"1\", \"b\": \"x y\"}. A repeated name keeps its first value.", [](Args &a) {
		std::string q = a.s(0);
		if (!q.empty() && q[0] == '?')
			q.erase(0, 1);
		return paramsDict(parseQuery(q));
	});
	m.fn("status_text", {{"status", "int"}}, "str", "The standard reason phrase of a status code (\"Not Found\" for 404); \"\" for an unknown code.", [](Args &a) { return Value::String(reasonOf((int)a.i(0))); });
	m.fn("guess_mime_type", {{"path", "str"}}, "str", "The content type for a file name or path by its extension; \"application/octet-stream\" when unknown.", [](Args &a) { return Value::String(mimeOf(a.s(0))); });
	m.fn("range_header", {{"first", "int"}, {"last?", "int"}}, "str", "The value of a Range header for bytes first to last (to the end when last is absent; a negative first means the last -first bytes). Use it as headers {\"Range\": Http.range_header(0, 99)}; the answer has status 206.", [](Args &a) {
		if (a.has(1) && a.i(1) < a.i(0))
			throw ValueError("Http.range_header: last is before first", a.line, a.col);
		return Value::String("bytes=" + (a.i(0) < 0 ? std::to_string(a.i(0)) : std::to_string(a.i(0)) + "-" + (a.has(1) ? std::to_string(a.i(1)) : "")));
	});
	m.fn("features", {}, "list[Feature]", "What this build of the library can do: Feature.TLS, and Feature.GZIP when zlib was found at build time.", [](Args &) {
		std::vector<Value> f{Value::Int(0)};
#ifdef YHTTP_ZLIB
		f.push_back(Value::Int(1));
#endif
		return Value::List(f);
	});
	m.fn("version", {}, "str", "The version of Boost.Beast this library is built on.", [](Args &) { return Value::String(std::string("Boost.Beast on Boost ") + BOOST_LIB_VERSION); });
}

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
#ifndef _WIN32
	signal(SIGPIPE, SIG_IGN);
#endif
	Module m(env, symbols, "Http", "HTTP and HTTPS client and server, WebSocket, on Boost.Beast and OpenSSL. Every connection is a y-- task: in a native program all workers serve.");
	g_module = &m;
	callFn.reset(new Caller(m.caller()));
	registerEnums(m);
	registerFunctions(m);

	Class &F = m.cls("FormItem", "One part of a multipart form: the fields name, content (str), filename and content_type. A server's request.files holds them; post_multipart takes a list of them.");
	formItemClass = &F;
	F.ctor({{"name", "str"}, {"content", "str | bytes | list[int]"}, {"filename?", "str"}, {"content_type?", "str"}}, "A form part. content is a str or bytes; give a filename for a file upload (content_type then defaults to application/octet-stream).", [](Args &a) -> void * {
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
		FormPart p;
		p.name = a.s(0);
		p.content = content;
		p.filename = slash == std::string::npos ? path : path.substr(slash + 1);
		p.type = a.has(2) ? a.s(2) : "application/octet-stream";
		p.file = true;
		return formItemValue(p);
	});
	F.method("bytes", {}, "bytes", "The content as bytes.", [](Args &a) { return bytesOrStr(a.self()->fields["content"].asString()); });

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
