// What the client, the server and the WebSocket code share. See docs/design.md.
// Threads: none of our own. A connection is served by a y-- task (concSpawn); y-- values are made, read and freed
// only under ConcBridgeGuard (a no-op in the VM, the bridge lock in a native program with several workers).
#pragma once
#include "net.hpp"
#include "util.hpp"
#include "ylang/conc.hpp"
#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using ymmlib::Args;
using ymmlib::Class;
using ymmlib::Module;
using ymmlib::Caller;

// a y-- value kept by C++ data that outlives one call: made and freed under the bridge lock
struct YVal {
	Value v;
	explicit YVal(const Value &x) : v(x) {}
	~YVal() {
		ConcBridgeGuard g;
		v = Value::None();
	}
};
using YValP = std::shared_ptr<YVal>;
// a local y-- value: freed under the bridge lock
struct GVal {
	Value v;
	GVal() = default;
	GVal(const GVal &) = delete;
	~GVal() {
		if (v.ref) {
			ConcBridgeGuard g;
			v = Value::None();
		}
	}
};
inline YValP keep(const Value &v) { return std::make_shared<YVal>(v); }

extern std::unique_ptr<Caller> callFn;
inline bool isFn(const Value &v) { return v.type == ValueType::FUNCTION || v.type == ValueType::NATIVE_FUNCTION || v.type == ValueType::OVERLOAD; }
// call a y-- function value from a task of the library. A native function value (a native program) is called directly:
// its callback gives the bridge lock back itself. Throws LangError.
Value callY(const Value &fn, const std::vector<Value> &args);

// ---- plain data
struct Hdrs { // header fields in order; names compared in lower case
	std::vector<std::pair<std::string, std::string>> v;
	const std::string *find(const std::string &lname) const {
		for (const auto &kv : v)
			if (lowerStr(kv.first) == lname)
				return &kv.second;
		return nullptr;
	}
	std::string get(const std::string &lname, const std::string &fallback = "") const {
		const std::string *s = find(lname);
		return s ? *s : fallback;
	}
	void set(const std::string &name, const std::string &value) {
		std::string l = lowerStr(name);
		for (auto it = v.begin(); it != v.end();)
			it = lowerStr(it->first) == l ? v.erase(it) : it + 1;
		v.emplace_back(name, value);
	}
	void add(const std::string &name, const std::string &value) { v.emplace_back(name, value); }
};
using Params = std::vector<std::pair<std::string, std::string>>;

struct FormPart {
	std::string name, filename, type, content;
	bool file = false;
};
struct ReqData {
	std::string method, target, path, query_text, version = "HTTP/1.1", body, matched_route;
	Hdrs headers, trailers;
	Params query, params, cookies, form;
	std::vector<FormPart> files;
	std::vector<std::string> matches;
	std::vector<std::pair<long long, long long>> ranges;
	bool multipart = false, keepAlive = true;
	std::string remote_addr, local_addr, sni;
	int remote_port = 0, local_port = 0;
	bool has_cert = false;
	std::string cert_cn, cert_issuer, cert_serial;
	std::vector<std::string> cert_names;
};
struct ReplyData {
	int status = 200;
	std::string body, type = "text/plain; charset=utf-8", file, fileType;
	Hdrs headers;
	std::vector<std::string> cookies; // Set-Cookie lines
	YValP stream;                     // a y-- function that makes the body piece by piece
	bool events = false, chunked = false;
};

// ---- helpers (util.cpp)
std::string urlDecode(const std::string &s, bool plus);
std::string urlEncode(const std::string &s, bool keepSlash = false);
Params parseQuery(const std::string &q);
std::string reasonOf(int status);
std::string mimeOf(const std::string &path);
bool validHeaderName(const std::string &n);
bool validHeaderValue(const std::string &v);
std::string httpDate();
std::string base64(const std::string &in);
std::string base64Decode(const std::string &in);
struct Url {
	std::string scheme, host, path = "/", user, password;
	int port = 0;
	bool ipv6 = false;
};
bool parseUrl(const std::string &u, Url &out); // http, https, ws, wss; false on a bad url
// multipart/form-data body -> parts; false on a malformed body
bool parseMultipart(const std::string &body, const std::string &boundary, ReqData &out);
std::string multipartBody(const std::vector<FormPart> &parts, const std::string &boundary);
std::string gunzip(const std::string &in, bool &ok);
std::string gzipText(const std::string &in);
std::string sha1(const std::string &in);

// ---- values
extern Class *requestClass, *responseClass, *serverResponseClass, *wsConnClass, *formItemClass, *eventClass, *certClass, *wsMessageClass;
Value headersDict(const Hdrs &h);
Value paramsDict(const Params &p);
Value formItemValue(const FormPart &p);
Value methodValue(const std::string &verb);
std::string methodOf(const Value &v, const std::string &fn, int l, int c);
Value bytesOrStr(const std::string &s); // the built-in bytes value
std::string eventText(const Value &ev, const std::string &where, int l, int c);
Value eventValue(const std::string &data, const std::string &event, const std::string &id, long long retry);
Value jsonParse(const std::string &text, int l, int c);
std::string jsonStringify(const Value &v, int l, int c);

// ---- the pieces
void registerEnums(Module &m);
void registerFunctions(Module &m);
void registerClient(Module &m);
void registerServer(Module &m);
void registerWebSocket(Module &m, Class &serverClass);
extern Module *g_module;
