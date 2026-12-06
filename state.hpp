// What the client, the server and the WebSocket code share.
// Threads: cpp-httplib works on its own threads, but the y-- VM may only be used from the thread that runs the
// program. So a worker never touches a y-- value. It posts a task (plain data in, plain data out) to one queue and
// waits; the program's thread runs the tasks in handle(), in listen(), or while it waits in a client call.
#pragma once
#include "common.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <future>
#include <mutex>
#include <thread>

struct ProgramQueue {
	std::mutex mu;
	std::condition_variable cv;
	std::deque<std::function<void()>> tasks;
	std::atomic<int> sources{0}; // servers and connections that may post: while 0, client calls need no helper thread
};
ProgramQueue &programQueue();
int pumpProgram(double waitSeconds); // run the waiting tasks on the program's thread; returns how many
extern std::thread::id programThread;

// from a worker thread: run f on the program's thread and wait for its result. false: the program did not get to it
template <class R> bool onProgram(std::function<R()> f, R &out, int seconds = 60) {
	auto done = std::make_shared<std::promise<R>>();
	auto fut = done->get_future();
	auto &q = programQueue();
	{
		std::lock_guard<std::mutex> lk(q.mu);
		q.tasks.push_back([f, done] { done->set_value(f()); });
	}
	q.cv.notify_all();
	if (fut.wait_for(std::chrono::seconds(seconds)) != std::future_status::ready)
		return false;
	out = fut.get();
	return true;
}
void postProgram(std::function<void()> f); // from a worker thread: run f on the program's thread, do not wait

// run a blocking call of the program's thread. While it waits, the queue is served, so a program can talk to its
// own server without a second thread of y-- code.
template <class F> auto blocking(F f) -> decltype(f()) {
	if (programQueue().sources.load() == 0)
		return f();
	auto fut = std::async(std::launch::async, f);
	while (fut.wait_for(std::chrono::milliseconds(2)) != std::future_status::ready)
		pumpProgram(0);
	return fut.get();
}

extern std::unique_ptr<ymmlib::Caller> callFn;
inline bool isFn(const Value &v) { return v.type == ValueType::FUNCTION || v.type == ValueType::NATIVE_FUNCTION || v.type == ValueType::OVERLOAD; }
// Call a y-- function from any thread (a progress function, a body producer): on the program's thread it is called
// at once, from a worker it is handed over. An error it raises is printed and ok stays false; nothing escapes
// into cpp-httplib.
Value callY(const Value &fn, const std::vector<Value> &args, bool &ok, const char *what);

// the enums
extern const std::vector<std::pair<std::string, long long>> METHODS;
std::string methodName(long long v);             // "" for a value that is no Http.Method
std::string methodOf(const Value &v, const std::string &fn, int l, int c); // Http.Method member or a str, as the upper-case verb
Value methodValue(const std::string &verb);       // Http.Method member, or the str of an unknown verb

struct Reply { // what goes back to an HTTP client; made on the program's thread, applied on the worker
	int status = 200;
	std::string body, type = "text/plain; charset=utf-8", file, fileType;
	httplib::Headers headers;
	long long stream = -1; // id of a y-- function that produces the body piece by piece
	bool events = false;   // the pieces are server events
	// when made from an answer that exists already (hooks): only a change is applied
	bool fromAnswer = false;
	int origStatus = 0;
	std::string origBody, origType;
	std::vector<std::string> origHeaders; // "name:value", name in lower case
	bool answered = true; // false: a before hook that did not take the request
};
struct PeerInfo { // read from the TLS session on the worker thread
	std::string sni, cn, issuer, serial;
	std::vector<std::string> names;
	bool has = false;
};
struct WsConn {
	std::mutex mu;
	httplib::ws::WebSocket *ws = nullptr; // valid only while the worker's handler runs; guarded by mu
};
struct ServerState {
	std::unique_ptr<httplib::Server> svr;
	std::thread thread;
	int port = 0;
	bool tls = false, serving = false;
	std::atomic<bool> accepting{false}; // read by workers: false once the server was stopped, so a late request on an open connection gets a 503
	// everything below is used only on the program's thread
	std::vector<Value> fns; // route handlers and hooks
	std::unordered_map<std::string, size_t> hooks;
	std::unordered_map<long long, std::pair<Value, bool>> streams; // function, events
	long long nextStream = 0;
	std::unordered_map<WsConn *, Value> conns; // the y-- objects of the open WebSocket connections
	std::mutex wsMu;
	std::vector<std::shared_ptr<WsConn>> wsOpen; // every open WebSocket connection, for closing them when the server stops
};
using ServerP = std::shared_ptr<ServerState>;

extern ymmlib::Class *requestClass, *responseClass, *serverResponseClass, *wsConnClass, *formItemClass, *eventClass, *certClass;

Value headersDict(const httplib::Headers &h);
std::string eventText(const Value &ev, const std::string &where, int l, int c); // a ServerEvent as the wire text
Value eventValue(const std::string &data, const std::string &event, const std::string &id, long long retry);
Value formItemValue(const std::string &name, const std::string &content, const std::string &filename, const std::string &type);
PeerInfo peerOf(const httplib::Request &r);
Value requestValue(const httplib::Request &r, const PeerInfo &peer);
Value responseValue(const Reply &seed);
// read the ServerResponse a handler filled in; raises when a field has the wrong type
Reply readResponse(const ServerP &s, const Value &res, const std::string &where, const Reply &seed);
void applyReply(const ServerP &s, const Reply &r, httplib::Response &res); // on the worker thread
X509_STORE *storeFromPem(const std::string &pem);                         // nullptr when the text holds no certificate

void closeAllWebSockets(ServerState &s); // ends the connections that wait for a message, so the server's threads can finish
void registerEnums(ymmlib::Module &m);
void registerClient(ymmlib::Module &m);
void registerServer(ymmlib::Module &m);
void registerWebSocket(ymmlib::Module &m, ymmlib::Class &serverClass);
