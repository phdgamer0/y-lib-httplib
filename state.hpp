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

struct Reply { // what goes back to an HTTP client; made on the program's thread, applied on the worker
	int status = 200;
	std::string body, type = "text/plain; charset=utf-8", file;
	httplib::Headers headers;
	long long stream = -1; // id of a y-- function that produces the body piece by piece
	bool hasBody = false, handled = true;
};
struct PeerInfo { // read from the TLS session on the worker thread
	std::string sni, cn, issuer, serial;
	std::vector<std::string> names;
	bool has = false;
};
struct WsConn;
struct ServerState {
	std::unique_ptr<httplib::Server> svr;
	std::thread thread;
	int port = 0;
	bool tls = false, serving = false;
	// everything below is used only on the program's thread
	std::vector<Value> handlers;
	std::unordered_map<long long, Value> streams;
	long long nextStream = 0;
	std::unordered_map<std::string, Value> hooks;
	std::unordered_map<WsConn *, Value> conns; // the y-- objects of the open WebSocket connections
};
using ServerP = std::shared_ptr<ServerState>;

extern ymmlib::Class *requestClass, *responseClass, *wsConnClass;
extern std::unique_ptr<ymmlib::Caller> callFn;

Value headersDict(const httplib::Headers &h);
PeerInfo peerOf(const httplib::Request &r);
Value requestValue(const httplib::Request &r, const PeerInfo &peer);
// what a handler returned -> a reply. `base` holds what is already decided (status of an error page, ...)
Reply replyOf(const ServerP &s, const Value &v, const std::string &where, Reply base = Reply());
void applyReply(const ServerP &s, const Reply &r, httplib::Response &res); // on the worker thread
X509_STORE *storeFromPem(const std::string &pem);                         // nullptr when the text holds no certificate

void registerClient(ymmlib::Module &m);
void registerServer(ymmlib::Module &m);
void registerWebSocket(ymmlib::Module &m, ymmlib::Class &serverClass);
