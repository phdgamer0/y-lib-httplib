// Server state shared by server.cpp and ws.cpp
#pragma once
#include "http.hpp"
#include <regex>

struct WsSession; // ws.cpp
struct Route {
	std::string method, pattern;
	std::vector<std::string> segs; // "" never; ":name", "*" (the rest), or a literal
	bool rest = false;
	std::shared_ptr<std::regex> rx;
	YValP fn;
	bool ws = false;
};
struct Mount {
	std::string prefix, dir;
};
struct ServerState;
using ServerP = std::shared_ptr<ServerState>;
struct ConnRec {
	net::Conn *c;
	std::atomic<bool> busy{false};
};
struct ServerState : std::enable_shared_from_this<ServerState> {
	// settings (set before start, read by tasks)
	double keepAlive = 5, headerTimeout = 10, readTimeout = 30, writeTimeout = 30, grace = 5;
	size_t maxHeader = 16384, maxBody = 8u << 20, maxConnections = 10000, maxRequests = 1000, maxWsMessage = 16u << 20;
	int family = 0;
	std::vector<std::pair<std::string, std::string>> defaultHeaders;
	std::map<std::string, std::string> mimes;
	bool tls = false;
	std::shared_ptr<net::TlsContext> ctx;
	// routing (changed before start; read-only afterwards)
	std::vector<Route> routes;
	std::vector<Mount> mounts;
	std::map<std::string, YValP> hooks; // before_routing before_handler after_routing on_error on_exception on_log
	// running
	std::atomic<bool> stopping{false}, running{false};
	std::atomic<int> nconn{0};
	int lfd = -1, port = 0;
	int wake[2] = {-1, -1}; // a pipe: stop() writes a byte, listen() waits on it
	std::mutex mu;          // guards conns and ws
	std::set<ConnRec *> conns;
	std::vector<std::shared_ptr<WsSession>> ws;
	std::atomic<long long> served{0};
	~ServerState();
};
void addRoute(ServerState &s, const std::string &method, const std::string &pattern, const Value &fn, bool ws, int l, int c);
void stopServer(const ServerP &s, double grace);
ServerP startServer(const ServerP &s, const std::string &host, int port, std::string &error);
// the HTTP Upgrade of a WebSocket route (ws.cpp): takes the connection over until it closes. true: the connection was used
Value requestValue(const ReqData &r); // the objects belong to the calling worker: no lock needed
bool wsUpgrade(const ServerP &s, net::Conn &c, ReqData &rq, const Route &r, std::string &leftover);
void wsCloseAll(ServerState &s);
