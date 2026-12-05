// Http: client, server, TLS. (Socket is a second library built from this folder: sockets.cpp.)
#include "state.hpp"

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	ymmlib::Module m(env, symbols, "Http", "HTTP and HTTPS client and server (cpp-httplib). A server's handlers run on the thread of the program, one at a time.");
	registerClient(m);
	registerServer(m);
	m.finish();
}
