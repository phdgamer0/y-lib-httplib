// A small HTTP/1.1 keep-alive load generator (no wrk / oha / hey on the machine): epoll, T threads, C connections each.
// usage: loadgen <port> <path> <seconds> <connections> [threads=2] [--idle]   prints: rps, p50/p99 latency (ms), errors
// --idle: open the connections, send nothing, print "ready" and wait for a byte on stdin (for memory measurements)
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
using clk = std::chrono::steady_clock;
struct Conn {
	int fd;
	clk::time_point sent;
	std::string buf;
	long need = -1;     // body bytes still to come
	size_t headEnd = 0;
};
static int dial(int port) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in a{};
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t)port);
	inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
	if (connect(fd, (sockaddr *)&a, sizeof a) != 0) {
		close(fd);
		return -1;
	}
	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
	fcntl(fd, F_SETFL, O_NONBLOCK);
	return fd;
}
int main(int argc, char **argv) {
	if (argc < 5) {
		fprintf(stderr, "usage: loadgen port path seconds connections [threads] [--idle]\n");
		return 2;
	}
	int port = atoi(argv[1]);
	std::string path = argv[2];
	double secs = atof(argv[3]);
	int conns = atoi(argv[4]), threads = argc > 5 && argv[5][0] != '-' ? atoi(argv[5]) : 2;
	bool idle = false;
	for (int i = 5; i < argc; i++)
		if (!strcmp(argv[i], "--idle"))
			idle = true;
	if (idle) {
		std::vector<int> fds;
		for (int i = 0; i < conns; i++) {
			int fd = dial(port);
			if (fd < 0) {
				fprintf(stderr, "connect %d failed\n", i);
				break;
			}
			fds.push_back(fd);
		}
		printf("ready %zu\n", fds.size());
		fflush(stdout);
		char c;
		(void)!read(0, &c, 1);
		return 0;
	}
	std::string req = "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n";
	std::atomic<long> total{0}, errors{0};
	std::vector<std::vector<double>> lat(threads);
	auto end = clk::now() + std::chrono::milliseconds((long)(secs * 1000));
	auto work = [&](int t) {
		int ep = epoll_create1(0);
		std::vector<Conn> cs(conns / threads + (t < conns % threads));
		for (auto &c : cs) {
			c.fd = dial(port);
			if (c.fd < 0) {
				errors++;
				continue;
			}
			epoll_event ev{EPOLLIN, {.ptr = &c}};
			epoll_ctl(ep, EPOLL_CTL_ADD, c.fd, &ev);
			c.sent = clk::now();
			(void)!write(c.fd, req.data(), req.size());
		}
		epoll_event evs[256];
		while (clk::now() < end) {
			int n = epoll_wait(ep, evs, 256, 50);
			for (int i = 0; i < n; i++) {
				Conn &c = *(Conn *)evs[i].data.ptr;
				char tmp[65536];
				ssize_t r = read(c.fd, tmp, sizeof tmp);
				if (r <= 0) {
					if (r < 0 && errno == EAGAIN)
						continue;
					errors++;
					epoll_ctl(ep, EPOLL_CTL_DEL, c.fd, nullptr);
					close(c.fd);
					c.fd = dial(port); // the server closed it (a request limit, a stop): connect again
					c.buf.clear();
					c.need = -1;
					if (c.fd >= 0) {
						epoll_event nev{EPOLLIN, {.ptr = &c}};
						epoll_ctl(ep, EPOLL_CTL_ADD, c.fd, &nev);
						c.sent = clk::now();
						(void)!write(c.fd, req.data(), req.size());
					}
					continue;
				}
				c.buf.append(tmp, (size_t)r);
				for (;;) {
					if (c.need < 0) {
						size_t he = c.buf.find("\r\n\r\n");
						if (he == std::string::npos)
							break;
						size_t cl = c.buf.find("Content-Length: ");
						if (cl == std::string::npos || cl > he)
							cl = c.buf.find("content-length: ");
						c.need = cl != std::string::npos && cl < he ? atol(c.buf.c_str() + cl + 16) : 0;
						c.buf.erase(0, he + 4);
					}
					if ((long)c.buf.size() < c.need)
						break;
					c.buf.erase(0, (size_t)c.need);
					c.need = -1;
					auto now = clk::now();
					lat[t].push_back(std::chrono::duration<double, std::milli>(now - c.sent).count());
					total++;
					c.sent = now;
					(void)!write(c.fd, req.data(), req.size());
				}
			}
		}
		for (auto &c : cs)
			if (c.fd >= 0)
				close(c.fd);
	};
	auto t0 = clk::now();
	std::vector<std::thread> th;
	for (int t = 0; t < threads; t++)
		th.emplace_back(work, t);
	for (auto &x : th)
		x.join();
	double el = std::chrono::duration<double>(clk::now() - t0).count();
	std::vector<double> all;
	for (auto &v : lat)
		all.insert(all.end(), v.begin(), v.end());
	std::sort(all.begin(), all.end());
	auto pct = [&](double p) { return all.empty() ? 0.0 : all[std::min(all.size() - 1, (size_t)(p * all.size()))]; };
	printf("rps %.0f  p50 %.3f ms  p99 %.3f ms  total %ld  errors %ld\n", total.load() / el, pct(0.5), pct(0.99), total.load(), errors.load());
}
