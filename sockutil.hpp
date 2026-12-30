// Sockets on Windows and elsewhere. wake: a channel that wakes a wait or never does: a pipe, on Windows two connected loopback sockets (WSAPoll waits on sockets only).
#pragma once
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <mutex>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace sockutil {
// WSAStartup before the first socket; nothing ends it (the process does)
inline void startup() {
#ifdef _WIN32
	static std::once_flag once;
	std::call_once(once, [] {
		WSADATA d;
		WSAStartup(MAKEWORD(2, 2), &d);
	});
#endif
}
inline void nonblocking(int fd) {
#ifdef _WIN32
	u_long one = 1;
	ioctlsocket((SOCKET)fd, FIONBIO, &one);
#else
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
#endif
}
// fds[0] is read, fds[1] is written by send(); both non-blocking
inline bool pair(int fds[2]) {
#ifdef _WIN32
	startup();
	SOCKET ls = ::socket(AF_INET, SOCK_STREAM, 0), a = ::socket(AF_INET, SOCK_STREAM, 0), b = INVALID_SOCKET;
	sockaddr_in sa{};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int len = sizeof sa;
	bool ok = ls != INVALID_SOCKET && a != INVALID_SOCKET && ::bind(ls, (sockaddr *)&sa, sizeof sa) == 0 && ::listen(ls, 4) == 0 && getsockname(ls, (sockaddr *)&sa, &len) == 0 && ::connect(a, (sockaddr *)&sa, sizeof sa) == 0;
	// another process may connect to the listener first: only the peer that is our own socket counts, strangers are closed
	sockaddr_in me{}, peer{};
	int ml = sizeof me;
	ok = ok && getsockname(a, (sockaddr *)&me, &ml) == 0;
	for (int i = 0; ok && i < 4 && b == INVALID_SOCKET; i++) {
		int pl = sizeof peer;
		SOCKET c = ::accept(ls, (sockaddr *)&peer, &pl);
		if (c == INVALID_SOCKET)
			break;
		if (peer.sin_addr.s_addr == me.sin_addr.s_addr && peer.sin_port == me.sin_port)
			b = c;
		else
			closesocket(c);
	}
	if (ls != INVALID_SOCKET)
		closesocket(ls);
	if (!ok || b == INVALID_SOCKET) {
		if (a != INVALID_SOCKET)
			closesocket(a);
		return false;
	}
	fds[0] = (int)b;
	fds[1] = (int)a;
#else
	if (::pipe(fds) != 0)
		return false;
#endif
	nonblocking(fds[0]);
	nonblocking(fds[1]);
	return true;
}
inline void send(int fd) {
	char b = 1;
#ifdef _WIN32
	(void)!::send((SOCKET)fd, &b, 1, 0);
#else
	(void)!::write(fd, &b, 1);
#endif
}
// Windows sends the SYN of a connect to a closed port again and again: the refusal comes after about 2 s. On the loopback nothing is lost, so the first answer counts.
inline void loopback_fast_refuse(int fd, const sockaddr *a) {
#ifdef _WIN32
	bool lo = (a->sa_family == AF_INET && (ntohl(((const sockaddr_in *)a)->sin_addr.s_addr) >> 24) == 127) || (a->sa_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((const sockaddr_in6 *)a)->sin6_addr));
	if (!lo)
		return;
	TCP_INITIAL_RTO_PARAMETERS p{TCP_INITIAL_RTO_UNSPECIFIED_RTT, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS};
	DWORD n = 0;
	WSAIoctl((SOCKET)fd, SIO_TCP_INITIAL_RTO, &p, sizeof p, nullptr, 0, &n, nullptr, nullptr);
#else
	(void)fd;
	(void)a;
#endif
}
inline void close(int fd) {
#ifdef _WIN32
	closesocket((SOCKET)fd);
#else
	::close(fd);
#endif
}
} // namespace sockutil
