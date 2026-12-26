#pragma once
// Tiny cross-platform socket shim (Winsock <-> POSIX).

#include <cstdint>

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32.lib")

namespace probecraft {
using socket_t = SOCKET;
inline constexpr socket_t kInvalidSocket = INVALID_SOCKET;
inline void SockClose(socket_t s) { closesocket(s); }
inline int LastSockError() { return WSAGetLastError(); }
inline bool NetStartup() { WSADATA w; return WSAStartup(MAKEWORD(2, 2), &w) == 0; }
inline void NetCleanup() { WSACleanup(); }
inline bool ErrIsTimeout(int e) { return e == WSAETIMEDOUT || e == WSAEWOULDBLOCK; }
inline void SetSockRecvTimeout(socket_t s, int ms) {
    DWORD tv = static_cast<DWORD>(ms < 0 ? 0 : ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
}
inline int SelectRead(socket_t /*maxfd*/, fd_set* r, int ms) {
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    return select(0, r, nullptr, nullptr, &tv);
}
} // namespace probecraft

#else // POSIX

#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>

#ifndef SOCKET_ERROR
#define SOCKET_ERROR (-1)
#endif

namespace probecraft {
using socket_t = int;
inline constexpr socket_t kInvalidSocket = -1;
inline void SockClose(socket_t s) { ::close(s); }
inline int LastSockError() { return errno; }
inline bool NetStartup() { return true; }
inline void NetCleanup() {}
inline bool ErrIsTimeout(int e) { return e == EAGAIN || e == EWOULDBLOCK; }
inline void SetSockRecvTimeout(socket_t s, int ms) {
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}
inline int SelectRead(socket_t maxfd, fd_set* r, int ms) {
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    return select(static_cast<int>(maxfd) + 1, r, nullptr, nullptr, &tv);
}
} // namespace probecraft

#endif
