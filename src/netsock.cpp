// SmbNinja - TCP ソケット実装
#include "netsock.h"
#include "util.h"
#include "i18n.h"

#include <cstdio>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
typedef SOCKET sock_t;
static const sock_t kBad = INVALID_SOCKET;
static int last_err() { return WSAGetLastError(); }
static void close_sock(sock_t s) { closesocket(s); }
#else
#  include <arpa/inet.h>
#  include <cerrno>
#  include <fcntl.h>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
typedef int sock_t;
static const sock_t kBad = -1;
static int last_err() { return errno; }
static void close_sock(sock_t s) { ::close(s); }
#endif

namespace sn {

bool net_startup() {
#if defined(_WIN32)
    static bool done = false;
    if (!done) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return false;
        done = true;
    }
#endif
    return true;
}

TcpSocket::TcpSocket() : s_((intptr_t)kBad) {}
TcpSocket::~TcpSocket() { close(); }

bool TcpSocket::is_open() const { return (sock_t)s_ != kBad; }

void TcpSocket::close() {
    if ((sock_t)s_ != kBad) {
        close_sock((sock_t)s_);
        s_ = (intptr_t)kBad;
    }
}

static void set_nonblock(sock_t s, bool nb) {
#if defined(_WIN32)
    u_long m = nb ? 1 : 0;
    ioctlsocket(s, FIONBIO, &m);
#else
    int f = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, nb ? (f | O_NONBLOCK) : (f & ~O_NONBLOCK));
#endif
}

bool TcpSocket::connect(const std::string& host, uint16_t port, int timeout_sec, std::string& err) {
    close();
    net_startup();
    timeout_sec_ = timeout_sec;
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    struct addrinfo* res = nullptr;
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%u", port);
    int gai = getaddrinfo(host.c_str(), portstr, &hints, &res);
    if (gai != 0 || !res) {
        err = fmt(tr("net.001", "サーバー名「%s」を解決できません（IPアドレスでの指定をお試しください）").c_str(), host.c_str());
        return false;
    }
    std::string last = tr("net.002", "接続できませんでした");
    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
        sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == kBad) continue;
        set_nonblock(s, true);
        int rc = ::connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        bool ok = (rc == 0);
        if (!ok) {
#if defined(_WIN32)
            bool inprog = (last_err() == WSAEWOULDBLOCK);
#else
            bool inprog = (last_err() == EINPROGRESS);
#endif
            if (inprog) {
#if defined(_WIN32)
                fd_set wf, ef;
                FD_ZERO(&wf); FD_ZERO(&ef);
                FD_SET(s, &wf); FD_SET(s, &ef);
                timeval tv = {timeout_sec < 15 ? timeout_sec : 15, 0};
                int n = select(0, nullptr, &wf, &ef, &tv);
                ok = (n > 0 && FD_ISSET(s, &wf));
#else
                pollfd pf = {s, POLLOUT, 0};
                int n = poll(&pf, 1, (timeout_sec < 15 ? timeout_sec : 15) * 1000);
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                if (n > 0) getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &sl);
                ok = (n > 0 && soerr == 0);
#endif
                if (!ok) last = fmt(tr("net.003", "%s:%u に接続できません（タイムアウトまたは拒否）").c_str(), host.c_str(), port);
            } else {
                last = fmt(tr("net.004", "%s:%u に接続できません（エラー %d）").c_str(), host.c_str(), port, last_err());
            }
        }
        if (!ok) { close_sock(s); continue; }
        set_nonblock(s, false);
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
        int buf = 4 * 1024 * 1024;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&buf, sizeof buf);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&buf, sizeof buf);
#if defined(_WIN32)
        DWORD tmo = (DWORD)timeout_sec * 1000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof tmo);
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tmo, sizeof tmo);
#else
        timeval tv = {timeout_sec, 0};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
        char ab[INET6_ADDRSTRLEN] = {};
        if (ai->ai_family == AF_INET) inet_ntop(AF_INET, &((sockaddr_in*)ai->ai_addr)->sin_addr, ab, sizeof ab);
        else if (ai->ai_family == AF_INET6) inet_ntop(AF_INET6, &((sockaddr_in6*)ai->ai_addr)->sin6_addr, ab, sizeof ab);
        peer_address = ab;
        s_ = (intptr_t)s;
        freeaddrinfo(res);
        return true;
    }
    freeaddrinfo(res);
    err = last;
    return false;
}

bool TcpSocket::send_all(const uint8_t* p, size_t len, std::string& err) {
    while (len) {
        int chunk = len > (1 << 20) ? (1 << 20) : (int)len;
        int n = ::send((sock_t)s_, (const char*)p, chunk, 0);
        if (n <= 0) {
            err = fmt(tr("net.005", "送信エラー（%d）。接続が切れました").c_str(), last_err());
            close();
            return false;
        }
        p += n; len -= (size_t)n;
    }
    return true;
}

bool TcpSocket::recv_all(uint8_t* p, size_t len, std::string& err) {
    while (len) {
        int chunk = len > (1 << 20) ? (1 << 20) : (int)len;
        int n = ::recv((sock_t)s_, (char*)p, chunk, 0);
        if (n == 0) { err = tr("net.006", "サーバーが接続を閉じました"); close(); return false; }
        if (n < 0) {
#if defined(_WIN32)
            bool to = (last_err() == WSAETIMEDOUT);
#else
            bool to = (last_err() == EAGAIN || last_err() == EWOULDBLOCK);
#endif
            err = to ? fmt(tr("net.007", "サーバーの応答が %d 秒以上ありません（タイムアウト）").c_str(), timeout_sec_)
                     : fmt(tr("net.008", "受信エラー（%d）。接続が切れました").c_str(), last_err());
            close();
            return false;
        }
        p += n; len -= (size_t)n;
    }
    return true;
}

int TcpSocket::recv_some(uint8_t* p, size_t len, std::string& err) {
    int n = ::recv((sock_t)s_, (char*)p, len > (1 << 20) ? (1 << 20) : (int)len, 0);
    if (n == 0) { err = tr("net.006", "サーバーが接続を閉じました"); close(); return -1; }
    if (n < 0) {
        err = fmt(tr("net.008", "受信エラー（%d）。接続が切れました").c_str(), last_err());
        close();
        return -1;
    }
    return n;
}

} // namespace sn
