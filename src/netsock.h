// SmbNinja - TCP ソケット（Winsock / POSIX）
#pragma once
#include <cstdint>
#include <string>

namespace sn {

class TcpSocket {
public:
    TcpSocket();
    ~TcpSocket();
    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;
    bool connect(const std::string& host, uint16_t port, int timeout_sec, std::string& err);
    bool send_all(const uint8_t* p, size_t len, std::string& err);
    bool recv_all(uint8_t* p, size_t len, std::string& err);
    // 届いている分だけ受信（1バイト以上）。戻り値: 受信バイト数、0以下はエラー
    int recv_some(uint8_t* p, size_t len, std::string& err);
    void close();
    bool is_open() const;
    std::string peer_address;
private:
    intptr_t s_;
    int timeout_sec_ = 60;
};

bool net_startup();

} // namespace sn
