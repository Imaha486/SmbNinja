// SmbNinja - TLS クライアント（Windows: SChannel。メール送信の STARTTLS / SSL 用）
#pragma once
#include <memory>
#include <string>
#include <vector>

#include "netsock.h"

namespace sn {

class TlsClient {
public:
    TlsClient();
    ~TlsClient();
    TlsClient(const TlsClient&) = delete;
    TlsClient& operator=(const TlsClient&) = delete;
    // 接続済みソケットの上で TLS ハンドシェイクを行う（host は SNI と証明書の検証に使う）
    bool handshake(TcpSocket& sock, const std::string& host, bool verify_cert, std::string& err);
    bool send(const std::string& data, std::string& err);
    // 復号できたデータを out に追加する（1バイト以上届くまで待つ）
    bool recv_some(std::string& out, std::string& err);
    void shutdown();
private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};

} // namespace sn
