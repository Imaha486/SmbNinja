// SmbNinja - 独自実装 SMB2/SMB3 クライアント（読み取り専用）
// 対応ダイアレクト: 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1
// 認証: NTLMv2（MIC付き） / 署名: HMAC-SHA256, AES-128-CMAC / 暗号化: AES-128/256-CCM, AES-128/256-GCM
#pragma once
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "crypto.h"
#include "netsock.h"
#include "ntlm.h"
#include "util.h"

namespace sn {

const uint32_t FILE_ATTRIBUTE_READONLY_ = 0x01;
const uint32_t FILE_ATTRIBUTE_HIDDEN_ = 0x02;
const uint32_t FILE_ATTRIBUTE_SYSTEM_ = 0x04;
const uint32_t FILE_ATTRIBUTE_DIRECTORY_ = 0x10;
const uint32_t FILE_ATTRIBUTE_REPARSE_POINT_ = 0x400;

struct SmbEntry {
    std::string name;
    uint64_t ctime = 0, atime = 0, mtime = 0, size = 0;
    uint32_t attrs = 0;
    bool is_dir() const { return (attrs & FILE_ATTRIBUTE_DIRECTORY_) != 0; }
};

struct SmbFile {
    uint8_t id[16] = {};
    uint64_t size = 0, ctime = 0, mtime = 0;
    uint32_t attrs = 0;
};

struct SmbOptions {
    std::string host;
    uint16_t port = 445;
    std::string user, domain, password, workstation;
    int timeout_sec = 60;
    bool require_encryption = false;
    uint16_t max_dialect = 0x311;   // テスト/互換用に上限を下げられる
    bool allow_guest = false;
};

std::string nt_status_text(uint32_t st);

class Smb2Client {
public:
    Smb2Client();
    ~Smb2Client();

    bool connect(const SmbOptions& opt);
    bool tree_connect(const std::string& share);
    bool list_dir(const std::string& path, std::vector<SmbEntry>& out);
    bool open_read(const std::string& path, SmbFile& f);
    using Sink = std::function<bool(const uint8_t*, size_t)>;
    bool read_all(const SmbFile& f, const Sink& sink, const std::atomic<bool>* cancel);
    bool close_file(const SmbFile& f);
    void disconnect();

    const std::string& error() const { return error_; }
    uint32_t status() const { return status_; }
    bool connected() const { return sock_.is_open() && session_ok_; }
    uint16_t dialect() const { return dialect_; }
    std::string describe() const;

private:
    struct Msg {
        Bytes data;
        uint64_t mid = 0;
        uint32_t status = 0;
        uint16_t cmd = 0;
        uint32_t flags = 0;
        bool encrypted = false;
        const uint8_t* body() const { return data.data() + 64; }
        size_t body_len() const { return data.size() - 64; }
    };

    bool fail(const std::string& msg);
    bool fail_status(const std::string& what, uint32_t st);
    uint16_t charge_for(size_t bytes) const;
    bool send_msg(uint16_t cmd, const Bytes& body, uint16_t charge, uint64_t& mid, Bytes* raw = nullptr);
    bool recv_msg(Msg& m);
    bool wait_for(uint64_t mid, Msg& m);
    bool transact(uint16_t cmd, const Bytes& body, Msg& resp, uint16_t charge = 1);
    bool send_frame(const Bytes& msg);
    void sign(Bytes& msg);
    bool verify(const Bytes& msg);
    bool encrypt_msg(const Bytes& plain, Bytes& out);
    bool decrypt_msg(const Bytes& in, Bytes& out);
    bool negotiate();
    bool session_setup();
    void derive_keys(const uint8_t* preauth);
    bool create(const std::string& path, bool dir, uint8_t fid[16], SmbFile* info);

    TcpSocket sock_;
    SmbOptions opt_;
    std::string error_;
    uint32_t status_ = 0;

    uint16_t dialect_ = 0;
    uint32_t server_caps_ = 0;
    uint16_t server_secmode_ = 0;
    uint32_t max_read_ = 65536, max_transact_ = 65536;
    bool large_mtu_ = false;
    uint16_t cipher_ = 0; // 1=AES128CCM 2=AES128GCM 3=AES256CCM 4=AES256GCM
    uint8_t preauth_[64] = {};

    uint64_t next_mid_ = 0;
    int64_t credits_ = 1;
    uint64_t session_id_ = 0;
    uint32_t tree_id_ = 0;
    bool session_ok_ = false;
    bool signing_ = false;
    bool encrypt_ = false;

    uint8_t session_key_[16] = {};
    uint8_t signing_key_[16] = {};
    Aes sign_aes_;
    Aes enc_aes_, dec_aes_;
    std::unique_ptr<AesGcm> enc_gcm_, dec_gcm_;
    uint64_t nonce_counter_ = 0;
    uint8_t nonce_prefix_[4] = {};
};

} // namespace sn
