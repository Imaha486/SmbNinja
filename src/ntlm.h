// SmbNinja - NTLMv2 認証（NTLMSSP）
#pragma once
#include <string>
#include "util.h"

namespace sn {

struct NtlmCredentials {
    std::string user;
    std::string domain;
    std::string password;
    std::string workstation;
    std::string target_host; // MsvAvTargetName 用（cifs/<host>）
};

class Ntlm {
public:
    // NEGOTIATE_MESSAGE（Type1）を生成
    Bytes negotiate();
    // CHALLENGE_MESSAGE（Type2）を受け取り AUTHENTICATE_MESSAGE（Type3）を生成
    bool authenticate(const Bytes& challenge, const NtlmCredentials& cred, Bytes& out, std::string& err);
    const uint8_t* session_key() const { return session_key_; }
    std::string server_domain;   // チャレンジに含まれていたNetBIOSドメイン名（情報用）
    std::string server_computer; // 同 コンピュータ名
private:
    Bytes type1_;
    uint8_t session_key_[16] = {};
};

// SPNEGO で包まれていても NTLMSSP トークン部分を取り出す
bool extract_ntlmssp(const uint8_t* p, size_t len, Bytes& out);

} // namespace sn
