// SmbNinja - 暗号プリミティブ（外部ライブラリ非依存の自前実装）
// MD4 / MD5 / SHA-256 / SHA-512 / HMAC / RC4 / AES(128,256) / AES-CMAC / AES-CCM / AES-GCM / SP800-108 KDF
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace sn {

using Bytes = std::vector<uint8_t>;

void md4(const uint8_t* data, size_t len, uint8_t out[16]);
void md5(const uint8_t* data, size_t len, uint8_t out[16]);

class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[32]);
private:
    void block(const uint8_t* p);
    uint32_t h_[8];
    uint8_t buf_[64];
    size_t buflen_ = 0;
    uint64_t total_ = 0;
};

class Sha512 {
public:
    Sha512();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[64]);
private:
    void block(const uint8_t* p);
    uint64_t h_[8];
    uint8_t buf_[128];
    size_t buflen_ = 0;
    uint64_t total_ = 0;
};

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
void sha512(const uint8_t* data, size_t len, uint8_t out[64]);

void hmac_md5(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen, uint8_t out[16]);

// 大きなデータ（SMBメッセージ全体）向けにインクリメンタルにも使えるHMAC-SHA256
class HmacSha256 {
public:
    HmacSha256(const uint8_t* key, size_t klen);
    void update(const uint8_t* data, size_t len) { inner_.update(data, len); }
    void final(uint8_t out[32]);
private:
    Sha256 inner_;
    uint8_t opad_[64];
};
void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen, uint8_t out[32]);

void rc4(const uint8_t* key, size_t klen, const uint8_t* in, uint8_t* out, size_t len);

class Aes {
public:
    Aes() = default;
    // keylen は 16 または 32
    void set_key(const uint8_t* key, size_t keylen);
    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const;
    bool valid() const { return rounds_ != 0; }
private:
    uint32_t rk_[60] = {};
    uint8_t rkb_[240] = {};
    int rounds_ = 0;
};

class AesCmac {
public:
    explicit AesCmac(const Aes& aes);
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[16]);
private:
    const Aes& aes_;
    uint8_t k1_[16], k2_[16], x_[16], buf_[16];
    size_t buflen_ = 0;
};
void aes_cmac(const Aes& aes, const uint8_t* data, size_t len, uint8_t out[16]);

// AES-CCM（タグ16バイト）。data はその場で暗号化/復号される。
void aes_ccm_encrypt(const Aes& aes, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen,
                     uint8_t* data, size_t len, uint8_t tag[16]);
bool aes_ccm_decrypt(const Aes& aes, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen,
                     uint8_t* data, size_t len, const uint8_t tag[16]);

// AES-GCM（12バイトIV・タグ16バイト）。
class AesGcm {
public:
    explicit AesGcm(const Aes& aes);
    void encrypt(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t* data, size_t len, uint8_t tag[16]) const;
    bool decrypt(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t* data, size_t len, const uint8_t tag[16]) const;
    // GMAC（データなし・AADのみの認証）
    void gmac(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t tag[16]) const;
private:
    void ghash_mult(uint8_t x[16]) const;
    void ghash_update(uint8_t y[16], const uint8_t* data, size_t len) const;
    void crypt_ctr(const uint8_t j0[16], uint8_t* data, size_t len) const;
    void compute_tag(const uint8_t j0[16], const uint8_t* aad, size_t alen, const uint8_t* c, size_t clen, uint8_t tag[16]) const;
    const Aes& aes_;
    uint64_t hl_[16], hh_[16];
    uint8_t hkey_[16];
};

// SP800-108 カウンタモード KDF（PRF=HMAC-SHA256, r=32）。label/context はそのまま連結される。
void kdf_sp800_108(const uint8_t* ki, size_t kilen, const uint8_t* label, size_t llen,
                   const uint8_t* context, size_t clen, uint32_t lbits, uint8_t* out);

void random_bytes(uint8_t* out, size_t len);

bool const_time_equal(const uint8_t* a, const uint8_t* b, size_t len);

} // namespace sn
