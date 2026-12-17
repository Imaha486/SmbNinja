// SmbNinja - 暗号プリミティブ実装
#include "crypto.h"
#include "crypto_tables.h"

#include <cstring>
#include <stdexcept>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#else
#  include <cstdio>
#endif

#if (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)) && !defined(SN_NO_AESNI)
#  define SN_X86 1
#  include <emmintrin.h>
#  include <wmmintrin.h>
#  include <tmmintrin.h>
#  if defined(_MSC_VER)
#    include <intrin.h>
#  else
#    include <cpuid.h>
#  endif
#endif

namespace sn {

static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static inline uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
static inline uint32_t ld32le(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
static inline uint32_t ld32be(const uint8_t* p) { return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; }
static inline void st32le(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static inline void st32be(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static inline uint64_t ld64be(const uint8_t* p) { return ((uint64_t)ld32be(p) << 32) | ld32be(p + 4); }
static inline void st64be(uint8_t* p, uint64_t v) { st32be(p, (uint32_t)(v >> 32)); st32be(p + 4, (uint32_t)v); }

// ---------------------------------------------------------------- MD4 / MD5
static void md_pad_and_run(const uint8_t* data, size_t len, uint32_t st[4], void (*blk)(uint32_t*, const uint8_t*)) {
    size_t full = len / 64;
    for (size_t i = 0; i < full; i++) blk(st, data + i * 64);
    uint8_t tail[128] = {};
    size_t rem = len % 64;
    memcpy(tail, data + full * 64, rem);
    tail[rem] = 0x80;
    size_t tl = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[tl - 8 + i] = (uint8_t)(bits >> (8 * i));
    blk(st, tail);
    if (tl == 128) blk(st, tail + 64);
}

static void md4_block(uint32_t* s, const uint8_t* p) {
    uint32_t x[16];
    for (int i = 0; i < 16; i++) x[i] = ld32le(p + 4 * i);
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3];
#define F4(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define G4(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define H4(x, y, z) ((x) ^ (y) ^ (z))
    static const int r1[4] = {3, 7, 11, 19}, r2[4] = {3, 5, 9, 13}, r3[4] = {3, 9, 11, 15};
    static const int o2[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
    static const int o3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
    for (int i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + F4(b, c, d) + x[i], r1[i % 4]);
        a = d; d = c; c = b; b = t;
    }
    for (int i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + G4(b, c, d) + x[o2[i]] + 0x5A827999u, r2[i % 4]);
        a = d; d = c; c = b; b = t;
    }
    for (int i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + H4(b, c, d) + x[o3[i]] + 0x6ED9EBA1u, r3[i % 4]);
        a = d; d = c; c = b; b = t;
    }
#undef F4
#undef G4
#undef H4
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

static void md5_block(uint32_t* s, const uint8_t* p) {
    static const int S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                              5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t m[16];
    for (int i = 0; i < 16; i++) m[i] = ld32le(p + 4 * i);
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f; int g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7 * i) % 16; }
        f = f + a + kMd5K[i] + m[g];
        a = d; d = c; c = b;
        b = b + rotl32(f, S[i]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

void md4(const uint8_t* data, size_t len, uint8_t out[16]) {
    uint32_t st[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    md_pad_and_run(data, len, st, md4_block);
    for (int i = 0; i < 4; i++) st32le(out + 4 * i, st[i]);
}

void md5(const uint8_t* data, size_t len, uint8_t out[16]) {
    uint32_t st[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    md_pad_and_run(data, len, st, md5_block);
    for (int i = 0; i < 4; i++) st32le(out + 4 * i, st[i]);
}

// ---------------------------------------------------------------- SHA-256
Sha256::Sha256() { memcpy(h_, kSha256H, sizeof(h_)); }

void Sha256::block(const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = ld32be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) {
    total_ += len;
    if (buflen_) {
        size_t n = 64 - buflen_;
        if (n > len) n = len;
        memcpy(buf_ + buflen_, data, n);
        buflen_ += n; data += n; len -= n;
        if (buflen_ == 64) { block(buf_); buflen_ = 0; }
    }
    while (len >= 64) { block(data); data += 64; len -= 64; }
    if (len) { memcpy(buf_, data, len); buflen_ = len; }
}

void Sha256::final(uint8_t out[32]) {
    uint64_t bits = total_ * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t z = 0;
    while (buflen_ != 56) update(&z, 1);
    uint8_t lb[8];
    st64be(lb, bits);
    update(lb, 8);
    for (int i = 0; i < 8; i++) st32be(out + 4 * i, h_[i]);
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) { Sha256 s; s.update(data, len); s.final(out); }

// ---------------------------------------------------------------- SHA-512
Sha512::Sha512() { memcpy(h_, kSha512H, sizeof(h_)); }

void Sha512::block(const uint8_t* p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = ld64be(p + 8 * i);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + kSha512K[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
}

void Sha512::update(const uint8_t* data, size_t len) {
    total_ += len;
    if (buflen_) {
        size_t n = 128 - buflen_;
        if (n > len) n = len;
        memcpy(buf_ + buflen_, data, n);
        buflen_ += n; data += n; len -= n;
        if (buflen_ == 128) { block(buf_); buflen_ = 0; }
    }
    while (len >= 128) { block(data); data += 128; len -= 128; }
    if (len) { memcpy(buf_, data, len); buflen_ = len; }
}

void Sha512::final(uint8_t out[64]) {
    uint64_t bits = total_ * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t z = 0;
    while (buflen_ != 112) update(&z, 1);
    uint8_t lb[16] = {};
    st64be(lb + 8, bits);
    update(lb, 16);
    for (int i = 0; i < 8; i++) st64be(out + 8 * i, h_[i]);
}

void sha512(const uint8_t* data, size_t len, uint8_t out[64]) { Sha512 s; s.update(data, len); s.final(out); }

// ---------------------------------------------------------------- HMAC
void hmac_md5(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen, uint8_t out[16]) {
    uint8_t k[64] = {};
    if (klen > 64) md5(key, klen, k); else memcpy(k, key, klen);
    Bytes in(64 + dlen);
    for (int i = 0; i < 64; i++) in[i] = k[i] ^ 0x36;
    if (dlen) memcpy(in.data() + 64, data, dlen);
    uint8_t ih[16];
    md5(in.data(), in.size(), ih);
    uint8_t o[80];
    for (int i = 0; i < 64; i++) o[i] = k[i] ^ 0x5c;
    memcpy(o + 64, ih, 16);
    md5(o, 80, out);
}

HmacSha256::HmacSha256(const uint8_t* key, size_t klen) {
    uint8_t k[64] = {};
    if (klen > 64) sha256(key, klen, k); else memcpy(k, key, klen);
    uint8_t ip[64];
    for (int i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; opad_[i] = k[i] ^ 0x5c; }
    inner_.update(ip, 64);
}

void HmacSha256::final(uint8_t out[32]) {
    uint8_t ih[32];
    inner_.final(ih);
    Sha256 o;
    o.update(opad_, 64);
    o.update(ih, 32);
    o.final(out);
}

void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen, uint8_t out[32]) {
    HmacSha256 h(key, klen);
    h.update(data, dlen);
    h.final(out);
}

// ---------------------------------------------------------------- RC4
void rc4(const uint8_t* key, size_t klen, const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t s[256];
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    for (int i = 0, j = 0; i < 256; i++) {
        j = (j + s[i] + key[i % klen]) & 255;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    int i = 0, j = 0;
    for (size_t n = 0; n < len; n++) {
        i = (i + 1) & 255;
        j = (j + s[i]) & 255;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        out[n] = in[n] ^ s[(s[i] + s[j]) & 255];
    }
}

// ---------------------------------------------------------------- AES
namespace {
struct AesTables {
    uint8_t sbox[256];
    uint32_t te0[256], te1[256], te2[256], te3[256];
    AesTables() {
        // GF(2^8) の逆元とアフィン変換から S-box を生成
        uint8_t p = 1, q = 1;
        sbox[0] = 0x63;
        do {
            p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0));
            q ^= (uint8_t)(q << 1);
            q ^= (uint8_t)(q << 2);
            q ^= (uint8_t)(q << 4);
            if (q & 0x80) q ^= 0x09;
            uint8_t x = (uint8_t)(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)));
            sbox[p] = (uint8_t)(x ^ 0x63);
        } while (p != 1);
        for (int i = 0; i < 256; i++) {
            uint8_t s = sbox[i];
            uint8_t s2 = (uint8_t)((s << 1) ^ ((s & 0x80) ? 0x1B : 0));
            uint8_t s3 = (uint8_t)(s2 ^ s);
            uint32_t t = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) | ((uint32_t)s << 8) | s3;
            te0[i] = t;
            te1[i] = rotr32(t, 8);
            te2[i] = rotr32(t, 16);
            te3[i] = rotr32(t, 24);
        }
    }
};
const AesTables& tables() { static AesTables t; return t; }

#ifdef SN_X86
bool detect_aesni() {
    unsigned int a = 0, b = 0, c = 0, d = 0;
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, 1);
    c = (unsigned)r[2];
#else
    if (!__get_cpuid(1, &a, &b, &c, &d)) return false;
#endif
    (void)a; (void)b; (void)d;
    return (c & (1u << 25)) != 0;
}
bool has_aesni() { static bool v = detect_aesni(); return v; }

bool detect_pclmul() {
    unsigned int a = 0, b = 0, c = 0, d = 0;
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, 1);
    c = (unsigned)r[2];
#else
    if (!__get_cpuid(1, &a, &b, &c, &d)) return false;
#endif
    (void)a; (void)b; (void)d;
    return (c & (1u << 1)) && (c & (1u << 9)); // PCLMULQDQ + SSSE3
}
bool has_pclmul() { static bool v = detect_pclmul(); return v; }

// PCLMULQDQ による GHASH（Intel ホワイトペーパーの gfmul）
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
void ghash_clmul(const uint8_t hkey[16], uint8_t y[16], const uint8_t* data, size_t len) {
    const __m128i bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m128i H = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)hkey), bswap);
    __m128i X = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)y), bswap);
    while (len) {
        uint8_t blk[16] = {};
        const uint8_t* src = data;
        size_t n = len < 16 ? len : 16;
        if (n < 16) { memcpy(blk, data, n); src = blk; }
        __m128i D = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)src), bswap);
        __m128i a = _mm_xor_si128(X, D);
        __m128i t2, t3, t4, t5, t6, t7, t8, t9;
        t3 = _mm_clmulepi64_si128(a, H, 0x00);
        t4 = _mm_clmulepi64_si128(a, H, 0x10);
        t5 = _mm_clmulepi64_si128(a, H, 0x01);
        t6 = _mm_clmulepi64_si128(a, H, 0x11);
        t4 = _mm_xor_si128(t4, t5);
        t5 = _mm_slli_si128(t4, 8);
        t4 = _mm_srli_si128(t4, 8);
        t3 = _mm_xor_si128(t3, t5);
        t6 = _mm_xor_si128(t6, t4);
        t7 = _mm_srli_epi32(t3, 31);
        t8 = _mm_srli_epi32(t6, 31);
        t3 = _mm_slli_epi32(t3, 1);
        t6 = _mm_slli_epi32(t6, 1);
        t9 = _mm_srli_si128(t7, 12);
        t8 = _mm_slli_si128(t8, 4);
        t7 = _mm_slli_si128(t7, 4);
        t3 = _mm_or_si128(t3, t7);
        t6 = _mm_or_si128(t6, t8);
        t6 = _mm_or_si128(t6, t9);
        t7 = _mm_slli_epi32(t3, 31);
        t8 = _mm_slli_epi32(t3, 30);
        t9 = _mm_slli_epi32(t3, 25);
        t7 = _mm_xor_si128(t7, t8);
        t7 = _mm_xor_si128(t7, t9);
        t8 = _mm_srli_si128(t7, 4);
        t7 = _mm_slli_si128(t7, 12);
        t3 = _mm_xor_si128(t3, t7);
        t2 = _mm_srli_epi32(t3, 1);
        t4 = _mm_srli_epi32(t3, 2);
        t5 = _mm_srli_epi32(t3, 7);
        t2 = _mm_xor_si128(t2, t4);
        t2 = _mm_xor_si128(t2, t5);
        t2 = _mm_xor_si128(t2, t8);
        t3 = _mm_xor_si128(t3, t2);
        X = _mm_xor_si128(t6, t3);
        data += n; len -= n;
    }
    _mm_storeu_si128((__m128i*)y, _mm_shuffle_epi8(X, bswap));
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((target("aes,sse2")))
#elif defined(__clang__)
__attribute__((target("aes,sse2")))
#endif
void aesni_encrypt(const uint8_t* rk, int rounds, const uint8_t* in, uint8_t* out) {
    __m128i m = _mm_loadu_si128((const __m128i*)in);
    m = _mm_xor_si128(m, _mm_loadu_si128((const __m128i*)rk));
    for (int r = 1; r < rounds; r++) m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i*)(rk + 16 * r)));
    m = _mm_aesenclast_si128(m, _mm_loadu_si128((const __m128i*)(rk + 16 * rounds)));
    _mm_storeu_si128((__m128i*)out, m);
}
#endif
} // namespace

void Aes::set_key(const uint8_t* key, size_t keylen) {
    const AesTables& T = tables();
    int nk = (int)(keylen / 4);
    if (nk != 4 && nk != 8) throw std::runtime_error("AES key length");
    rounds_ = nk + 6;
    int total = 4 * (rounds_ + 1);
    for (int i = 0; i < nk; i++) rk_[i] = ld32be(key + 4 * i);
    uint32_t rcon = 1;
    for (int i = nk; i < total; i++) {
        uint32_t t = rk_[i - 1];
        if (i % nk == 0) {
            t = ((uint32_t)T.sbox[(t >> 16) & 255] << 24) | ((uint32_t)T.sbox[(t >> 8) & 255] << 16) |
                ((uint32_t)T.sbox[t & 255] << 8) | T.sbox[t >> 24];
            t ^= rcon << 24;
            rcon = (rcon << 1) ^ ((rcon & 0x80) ? 0x1B : 0);
        } else if (nk > 6 && i % nk == 4) {
            t = ((uint32_t)T.sbox[t >> 24] << 24) | ((uint32_t)T.sbox[(t >> 16) & 255] << 16) |
                ((uint32_t)T.sbox[(t >> 8) & 255] << 8) | T.sbox[t & 255];
        }
        rk_[i] = rk_[i - nk] ^ t;
    }
    for (int i = 0; i < total; i++) st32be(rkb_ + 4 * i, rk_[i]);
}

void Aes::encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
#ifdef SN_X86
    if (has_aesni()) { aesni_encrypt(rkb_, rounds_, in, out); return; }
#endif
    const AesTables& T = tables();
    const uint32_t* rk = rk_;
    uint32_t s0 = ld32be(in) ^ rk[0], s1 = ld32be(in + 4) ^ rk[1], s2 = ld32be(in + 8) ^ rk[2], s3 = ld32be(in + 12) ^ rk[3];
    for (int r = 1; r < rounds_; r++) {
        rk += 4;
        uint32_t t0 = T.te0[s0 >> 24] ^ T.te1[(s1 >> 16) & 255] ^ T.te2[(s2 >> 8) & 255] ^ T.te3[s3 & 255] ^ rk[0];
        uint32_t t1 = T.te0[s1 >> 24] ^ T.te1[(s2 >> 16) & 255] ^ T.te2[(s3 >> 8) & 255] ^ T.te3[s0 & 255] ^ rk[1];
        uint32_t t2 = T.te0[s2 >> 24] ^ T.te1[(s3 >> 16) & 255] ^ T.te2[(s0 >> 8) & 255] ^ T.te3[s1 & 255] ^ rk[2];
        uint32_t t3 = T.te0[s3 >> 24] ^ T.te1[(s0 >> 16) & 255] ^ T.te2[(s1 >> 8) & 255] ^ T.te3[s2 & 255] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;
    const uint8_t* S = T.sbox;
    uint32_t o0 = ((uint32_t)S[s0 >> 24] << 24 | (uint32_t)S[(s1 >> 16) & 255] << 16 | (uint32_t)S[(s2 >> 8) & 255] << 8 | S[s3 & 255]) ^ rk[0];
    uint32_t o1 = ((uint32_t)S[s1 >> 24] << 24 | (uint32_t)S[(s2 >> 16) & 255] << 16 | (uint32_t)S[(s3 >> 8) & 255] << 8 | S[s0 & 255]) ^ rk[1];
    uint32_t o2 = ((uint32_t)S[s2 >> 24] << 24 | (uint32_t)S[(s3 >> 16) & 255] << 16 | (uint32_t)S[(s0 >> 8) & 255] << 8 | S[s1 & 255]) ^ rk[2];
    uint32_t o3 = ((uint32_t)S[s3 >> 24] << 24 | (uint32_t)S[(s0 >> 16) & 255] << 16 | (uint32_t)S[(s1 >> 8) & 255] << 8 | S[s2 & 255]) ^ rk[3];
    st32be(out, o0); st32be(out + 4, o1); st32be(out + 8, o2); st32be(out + 12, o3);
}

// ---------------------------------------------------------------- AES-CMAC
static void dbl(const uint8_t in[16], uint8_t out[16]) {
    uint8_t carry = in[0] & 0x80;
    for (int i = 0; i < 15; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = (uint8_t)(in[15] << 1);
    if (carry) out[15] ^= 0x87;
}

AesCmac::AesCmac(const Aes& aes) : aes_(aes) {
    uint8_t z[16] = {}, l[16];
    aes_.encrypt_block(z, l);
    dbl(l, k1_);
    dbl(k1_, k2_);
    memset(x_, 0, 16);
}

void AesCmac::update(const uint8_t* data, size_t len) {
    // 最終ブロックは final まで保留する
    while (len) {
        if (buflen_ == 16) {
            for (int i = 0; i < 16; i++) x_[i] ^= buf_[i];
            aes_.encrypt_block(x_, x_);
            buflen_ = 0;
        }
        size_t n = 16 - buflen_;
        if (n > len) n = len;
        memcpy(buf_ + buflen_, data, n);
        buflen_ += n; data += n; len -= n;
    }
}

void AesCmac::final(uint8_t out[16]) {
    uint8_t last[16];
    if (buflen_ == 16) {
        for (int i = 0; i < 16; i++) last[i] = buf_[i] ^ k1_[i];
    } else {
        memset(last, 0, 16);
        memcpy(last, buf_, buflen_);
        last[buflen_] = 0x80;
        for (int i = 0; i < 16; i++) last[i] ^= k2_[i];
    }
    for (int i = 0; i < 16; i++) x_[i] ^= last[i];
    aes_.encrypt_block(x_, out);
}

void aes_cmac(const Aes& aes, const uint8_t* data, size_t len, uint8_t out[16]) {
    AesCmac c(aes);
    c.update(data, len);
    c.final(out);
}

// ---------------------------------------------------------------- AES-CCM
static void ccm_core(const Aes& aes, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen,
                     const uint8_t* plain, size_t len, uint8_t mac[16]) {
    size_t L = 15 - nlen;
    uint8_t b[16] = {};
    b[0] = (uint8_t)((alen ? 0x40 : 0) | (((16 - 2) / 2) << 3) | (L - 1));
    memcpy(b + 1, nonce, nlen);
    size_t ml = len;
    for (size_t i = 0; i < L; i++) { b[15 - i] = (uint8_t)ml; ml >>= 8; }
    uint8_t x[16];
    aes.encrypt_block(b, x);
    if (alen) {
        uint8_t blk[16] = {};
        size_t pos;
        blk[0] = (uint8_t)(alen >> 8);
        blk[1] = (uint8_t)alen;
        pos = 2;
        size_t ai = 0;
        while (ai < alen) {
            while (pos < 16 && ai < alen) blk[pos++] = aad[ai++];
            if (pos == 16 || ai == alen) {
                for (int i = 0; i < 16; i++) x[i] ^= blk[i];
                aes.encrypt_block(x, x);
                memset(blk, 0, 16);
                pos = 0;
            }
        }
    }
    size_t off = 0;
    while (off < len) {
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < n; i++) x[i] ^= plain[off + i];
        aes.encrypt_block(x, x);
        off += n;
    }
    memcpy(mac, x, 16);
}

static void ccm_ctr(const Aes& aes, const uint8_t* nonce, size_t nlen, uint8_t* data, size_t len, uint8_t s0[16]) {
    size_t L = 15 - nlen;
    uint8_t a[16] = {};
    a[0] = (uint8_t)(L - 1);
    memcpy(a + 1, nonce, nlen);
    aes.encrypt_block(a, s0);
    uint64_t ctr = 1;
    uint8_t ks[16];
    for (size_t off = 0; off < len; off += 16, ctr++) {
        uint64_t c = ctr;
        for (size_t i = 0; i < L; i++) { a[15 - i] = (uint8_t)c; c >>= 8; }
        aes.encrypt_block(a, ks);
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < n; i++) data[off + i] ^= ks[i];
    }
}

void aes_ccm_encrypt(const Aes& aes, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen,
                     uint8_t* data, size_t len, uint8_t tag[16]) {
    uint8_t mac[16], s0[16];
    ccm_core(aes, nonce, nlen, aad, alen, data, len, mac);
    ccm_ctr(aes, nonce, nlen, data, len, s0);
    for (int i = 0; i < 16; i++) tag[i] = mac[i] ^ s0[i];
}

bool aes_ccm_decrypt(const Aes& aes, const uint8_t* nonce, size_t nlen, const uint8_t* aad, size_t alen,
                     uint8_t* data, size_t len, const uint8_t tag[16]) {
    uint8_t mac[16], s0[16];
    ccm_ctr(aes, nonce, nlen, data, len, s0);
    ccm_core(aes, nonce, nlen, aad, alen, data, len, mac);
    for (int i = 0; i < 16; i++) mac[i] ^= s0[i];
    return const_time_equal(mac, tag, 16);
}

// ---------------------------------------------------------------- AES-GCM
static const uint64_t kLast4[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                    0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};

AesGcm::AesGcm(const Aes& aes) : aes_(aes) {
    uint8_t z[16] = {}, h[16];
    aes_.encrypt_block(z, h);
    memcpy(hkey_, h, 16);
    uint64_t vh = ld64be(h), vl = ld64be(h + 8);
    hl_[8] = vl; hh_[8] = vh;
    hl_[0] = 0; hh_[0] = 0;
    for (int i = 4; i > 0; i >>= 1) {
        uint32_t T = (uint32_t)(vl & 1) * 0xe1000000u;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ ((uint64_t)T << 32);
        hl_[i] = vl; hh_[i] = vh;
    }
    for (int i = 2; i <= 8; i *= 2) {
        uint64_t* HiL = hl_ + i; uint64_t* HiH = hh_ + i;
        vh = *HiH; vl = *HiL;
        for (int j = 1; j < i; j++) { HiH[j] = vh ^ hh_[j]; HiL[j] = vl ^ hl_[j]; }
    }
}

void AesGcm::ghash_mult(uint8_t x[16]) const {
    uint8_t lo = x[15] & 0xf;
    uint64_t zh = hh_[lo], zl = hl_[lo];
    for (int i = 15; i >= 0; i--) {
        lo = x[i] & 0xf;
        uint8_t hi = (x[i] >> 4) & 0xf;
        if (i != 15) {
            uint8_t rem = (uint8_t)(zl & 0xf);
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ (kLast4[rem] << 48);
            zh ^= hh_[lo]; zl ^= hl_[lo];
        }
        uint8_t rem = (uint8_t)(zl & 0xf);
        zl = (zh << 60) | (zl >> 4);
        zh = (zh >> 4) ^ (kLast4[rem] << 48);
        zh ^= hh_[hi]; zl ^= hl_[hi];
    }
    st64be(x, zh);
    st64be(x + 8, zl);
}

void AesGcm::ghash_update(uint8_t y[16], const uint8_t* data, size_t len) const {
#ifdef SN_X86
    if (has_pclmul()) { ghash_clmul(hkey_, y, data, len); return; }
#endif
    while (len) {
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) y[i] ^= data[i];
        ghash_mult(y);
        data += n; len -= n;
    }
}

void AesGcm::crypt_ctr(const uint8_t j0[16], uint8_t* data, size_t len) const {
    uint8_t cb[16], ks[16];
    memcpy(cb, j0, 16);
    uint32_t c = ld32be(cb + 12);
    for (size_t off = 0; off < len; off += 16) {
        st32be(cb + 12, ++c);
        aes_.encrypt_block(cb, ks);
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < n; i++) data[off + i] ^= ks[i];
    }
}

void AesGcm::compute_tag(const uint8_t j0[16], const uint8_t* aad, size_t alen, const uint8_t* c, size_t clen, uint8_t tag[16]) const {
    uint8_t y[16] = {};
    ghash_update(y, aad, alen);
    ghash_update(y, c, clen);
    uint8_t lb[16];
    st64be(lb, (uint64_t)alen * 8);
    st64be(lb + 8, (uint64_t)clen * 8);
    ghash_update(y, lb, 16);
    uint8_t ek[16];
    aes_.encrypt_block(j0, ek);
    for (int i = 0; i < 16; i++) tag[i] = ek[i] ^ y[i];
}

void AesGcm::encrypt(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t* data, size_t len, uint8_t tag[16]) const {
    uint8_t j0[16] = {};
    memcpy(j0, iv, 12);
    j0[15] = 1;
    crypt_ctr(j0, data, len);
    compute_tag(j0, aad, alen, data, len, tag);
}

bool AesGcm::decrypt(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t* data, size_t len, const uint8_t tag[16]) const {
    uint8_t j0[16] = {};
    memcpy(j0, iv, 12);
    j0[15] = 1;
    uint8_t t[16];
    compute_tag(j0, aad, alen, data, len, t);
    if (!const_time_equal(t, tag, 16)) return false;
    crypt_ctr(j0, data, len);
    return true;
}

void AesGcm::gmac(const uint8_t iv[12], const uint8_t* aad, size_t alen, uint8_t tag[16]) const {
    uint8_t j0[16] = {};
    memcpy(j0, iv, 12);
    j0[15] = 1;
    compute_tag(j0, aad, alen, nullptr, 0, tag);
}

// ---------------------------------------------------------------- KDF
void kdf_sp800_108(const uint8_t* ki, size_t kilen, const uint8_t* label, size_t llen,
                   const uint8_t* context, size_t clen, uint32_t lbits, uint8_t* out) {
    size_t outlen = lbits / 8;
    uint32_t i = 1;
    size_t done = 0;
    while (done < outlen) {
        HmacSha256 h(ki, kilen);
        uint8_t be[4];
        st32be(be, i);
        h.update(be, 4);
        h.update(label, llen);
        uint8_t z = 0;
        h.update(&z, 1);
        h.update(context, clen);
        st32be(be, lbits);
        h.update(be, 4);
        uint8_t blk[32];
        h.final(blk);
        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, blk, n);
        done += n;
        i++;
    }
}

// ---------------------------------------------------------------- 乱数
void random_bytes(uint8_t* out, size_t len) {
#if defined(_WIN32)
    if (BCryptGenRandom(nullptr, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("BCryptGenRandom failed");
#else
    FILE* f = fopen("/dev/urandom", "rb");
    if (!f || fread(out, 1, len, f) != len) { if (f) fclose(f); throw std::runtime_error("urandom failed"); }
    fclose(f);
#endif
}

bool const_time_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t d = 0;
    for (size_t i = 0; i < len; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

} // namespace sn
