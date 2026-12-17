// SmbNinja - 共通ユーティリティ（バイト列操作・文字コード変換・時刻・文字列）
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace sn {

using Bytes = std::vector<uint8_t>;

inline uint16_t rd16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t rd32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }
inline uint64_t rd64(const uint8_t* p) { return rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
inline void wr16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void wr32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
inline void wr64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }

// リトルエンディアンのバイト列ビルダー
class Writer {
public:
    Bytes b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { uint8_t t[2]; wr16(t, v); b.insert(b.end(), t, t + 2); }
    void u32(uint32_t v) { uint8_t t[4]; wr32(t, v); b.insert(b.end(), t, t + 4); }
    void u64(uint64_t v) { uint8_t t[8]; wr64(t, v); b.insert(b.end(), t, t + 8); }
    void raw(const void* p, size_t n) { const uint8_t* q = (const uint8_t*)p; b.insert(b.end(), q, q + n); }
    void raw(const Bytes& v) { b.insert(b.end(), v.begin(), v.end()); }
    void zeros(size_t n) { b.insert(b.end(), n, 0); }
    void align(size_t n) { while (b.size() % n) b.push_back(0); }
    size_t size() const { return b.size(); }
    void set16(size_t at, uint16_t v) { wr16(&b[at], v); }
    void set32(size_t at, uint32_t v) { wr32(&b[at], v); }
};

// UTF-8 <-> UTF-16LE（ワイヤ表現）
Bytes utf8_to_utf16le(const std::string& s);
std::string utf16le_to_utf8(const uint8_t* p, size_t bytes);
std::u16string utf8_to_u16(const std::string& s);
std::string u16_to_utf8(const std::u16string& s);
std::u16string u16_upper(const std::u16string& s);
std::u16string u16_lower(const std::u16string& s);
// 大文字小文字を区別しない比較用キー（UTF-8）
std::string fold_case(const std::string& s);

// 時刻（FILETIME = 1601年からの100ns単位）
uint64_t filetime_now();
std::string format_local_time(uint64_t ft, const char* fmt); // fmt: strftime 形式
std::string now_stamp();       // 2026-12-17_154400
std::string now_log_time();    // 2026-12-17 15:44:00

std::string trim(const std::string& s);
std::vector<std::string> split(const std::string& s, char sep);
std::string to_hex(const uint8_t* p, size_t n);
bool wildcard_match(const std::string& pattern, const std::string& text); // * と ? 、大文字小文字無視
std::string format_bytes(uint64_t n);
std::string base64_encode(const Bytes& b);
bool base64_decode(const std::string& s, Bytes& out);
std::string fmt(const char* f, ...);

// リモートパス正規化: '/' → '\'、先頭末尾の '\' と重複を除去
std::string normalize_remote_path(const std::string& p);
std::string join_remote(const std::string& a, const std::string& b);

} // namespace sn
