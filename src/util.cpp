// SmbNinja - 共通ユーティリティ実装
#include "util.h"

#include <cstdarg>
#include <cstdio>
#include <ctime>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <cwctype>
#  include <sys/time.h>
#endif

namespace sn {

std::u16string utf8_to_u16(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint32_t c = (uint8_t)s[i];
        int extra = 0;
        if (c < 0x80) extra = 0;
        else if ((c & 0xE0) == 0xC0) { c &= 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { c &= 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { c &= 0x07; extra = 3; }
        else { c = 0xFFFD; extra = 0; }
        i++;
        for (int k = 0; k < extra; k++, i++) {
            if (i >= s.size() || ((uint8_t)s[i] & 0xC0) != 0x80) { c = 0xFFFD; break; }
            c = (c << 6) | ((uint8_t)s[i] & 0x3F);
        }
        if (c >= 0x10000) {
            c -= 0x10000;
            out.push_back((char16_t)(0xD800 + (c >> 10)));
            out.push_back((char16_t)(0xDC00 + (c & 0x3FF)));
        } else {
            out.push_back((char16_t)c);
        }
    }
    return out;
}

std::string u16_to_utf8(const std::u16string& s) {
    std::string out;
    out.reserve(s.size() * 3);
    for (size_t i = 0; i < s.size(); i++) {
        uint32_t c = s[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00);
            i++;
        }
        if (c < 0x80) out.push_back((char)c);
        else if (c < 0x800) { out.push_back((char)(0xC0 | (c >> 6))); out.push_back((char)(0x80 | (c & 0x3F))); }
        else if (c < 0x10000) {
            out.push_back((char)(0xE0 | (c >> 12)));
            out.push_back((char)(0x80 | ((c >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (c & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (c >> 18)));
            out.push_back((char)(0x80 | ((c >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((c >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (c & 0x3F)));
        }
    }
    return out;
}

Bytes utf8_to_utf16le(const std::string& s) {
    std::u16string w = utf8_to_u16(s);
    Bytes b(w.size() * 2);
    for (size_t i = 0; i < w.size(); i++) wr16(&b[i * 2], (uint16_t)w[i]);
    return b;
}

std::string utf16le_to_utf8(const uint8_t* p, size_t bytes) {
    std::u16string w(bytes / 2, 0);
    for (size_t i = 0; i < w.size(); i++) w[i] = (char16_t)rd16(p + i * 2);
    return u16_to_utf8(w);
}

static std::u16string map_case(const std::u16string& s, bool upper) {
    std::u16string out = s;
#if defined(_WIN32)
    if (!out.empty()) {
        std::wstring w(out.begin(), out.end());
        std::wstring r(w.size() + 8, L'\0');
        int n = LCMapStringEx(LOCALE_NAME_INVARIANT, upper ? LCMAP_UPPERCASE : LCMAP_LOWERCASE,
                              w.c_str(), (int)w.size(), &r[0], (int)r.size(), nullptr, nullptr, 0);
        if (n > 0) { r.resize(n); out.assign(r.begin(), r.end()); }
    }
#else
    for (auto& c : out) {
        if (c < 0xD800 || c >= 0xE000) c = (char16_t)(upper ? towupper((wint_t)c) : towlower((wint_t)c));
    }
#endif
    return out;
}

std::u16string u16_upper(const std::u16string& s) { return map_case(s, true); }
std::u16string u16_lower(const std::u16string& s) { return map_case(s, false); }
std::string fold_case(const std::string& s) { return u16_to_utf8(u16_upper(utf8_to_u16(s))); }

uint64_t filetime_now() {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
#else
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    return ((uint64_t)tv.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)tv.tv_usec * 10;
#endif
}

namespace {
struct LocalTm { int y, mo, d, h, mi, s; };
LocalTm to_local(uint64_t ft) {
    LocalTm r{};
#if defined(_WIN32)
    FILETIME u, l;
    u.dwLowDateTime = (DWORD)ft;
    u.dwHighDateTime = (DWORD)(ft >> 32);
    FileTimeToLocalFileTime(&u, &l);
    SYSTEMTIME st;
    FileTimeToSystemTime(&l, &st);
    r = {st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond};
#else
    time_t t = (time_t)(ft / 10000000ULL - 11644473600ULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    r = {tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec};
#endif
    return r;
}
} // namespace

std::string format_local_time(uint64_t ft, const char* f) {
    LocalTm t = to_local(ft);
    std::string out;
    for (const char* p = f; *p; p++) {
        char buf[16];
        switch (*p) {
        case 'Y': snprintf(buf, sizeof buf, "%04d", t.y); out += buf; break;
        case 'M': snprintf(buf, sizeof buf, "%02d", t.mo); out += buf; break;
        case 'D': snprintf(buf, sizeof buf, "%02d", t.d); out += buf; break;
        case 'h': snprintf(buf, sizeof buf, "%02d", t.h); out += buf; break;
        case 'm': snprintf(buf, sizeof buf, "%02d", t.mi); out += buf; break;
        case 's': snprintf(buf, sizeof buf, "%02d", t.s); out += buf; break;
        default: out.push_back(*p);
        }
    }
    return out;
}

std::string now_stamp() { return format_local_time(filetime_now(), "Y-M-D_hms"); }
std::string now_log_time() { return format_local_time(filetime_now(), "Y-M-D h:m:s"); }

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; i++) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}

static bool wm(const char16_t* p, const char16_t* t) {
    // 反復版ワイルドカード照合
    const char16_t* star = nullptr;
    const char16_t* ss = nullptr;
    while (*t) {
        if (*p == u'?' || *p == *t) { p++; t++; continue; }
        if (*p == u'*') { star = p++; ss = t; continue; }
        if (star) { p = star + 1; t = ++ss; continue; }
        return false;
    }
    while (*p == u'*') p++;
    return *p == 0;
}

bool wildcard_match(const std::string& pattern, const std::string& text) {
    std::u16string p = u16_upper(utf8_to_u16(pattern));
    std::u16string t = u16_upper(utf8_to_u16(text));
    return wm(p.c_str(), t.c_str());
}

std::string format_bytes(uint64_t n) {
    char buf[64];
    if (n < 1024) snprintf(buf, sizeof buf, "%llu B", (unsigned long long)n);
    else if (n < 1024ULL * 1024) snprintf(buf, sizeof buf, "%.1f KB", n / 1024.0);
    else if (n < 1024ULL * 1024 * 1024) snprintf(buf, sizeof buf, "%.1f MB", n / 1048576.0);
    else snprintf(buf, sizeof buf, "%.2f GB", n / 1073741824.0);
    return buf;
}

static const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const Bytes& b) {
    std::string s;
    size_t i = 0;
    for (; i + 2 < b.size(); i += 3) {
        uint32_t v = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
        s += kB64[v >> 18]; s += kB64[(v >> 12) & 63]; s += kB64[(v >> 6) & 63]; s += kB64[v & 63];
    }
    if (i + 1 == b.size()) {
        uint32_t v = b[i] << 16;
        s += kB64[v >> 18]; s += kB64[(v >> 12) & 63]; s += "==";
    } else if (i + 2 == b.size()) {
        uint32_t v = (b[i] << 16) | (b[i + 1] << 8);
        s += kB64[v >> 18]; s += kB64[(v >> 12) & 63]; s += kB64[(v >> 6) & 63]; s += '=';
    }
    return s;
}

bool base64_decode(const std::string& s, Bytes& out) {
    out.clear();
    uint32_t v = 0;
    int bits = 0;
    for (char c : s) {
        if (c == '=' || c == ' ' || c == '\r' || c == '\n') continue;
        const char* p = strchr(kB64, c);
        if (!p || !c) return false;
        v = (v << 6) | (uint32_t)(p - kB64);
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((uint8_t)(v >> bits)); }
    }
    return true;
}

std::string fmt(const char* f, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

std::string normalize_remote_path(const std::string& p) {
    std::string out;
    for (char c : p) {
        if (c == '/') c = '\\';
        if (c == '\\' && (out.empty() || out.back() == '\\')) continue;
        out.push_back(c);
    }
    while (!out.empty() && out.back() == '\\') out.pop_back();
    return out;
}

std::string join_remote(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    return a + "\\" + b;
}

} // namespace sn
