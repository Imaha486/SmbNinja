// SmbNinja - 多言語対応の実装
// 言語ファイル（UTF-8）の形式:
//   [Language]
//   Name=English
//   [Strings]
//   gui.001=Save
// 値の中では \n（改行）\r \t \\ が使える。; または # で始まる行はコメント。
#include "i18n.h"
#include "fsio.h"
#include "util.h"
#include "resource.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <unordered_map>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <cstdlib>
#endif

namespace sn {

namespace {
std::mutex g_mu;
std::unordered_map<std::string, std::string> g_map;
std::string g_code = "ja";

std::string unescape(const std::string& v) {
    std::string o;
    for (size_t i = 0; i < v.size(); i++) {
        if (v[i] == '\\' && i + 1 < v.size()) {
            char c = v[++i];
            if (c == 'n') o += '\n';
            else if (c == 'r') o += '\r';
            else if (c == 't') o += '\t';
            else o += c;
        } else {
            o += v[i];
        }
    }
    return o;
}

bool parse_text(std::string text, std::unordered_map<std::string, std::string>* strings, std::string* name);

bool parse_file(const std::string& path, std::unordered_map<std::string, std::string>* strings, std::string* name) {
    std::string text;
    if (!fs_read_all(path, text)) return false;
    return parse_text(text, strings, name);
}

// EXEに組み込んだ英語の言語ファイル（language フォルダが無くても英語で使えるように）
bool builtin_en_text(std::string& text) {
#if defined(_WIN32)
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_LANG_EN), (LPCWSTR)RT_RCDATA);
    if (!r) return false;
    HGLOBAL h = LoadResource(nullptr, r);
    DWORD n = SizeofResource(nullptr, r);
    const char* p = h ? (const char*)LockResource(h) : nullptr;
    if (!p || !n) return false;
    text.assign(p, n);
    return true;
#else
    (void)text;
    return false;
#endif
}

bool parse_text(std::string text, std::unordered_map<std::string, std::string>* strings, std::string* name) {
    if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF) text = text.substr(3);
    std::string sec;
    for (auto& raw : split(text, '\n')) {
        std::string line = raw;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = trim(line);
        if (t.empty() || t[0] == ';' || t[0] == '#') continue;
        if (t[0] == '[' && t.back() == ']') { sec = t.substr(1, t.size() - 2); continue; }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(line.substr(0, eq));
        std::string v = line.substr(eq + 1);
        if (sec == "Language") {
            if (k == "Name" && name) *name = trim(v);
        } else if (strings) {
            (*strings)[k] = unescape(v);
        }
    }
    return true;
}
} // namespace

std::string i18n_language_dir() { return fs_join(exe_dir(), "language"); }

std::string tr(const char* key, const char* def) {
    std::lock_guard<std::mutex> g(g_mu);
    auto it = g_map.find(key);
    return it != g_map.end() ? it->second : std::string(def);
}

std::wstring trw(const char* key, const char* def) {
    std::u16string u = utf8_to_u16(tr(key, def));
    return std::wstring(u.begin(), u.end());
}

std::vector<LangInfo> i18n_list() {
    std::vector<LangInfo> out;
    std::vector<LocalEntry> list;
    std::string err;
    std::string dir = i18n_language_dir();
    if (fs_list(dir, list, err)) {
        for (auto& e : list) {
            if (e.is_dir || e.name.size() < 5) continue;
            std::string ext = e.name.substr(e.name.size() - 4);
            for (auto& c : ext) c = (char)tolower((unsigned char)c);
            if (ext != ".lng") continue;
            LangInfo li;
            li.code = e.name.substr(0, e.name.size() - 4);
            parse_file(fs_join(dir, e.name), nullptr, &li.name);
            if (li.name.empty()) li.name = li.code;
            out.push_back(li);
        }
    }
    // 組み込みの言語（日本語は文字列の既定値、英語はリソース）も選べるようにする
    auto has = [&](const char* c) { for (auto& l : out) if (l.code == c) return true; return false; };
    std::string t;
    if (!has("en") && builtin_en_text(t)) out.push_back({"en", "English"});
    if (!has("ja")) out.push_back({"ja", "日本語"});
    std::sort(out.begin(), out.end(), [](const LangInfo& a, const LangInfo& b) { return a.code < b.code; });
    return out;
}

static bool has_builtin_en() { std::string t; return builtin_en_text(t); }

std::string i18n_auto_code() {
    std::string want = "en";
#if defined(_WIN32)
    LANGID id = GetUserDefaultUILanguage();
    switch (PRIMARYLANGID(id)) {
    case LANG_JAPANESE: want = "ja"; break;
    case LANG_KOREAN: want = "ko"; break;
    case LANG_CHINESE: want = (SUBLANGID(id) == SUBLANG_CHINESE_SIMPLIFIED || SUBLANGID(id) == SUBLANG_CHINESE_SINGAPORE) ? "zh-CN" : "zh-TW"; break;
    default: want = "en";
    }
#else
    const char* l = getenv("LANG");
    std::string s = l ? l : "";
    if (s.rfind("ja", 0) == 0) want = "ja";
    else if (s.rfind("ko", 0) == 0) want = "ko";
    else if (s.rfind("zh", 0) == 0) want = "zh-CN";
#endif
    auto list = i18n_list();
    for (auto& li : list) if (fold_case(li.code) == fold_case(want)) return li.code;
    // 繁体字が無ければ簡体字、それも無ければ英語、それも無ければ日本語（組み込み）
    for (auto& li : list) if (want.rfind("zh", 0) == 0 && li.code.rfind("zh", 0) == 0) return li.code;
    for (auto& li : list) if (li.code == "en") return li.code;
    return want == "ja" ? "ja" : (has_builtin_en() ? "en" : "ja");
}

std::string i18n_load(const std::string& code_in) {
    std::string code = trim(code_in);
    if (code.empty()) code = i18n_auto_code();
    std::unordered_map<std::string, std::string> m;
    bool ok = false;
    if (code.find_first_of("\\/:") == std::string::npos)
        ok = parse_file(fs_join(i18n_language_dir(), code + ".lng"), &m, nullptr);
    if (!ok && code != "ja") {
        // ファイルが無い言語は、組み込みの英語で代用する
        std::string t;
        if (builtin_en_text(t) && parse_text(t, &m, nullptr)) { ok = true; code = "en"; }
    }
    std::lock_guard<std::mutex> g(g_mu);
    if (ok) {
        g_map.swap(m);
        g_code = code;
    } else {
        g_map.clear(); // 組み込みの日本語
        g_code = "ja";
    }
    return g_code;
}

std::string i18n_current() {
    std::lock_guard<std::mutex> g(g_mu);
    return g_code;
}

} // namespace sn
