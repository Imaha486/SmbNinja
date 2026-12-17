// SmbNinja - ローカルファイルシステム操作（Windows実装、長いパス対応）
#if defined(_WIN32)
#include "fsio.h"
#include "util.h"
#include "i18n.h"

#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace sn {

static std::wstring widen(const std::string& s) {
    std::u16string u = utf8_to_u16(s);
    return std::wstring(u.begin(), u.end());
}
static std::string narrow(const wchar_t* w) {
    std::u16string u;
    for (; *w; w++) u.push_back((char16_t)*w);
    return u16_to_utf8(u);
}

// \\?\ 付きの長いパス表現へ変換
static std::wstring longpath(const std::string& p) {
    std::string n = fs_native(p);
    if (n.rfind("\\\\?\\", 0) == 0) return widen(n);
    if (n.rfind("\\\\", 0) == 0) return L"\\\\?\\UNC\\" + widen(n.substr(2));
    if (n.size() >= 2 && n[1] == ':') return L"\\\\?\\" + widen(n);
    return widen(n);
}

static std::string last_error_text(DWORD e) {
    wchar_t* buf = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e,
                   0, (LPWSTR)&buf, 0, nullptr);
    std::string s = buf ? trim(narrow(buf)) : "";
    if (buf) LocalFree(buf);
    return fmt(tr("fs.008", "%s (Win32エラー %lu)").c_str(), s.c_str(), (unsigned long)e);
}

char fs_sep() { return '\\'; }

std::string fs_native(const std::string& p) {
    std::string s = p;
    for (auto& c : s) if (c == '/') c = '\\';
    return s;
}

std::string fs_join(const std::string& a, const std::string& b) {
    if (a.empty()) return fs_native(b);
    if (b.empty()) return fs_native(a);
    std::string x = fs_native(a);
    if (x.back() != '\\') x += '\\';
    return x + fs_native(b);
}

std::string fs_parent(const std::string& p) {
    std::string s = fs_native(p);
    while (!s.empty() && s.back() == '\\') s.pop_back();
    size_t k = s.find_last_of('\\');
    return k == std::string::npos ? "" : s.substr(0, k);
}

bool fs_is_dir(const std::string& p) {
    DWORD a = GetFileAttributesW(longpath(p).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool fs_list(const std::string& dir, std::vector<LocalEntry>& out, std::string& err) {
    out.clear();
    std::wstring pat = longpath(dir);
    if (!pat.empty() && pat.back() != L'\\') pat += L'\\';
    pat += L'*';
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(pat.c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND) return true;
        err = last_error_text(e);
        return false;
    }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        LocalEntry e;
        e.name = narrow(fd.cFileName);
        e.attrs = fd.dwFileAttributes;
        e.is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        e.mtime = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        out.push_back(e);
    } while (FindNextFileW(h, &fd));
    DWORD e = GetLastError();
    FindClose(h);
    if (e != ERROR_NO_MORE_FILES) { err = last_error_text(e); return false; }
    return true;
}

bool fs_mkdirs(const std::string& dir, std::string& err) {
    std::string d = fs_native(dir);
    while (!d.empty() && d.back() == '\\') d.pop_back();
    if (d.empty() || fs_is_dir(d)) return true;
    if (d.size() == 2 && d[1] == ':') return true;
    if (d.rfind("\\\\", 0) == 0) {
        // UNC: \\server や \\server\share 自体は作成できないので存在するものとみなす
        size_t seps = 0;
        for (size_t i = 2; i < d.size(); i++) if (d[i] == '\\') seps++;
        if (seps <= 1) return true;
    }
    std::string parent = fs_parent(d);
    if (!parent.empty() && parent != d) {
        if (!fs_mkdirs(parent, err)) return false;
    }
    if (!CreateDirectoryW(longpath(d).c_str(), nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) { err = fmt(tr("fs.009", "フォルダ作成失敗「%s」: %s").c_str(), d.c_str(), last_error_text(e).c_str()); return false; }
    }
    return true;
}

bool fs_replace(const std::string& tmp, const std::string& dst, std::string& err) {
    std::wstring t = longpath(tmp), d = longpath(dst);
    if (MoveFileExW(t.c_str(), d.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
    DWORD e = GetLastError();
    if (e == ERROR_ACCESS_DENIED) {
        DWORD a = GetFileAttributesW(d.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) {
            SetFileAttributesW(d.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (MoveFileExW(t.c_str(), d.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
            e = GetLastError();
        }
    }
    err = fmt(tr("fs.010", "置き換え失敗「%s」: %s").c_str(), dst.c_str(), last_error_text(e).c_str());
    return false;
}

bool fs_delete_file(const std::string& p) {
    std::wstring w = longpath(p);
    if (DeleteFileW(w.c_str())) return true;
    SetFileAttributesW(w.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(w.c_str()) != 0;
}

bool fs_move(const std::string& src, const std::string& dst, std::string& err) {
    if (!fs_mkdirs(fs_parent(dst), err)) return false;
    std::string target = dst;
    for (int i = 1; GetFileAttributesW(longpath(target).c_str()) != INVALID_FILE_ATTRIBUTES; i++) target = dst + fmt(" (%d)", i);
    if (MoveFileExW(longpath(src).c_str(), longpath(target).c_str(), 0)) return true;
    err = fmt(tr("fs.011", "移動失敗「%s」: %s").c_str(), src.c_str(), last_error_text(GetLastError()).c_str());
    return false;
}

bool fs_remove_tree(const std::string& p) {
    std::vector<LocalEntry> list;
    std::string err;
    if (!fs_list(p, list, err)) return false;
    bool ok = true;
    for (auto& e : list) {
        std::string c = fs_join(p, e.name);
        if (e.is_dir && !(e.attrs & FILE_ATTRIBUTE_REPARSE_POINT)) ok &= fs_remove_tree(c);
        else if (e.is_dir) ok &= RemoveDirectoryW(longpath(c).c_str()) != 0;
        else ok &= fs_delete_file(c);
    }
    SetFileAttributesW(longpath(p).c_str(), FILE_ATTRIBUTE_NORMAL);
    ok &= RemoveDirectoryW(longpath(p).c_str()) != 0;
    return ok;
}

bool fs_clone_tree(const std::string& src, const std::string& dst, uint64_t& files, uint64_t& copied, std::string& err) {
    if (!fs_mkdirs(dst, err)) return false;
    std::vector<LocalEntry> list;
    if (!fs_list(src, list, err)) return false;
    for (auto& e : list) {
        std::string s = fs_join(src, e.name), d = fs_join(dst, e.name);
        if (e.is_dir) {
            if (e.attrs & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if (!fs_clone_tree(s, d, files, copied, err)) return false;
            continue;
        }
        if (fs_exists(d)) continue; // 途中まで作った世代の続き
        files++;
        if (CreateHardLinkW(longpath(d).c_str(), longpath(s).c_str(), nullptr)) continue;
        // ハードリンク不可（FAT/exFAT、リンク数上限など）→ コピー
        if (!CopyFileW(longpath(s).c_str(), longpath(d).c_str(), FALSE)) {
            err = fmt(tr("gen.001", "前の世代からの複製に失敗「%s」: %s").c_str(), d.c_str(), last_error_text(GetLastError()).c_str());
            return false;
        }
        copied++;
    }
    return true;
}

uint64_t fs_time_tolerance(const std::string& root) {
    std::wstring r = widen(fs_native(root));
    wchar_t vol[MAX_PATH] = {};
    if (!GetVolumePathNameW(r.c_str(), vol, MAX_PATH)) return 20000000ULL;
    wchar_t fsname[64] = {};
    if (!GetVolumeInformationW(vol, nullptr, 0, nullptr, nullptr, nullptr, fsname, 64)) return 20000000ULL;
    if (!_wcsicmp(fsname, L"NTFS") || !_wcsicmp(fsname, L"ReFS")) return 0;
    if (!_wcsicmp(fsname, L"exFAT")) return 100000ULL;  // 10ms
    return 20000000ULL;                                  // FAT等: 2秒
}

std::string exe_dir() {
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf, 32768);
    buf[n] = 0;
    std::string s = narrow(buf);
    return fs_parent(s);
}

bool fs_read_all(const std::string& path, std::string& out) {
    HANDLE h = CreateFileW(longpath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    GetFileSizeEx(h, &sz);
    out.resize((size_t)sz.QuadPart);
    DWORD rd = 0;
    bool ok = out.empty() || (ReadFile(h, &out[0], (DWORD)out.size(), &rd, nullptr) && rd == out.size());
    CloseHandle(h);
    return ok;
}

bool fs_write_all(const std::string& path, const std::string& data, std::string& err) {
    std::string tmp = path + ".tmp";
    LocalFile f;
    if (!f.create(tmp, err)) return false;
    if (!f.write((const uint8_t*)data.data(), data.size(), err)) { f.close(); fs_delete_file(tmp); return false; }
    f.close();
    return fs_replace(tmp, path, err);
}

bool fs_exists(const std::string& path) { return GetFileAttributesW(longpath(path).c_str()) != INVALID_FILE_ATTRIBUTES; }

uint64_t fs_mtime(const std::string& path) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(longpath(path).c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
}


// パス要素の . と .. を畳み込む（root は畳み込みの対象外の先頭部分）
static std::string collapse_dots(const std::string& root, const std::string& rest, char sep) {
    std::vector<std::string> parts;
    std::string cur;
    auto push = [&](const std::string& c) {
        if (c.empty() || c == ".") return;
        if (c == "..") { if (!parts.empty()) parts.pop_back(); return; }
        parts.push_back(c);
    };
    for (char ch : rest) {
        if (ch == '\\' || ch == '/') { push(cur); cur.clear(); }
        else cur.push_back(ch);
    }
    push(cur);
    std::string out = root;
    for (size_t i = 0; i < parts.size(); i++) {
        if (!out.empty() && out.back() != sep) out.push_back(sep);
        out += parts[i];
    }
    return out;
}

std::string fs_resolve(const std::string& path) {
    std::string p = fs_native(trim(path));
    if (p.empty()) return p;
    if (p.rfind("\\\\?\\", 0) == 0) return p;
    if (p.rfind("\\\\", 0) == 0) {
        // UNC: \\server\share は残して、それ以降を整理
        size_t a = p.find('\\', 2);
        size_t b = a == std::string::npos ? std::string::npos : p.find('\\', a + 1);
        if (b == std::string::npos) return p;
        return collapse_dots(p.substr(0, b) + "\\", p.substr(b + 1), '\\');
    }
    if (p.size() >= 2 && p[1] == ':') {
        // D:\xxx（D:xxx はドライブのルートからとみなす）
        return collapse_dots(p.substr(0, 2) + "\\", p.substr(2), '\\');
    }
    std::string base = exe_dir();
    if (p[0] == '\\') {
        // \backup → EXE と同じドライブのルートから
        if (base.size() >= 2 && base[1] == ':') return collapse_dots(base.substr(0, 2) + "\\", p, '\\');
        return fs_resolve(base.substr(0, base.find('\\', base.find('\\', 2) + 1)) + p);
    }
    return fs_resolve(base + "\\" + p);
}

LocalFile::LocalFile() : h_(INVALID_HANDLE_VALUE) {}
LocalFile::~LocalFile() { close(); }

bool LocalFile::create(const std::string& path, std::string& err) {
    close();
    std::wstring w = longpath(path);
    SetFileAttributesW(w.c_str(), FILE_ATTRIBUTE_NORMAL);
    h_ = CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h_ == INVALID_HANDLE_VALUE) {
        err = fmt(tr("fs.012", "保存先ファイルを作成できません「%s」: %s").c_str(), path.c_str(), last_error_text(GetLastError()).c_str());
        return false;
    }
    return true;
}

bool LocalFile::write(const uint8_t* p, size_t n, std::string& err) {
    while (n) {
        DWORD chunk = n > (1u << 30) ? (1u << 30) : (DWORD)n;
        DWORD done = 0;
        if (!WriteFile((HANDLE)h_, p, chunk, &done, nullptr) || done == 0) {
            DWORD e = GetLastError();
            disk_full = (e == ERROR_DISK_FULL || e == ERROR_HANDLE_DISK_FULL);
            err = tr("fs.013", "保存先への書き込み失敗: ") + last_error_text(e);
            return false;
        }
        p += done; n -= done;
    }
    return true;
}

bool LocalFile::set_times(uint64_t ctime, uint64_t mtime) {
    FILETIME c = {(DWORD)ctime, (DWORD)(ctime >> 32)};
    FILETIME m = {(DWORD)mtime, (DWORD)(mtime >> 32)};
    return SetFileTime((HANDLE)h_, ctime ? &c : nullptr, nullptr, &m) != 0;
}

void LocalFile::close() {
    if (h_ != INVALID_HANDLE_VALUE) {
        CloseHandle((HANDLE)h_);
        h_ = INVALID_HANDLE_VALUE;
    }
}

} // namespace sn
#endif
