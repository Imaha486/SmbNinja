// SmbNinja - ローカルファイルシステム操作（POSIX実装：開発・テスト用）
#if !defined(_WIN32)
#include "fsio.h"
#include "util.h"
#include "i18n.h"

#include <cerrno>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

namespace sn {

static uint64_t to_ft(const struct timespec& ts) {
    return ((uint64_t)ts.tv_sec + 11644473600ULL) * 10000000ULL + (uint64_t)ts.tv_nsec / 100;
}

char fs_sep() { return '/'; }
std::string fs_native(const std::string& p) {
    std::string s = p;
    for (auto& c : s) if (c == '\\') c = '/';
    return s;
}
std::string fs_join(const std::string& a, const std::string& b) {
    if (a.empty()) return fs_native(b);
    if (b.empty()) return fs_native(a);
    std::string x = fs_native(a);
    if (x.back() != '/') x += '/';
    return x + fs_native(b);
}
std::string fs_parent(const std::string& p) {
    std::string s = fs_native(p);
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    size_t k = s.find_last_of('/');
    return k == std::string::npos ? "" : (k == 0 ? "/" : s.substr(0, k));
}
bool fs_is_dir(const std::string& p) {
    struct stat st;
    return stat(fs_native(p).c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}
bool fs_list(const std::string& dir, std::vector<LocalEntry>& out, std::string& err) {
    out.clear();
    DIR* d = opendir(fs_native(dir).c_str());
    if (!d) {
        if (errno == ENOENT) return true;
        err = fmt(tr("fs.001", "一覧取得失敗 %s (errno %d)").c_str(), dir.c_str(), errno);
        return false;
    }
    while (struct dirent* de = readdir(d)) {
        std::string n = de->d_name;
        if (n == "." || n == "..") continue;
        struct stat st;
        if (lstat(fs_join(dir, n).c_str(), &st) != 0) continue;
        LocalEntry e;
        e.name = n;
        e.is_dir = S_ISDIR(st.st_mode);
        e.size = (uint64_t)st.st_size;
        e.mtime = to_ft(st.st_mtim);
        out.push_back(e);
    }
    closedir(d);
    return true;
}
bool fs_mkdirs(const std::string& dir, std::string& err) {
    std::string d = fs_native(dir);
    if (d.empty() || fs_is_dir(d)) return true;
    std::string p = fs_parent(d);
    if (!p.empty() && p != d && !fs_mkdirs(p, err)) return false;
    if (mkdir(d.c_str(), 0777) != 0 && errno != EEXIST) { err = tr("fs.002", "フォルダ作成失敗 ") + d; return false; }
    return true;
}
bool fs_replace(const std::string& tmp, const std::string& dst, std::string& err) {
    if (rename(fs_native(tmp).c_str(), fs_native(dst).c_str()) != 0) { err = tr("fs.003", "置き換え失敗 ") + dst; return false; }
    return true;
}
bool fs_delete_file(const std::string& p) { return unlink(fs_native(p).c_str()) == 0; }
bool fs_move(const std::string& src, const std::string& dst, std::string& err) {
    if (!fs_mkdirs(fs_parent(dst), err)) return false;
    std::string target = dst;
    struct stat st;
    for (int i = 1; lstat(target.c_str(), &st) == 0; i++) target = dst + fmt(" (%d)", i);
    if (rename(fs_native(src).c_str(), target.c_str()) != 0) { err = tr("fs.004", "移動失敗 ") + src; return false; }
    return true;
}
bool fs_remove_tree(const std::string& p) {
    std::vector<LocalEntry> l;
    std::string err;
    if (!fs_list(p, l, err)) return false;
    bool ok = true;
    for (auto& e : l) {
        std::string c = fs_join(p, e.name);
        ok &= e.is_dir ? fs_remove_tree(c) : (unlink(c.c_str()) == 0);
    }
    return ok && rmdir(fs_native(p).c_str()) == 0;
}
bool fs_clone_tree(const std::string& src, const std::string& dst, uint64_t& files, uint64_t& copied, std::string& err) {
    if (!fs_mkdirs(dst, err)) return false;
    std::vector<LocalEntry> list;
    if (!fs_list(src, list, err)) return false;
    for (auto& e : list) {
        std::string s = fs_join(src, e.name), d = fs_join(dst, e.name);
        if (e.is_dir) { if (!fs_clone_tree(s, d, files, copied, err)) return false; continue; }
        if (fs_exists(d)) continue;
        files++;
        if (link(s.c_str(), d.c_str()) == 0) continue;
        std::string data;
        if (!fs_read_all(s, data) || !fs_write_all(d, data, err)) { err = "clone failed " + d; return false; }
        copied++;
    }
    return true;
}

uint64_t fs_time_tolerance(const std::string&) { return 0; }
std::string exe_dir() {
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return ".";
    buf[n] = 0;
    return fs_parent(buf);
}

bool fs_read_all(const std::string& path, std::string& out) {
    FILE* f = fopen(fs_native(path).c_str(), "rb");
    if (!f) return false;
    out.clear();
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    fclose(f);
    return true;
}
bool fs_write_all(const std::string& path, const std::string& data, std::string& err) {
    std::string tmp = path + ".tmp";
    FILE* f = fopen(fs_native(tmp).c_str(), "wb");
    if (!f) { err = tr("fs.005", "書き込み失敗 ") + path; return false; }
    fwrite(data.data(), 1, data.size(), f);
    fclose(f);
    return fs_replace(tmp, path, err);
}
bool fs_exists(const std::string& path) { struct stat st; return stat(fs_native(path).c_str(), &st) == 0; }
uint64_t fs_mtime(const std::string& path) {
    struct stat st;
    if (stat(fs_native(path).c_str(), &st) != 0) return 0;
    return to_ft(st.st_mtim);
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
    if (p[0] == '/') return collapse_dots("/", p, '/');
    return fs_resolve(exe_dir() + "/" + p);
}

LocalFile::LocalFile() : h_(nullptr) {}
LocalFile::~LocalFile() { close(); }
bool LocalFile::create(const std::string& path, std::string& err) {
    close();
    FILE* f = fopen(fs_native(path).c_str(), "wb");
    if (!f) { err = tr("fs.006", "作成失敗 ") + path; return false; }
    h_ = f;
    path_ = path;
    return true;
}
bool LocalFile::write(const uint8_t* p, size_t n, std::string& err) {
    if (fwrite(p, 1, n, (FILE*)h_) != n) { err = tr("fs.007", "書き込み失敗"); disk_full = (errno == ENOSPC); return false; }
    return true;
}
bool LocalFile::set_times(uint64_t, uint64_t mtime) {
    pending_mtime_ = mtime;
    return true;
}
void LocalFile::close() {
    if (h_) {
        fclose((FILE*)h_);
        h_ = nullptr;
        if (pending_mtime_) {
            struct timespec ts[2];
            uint64_t t = pending_mtime_ - 116444736000000000ULL;
            ts[0].tv_sec = ts[1].tv_sec = (time_t)(t / 10000000ULL);
            ts[0].tv_nsec = ts[1].tv_nsec = (long)(t % 10000000ULL) * 100;
            utimensat(AT_FDCWD, fs_native(path_).c_str(), ts, 0);
            pending_mtime_ = 0;
        }
    }
}

} // namespace sn
#endif
