// SmbNinja - ログ実装
#include "log.h"
#include "fsio.h"
#include "util.h"

#include <cstdio>
#include <vector>
#if !defined(_WIN32)
#  include <unistd.h>
#endif

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace sn {

bool console_interactive() {
#if defined(_WIN32)
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    return h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode);
#else
    return isatty(1);
#endif
}

void console_write(const std::string& utf8) {
#if defined(_WIN32)
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    DWORD mode;
    if (GetConsoleMode(h, &mode)) {
        std::u16string u = utf8_to_u16(utf8);
        DWORD w;
        WriteConsoleW(h, (const wchar_t*)u.data(), (DWORD)u.size(), &w, nullptr);
    } else {
        DWORD w;
        WriteFile(h, utf8.data(), (DWORD)utf8.size(), &w, nullptr);
    }
#else
    fwrite(utf8.data(), 1, utf8.size(), stdout);
    fflush(stdout);
#endif
}

void Logger::console_progress(const std::string& s, bool final) {
    std::lock_guard<std::mutex> g(mu_);
    if (!console_ || !console_interactive()) return;
    // 同じ行を上書きして表示する
    std::string pad = s;
    if (pad.size() < 100) pad.append(100 - pad.size(), ' ');
    console_write("\r" + pad + (final ? "\r\n" : ""));
    progress_shown_ = !final;
}

void Logger::set_dir(const std::string& dir, int keep_days) {
    std::lock_guard<std::mutex> g(mu_);
    dir_ = dir;
    keep_days_ = keep_days;
    std::string err;
    fs_mkdirs(dir_, err);
    cleanup();
}

void Logger::cleanup() {
    if (dir_.empty() || keep_days_ <= 0) return;
    std::vector<LocalEntry> list;
    std::string err;
    if (!fs_list(dir_, list, err)) return;
    std::string cutoff = "SmbNinja_" + format_local_time(filetime_now() - (uint64_t)keep_days_ * 864000000000ULL, "YMD") + ".log";
    for (auto& e : list) {
        if (!e.is_dir && e.name.rfind("SmbNinja_", 0) == 0 && e.name.size() == cutoff.size() && e.name < cutoff)
            fs_delete_file(fs_join(dir_, e.name));
    }
}

void Logger::write(const std::string& level, const std::string& s, bool show) {
    std::lock_guard<std::mutex> g(mu_);
    std::string line = now_log_time() + " [" + level + "] " + (prefix_.empty() ? "" : "[" + prefix_ + "] ") + s + "\r\n";
    if (!dir_.empty()) {
        std::string path = fs_join(dir_, "SmbNinja_" + format_local_time(filetime_now(), "YMD") + ".log");
#if defined(_WIN32)
        std::u16string w = utf8_to_u16("\\\\?\\" + fs_native(path));
        if (path.rfind("\\\\", 0) == 0) w = utf8_to_u16(path);
        // 複数プロセス（サービスとタスク）から同時に追記できるよう共有モードで開く
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int i = 0; i < 20 && h == INVALID_HANDLE_VALUE; i++) {
            h = CreateFileW((const wchar_t*)w.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) Sleep(20);
        }
        if (h != INVALID_HANDLE_VALUE) {
            DWORD wr;
            WriteFile(h, line.data(), (DWORD)line.size(), &wr, nullptr);
            CloseHandle(h);
        }
#else
        FILE* f = fopen(path.c_str(), "ab");
        if (f) { fwrite(line.data(), 1, line.size(), f); fclose(f); }
#endif
    }
    if (!show) return;
    if (capture_ && capture_->size() < 500) {
        std::string l = line;
        while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
        capture_->push_back(l);
    }
    if (console_) {
        if (progress_shown_) { console_write("\r\n"); progress_shown_ = false; }
        console_write(line);
    }
    if (sink_) sink_(line);
}

} // namespace sn
