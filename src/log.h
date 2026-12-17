// SmbNinja - ログ（日別ファイル＋コンソール＋GUIへの転送）
#pragma once
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "i18n.h"

namespace sn {

class Logger {
public:
    void set_dir(const std::string& dir, int keep_days);
    void set_console(bool on) { console_ = on; }
    void set_sink(std::function<void(const std::string&)> f) { std::lock_guard<std::mutex> g(mu_); sink_ = std::move(f); }
    void info(const std::string& s) { write(tr("log.001", "情報"), s); }
    void warn(const std::string& s) { write(tr("log.002", "警告"), s); }
    void error(const std::string& s) { write(tr("log.003", "エラー"), s); }
    // ファイルごとの詳細（コピー/退避した各ファイル）。画面・コンソールには出さず、
    // 設定 DetailLog=1 のときだけログファイルに書く
    void detail(const std::string& s) { if (detail_) write(tr("log.004", "詳細"), s, false); }
    void set_detail(bool on) { detail_ = on; }
    // 画面に出す行（情報・警告・エラー）を集める（完了報告メール用）。nullptr で終了
    void set_capture(std::vector<std::string>* v) { std::lock_guard<std::mutex> g(mu_); capture_ = v; }
    void set_prefix(const std::string& p) { std::lock_guard<std::mutex> g(mu_); prefix_ = p; }
    const std::string& dir() const { return dir_; }
    // コンソールの進捗表示（1行を上書き。ファイルには書かない）
    void console_progress(const std::string& s, bool final);
private:
    void write(const std::string& level, const std::string& s, bool show = true);
    void cleanup();
    std::mutex mu_;
    std::string dir_;
    std::string prefix_;
    int keep_days_ = 30;
    bool console_ = false;
    bool detail_ = false;
    bool progress_shown_ = false;
    std::vector<std::string>* capture_ = nullptr;
    std::function<void(const std::string&)> sink_;
};

void console_write(const std::string& utf8);
bool console_interactive();

} // namespace sn
