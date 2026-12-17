// SmbNinja - アプリ共通処理（CLI・サービス・GUIから共用）
#pragma once
#include <atomic>
#include <functional>
#include <string>
#include <vector>

#include "config.h"
#include "log.h"
#include "sync.h"

namespace sn {

#define SMBNINJA_VERSION "1.0.0"

// ジョブの多重実行を防ぐロック（サービス・タスク・GUI間で共有）
class JobLock {
public:
    explicit JobLock(const std::string& job_name);
    ~JobLock();
    bool acquired() const { return ok_; }
private:
    void* h_ = nullptr;
    bool ok_ = false;
};

// names が空なら有効なジョブ全部。戻り値: 0=成功 1=一部エラー 2=失敗
// 実行中だけネットワークアダプタを有効にする（Config.net_control が有効なとき）。破棄または close() で無効に戻す
class NetSession {
public:
    NetSession(const Config& cfg, Logger& log, const std::atomic<bool>* cancel);
    ~NetSession();
    void close();
private:
    const Config& cfg_;
    Logger& log_;
    bool active_ = false, closed_ = false;
};

struct JobReport {
    std::string name;
    int result = 0;
    std::vector<std::string> lines;
};
// 完了報告メール（設定が有効なとき）
bool send_report(const Config& cfg, const std::vector<JobReport>& reports, int worst, Logger& log);

// progress は約1秒ごとに呼ばれる（job名付き）
using JobProgressFn = std::function<void(const std::string& job, const SyncStats& st, double sec, bool final)>;
int run_jobs(const Config& cfg, const std::vector<std::string>& names, bool dry_run, Logger& log,
             const std::atomic<bool>* cancel, JobProgressFn progress = nullptr);

// コマンドライン処理（/run /dryrun /test /list /encrypt-passwords /help）。
// handled=false なら呼び出し側（Windowsの GUI/サービス）で処理する。
int cli_main(const std::vector<std::string>& args, bool& handled);

std::string usage_text();

// 設定ファイルの Language を読んで表示言語を設定する
void init_language(const std::string& cfgpath);

} // namespace sn
