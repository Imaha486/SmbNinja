// SmbNinja - 差分同期エンジン
#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

#include "config.h"
#include "log.h"

namespace sn {

struct SyncStats {
    uint64_t files_seen = 0;
    uint64_t files_copied = 0;
    uint64_t bytes_copied = 0;
    uint64_t moved_deleted = 0;
    uint64_t dirs = 0;
    uint64_t errors = 0;
};

enum SyncResult { SYNC_OK = 0, SYNC_PARTIAL = 1, SYNC_FAILED = 2 };

// 進捗通知（約1秒ごと＋最後に final=true で1回）
using ProgressFn = std::function<void(const SyncStats& st, double elapsed_sec, bool final)>;

struct SyncOptions {
    bool dry_run = false; // 実際には書き込まず、何をするかだけログに出す
    const std::atomic<bool>* cancel = nullptr;
    ProgressFn progress;
};

// 「コピー 123 件 / フォルダ 45 / 1.2 GB / 経過 00:01:23」形式
std::string format_progress(const SyncStats& st, double elapsed_sec);

SyncResult run_job(const Job& job, Logger& log, const SyncOptions& opt, SyncStats& stats);

// 接続テスト（認証・共有・フォルダの存在まで確認）
bool test_job(const Job& job, std::string& report);

std::string computer_name();

} // namespace sn
