// SmbNinja - ネットワークアダプタの有効/無効の切り替え（管理者権限が必要）
#pragma once
#include <atomic>
#include <string>
#include <vector>

namespace sn {

struct NetAdapter {
    std::string guid;  // NetCfgInstanceId（{XXXXXXXX-...}）
    std::string name;  // 接続名（例: イーサネット）
    std::string desc;  // デバイス名（例: Realtek Gaming 2.5GbE Family Controller）
    bool enabled = false;
};

std::vector<NetAdapter> netctl_list();
bool netctl_is_enabled(const std::string& guid, bool& enabled, std::string& err);
bool netctl_set_enabled(const std::string& guid, bool enable, std::string& err);
// アダプタがリンクアップして IPv4 アドレスを得るまで待つ
bool netctl_wait_ready(const std::string& guid, int timeout_sec, const std::atomic<bool>* cancel, std::string& err);

} // namespace sn
