// SmbNinja - 設定ファイル（SmbNinja.ini, UTF-8）
#pragma once
#include <string>
#include <vector>

namespace sn {

struct Job {
    std::string name;
    bool enabled = true;
    std::string server;
    int port = 445;
    std::string share;
    std::string remote_path;   // 共有内のフォルダ（空=共有のルート）
    std::string user;          // "DOMAIN\user" 形式も可
    std::string domain;
    std::string password;      // メモリ上は平文
    std::string password_stored; // ファイル上の保存形式（dpapi:...）
    std::string local_path;    // 保存先
    bool move_deleted = true;  // NAS側で消えたものを退避フォルダへ移す
    std::string deleted_folder = "_deleted";
    int deleted_keep_days = 0; // 0=無期限
    int interval_minutes = 0;  // 常駐時: 実行間隔（0=間隔実行しない）
    std::vector<int> run_at;   // 常駐時: 毎日の実行時刻（分）
    bool require_encryption = false;
    std::vector<std::string> excludes;
    int max_dialect = 0x311;
    int timeout_sec = 60;
    int generations = 0;       // 世代バックアップの残す世代数（0=使わない）
    bool unc_style = true;     // 画面での接続先の書き方（true=UNC表記 / false=個別入力）
    std::string load_error;    // 読み込み時の問題（パスワード復号失敗など）
};

struct Config {
    int log_days = 30;
    std::string language;    // 表示言語（language\<コード>.lng）。空=OSの言語に合わせる
    bool detail_log = false; // コピー/退避した各ファイル名をログファイルに記録する

    // ネットワーク制御: 実行中だけアダプタを有効にし、終わったら無効に戻す（管理者権限が必要）
    bool net_control = false;
    std::string net_adapter;      // アダプタの NetCfgInstanceId（{GUID}）
    std::string net_adapter_name; // 表示用（接続名）
    int net_wait_sec = 60;        // 有効にしてから通信できるまで待つ最大秒数

    // 完了報告メール（SMTP）
    bool mail_enabled = false;
    std::string smtp_server;
    int smtp_port = 587;
    int smtp_security = 1;        // 0=なし 1=STARTTLS 2=SSL/TLS
    std::string smtp_user;
    std::string smtp_password;    // メモリ上は平文
    std::string smtp_password_stored;
    bool smtp_no_cert_check = false; // 証明書の検証をしない（自己署名のメールサーバー用）
    std::string mail_from;
    std::string mail_to;          // ; 区切りで複数可
    int mail_on = 0;              // 0=毎回 1=エラーがあったときだけ
    std::string mail_load_error;

    std::vector<Job> jobs;
};

bool load_config(const std::string& path, Config& cfg, std::string& err);
bool save_config(const std::string& path, const Config& cfg, std::string& err);
bool validate_job(const Job& j, std::string& err);
std::string run_at_to_string(const std::vector<int>& v);
bool parse_run_at(const std::string& s, std::vector<int>& out);
std::string default_config_path();
// "DOMAIN\user" を分解
void split_user(const Job& j, std::string& user, std::string& domain);
// UNC表記（\\server\share\path、//server/share/path、smb://server/share/path）を分解
bool parse_unc(const std::string& unc, std::string& server, std::string& share, std::string& path);
// サーバー・共有名・フォルダから UNC 表記を作る
std::string build_unc(const std::string& server, const std::string& share, const std::string& path);
// 設定ファイル中の平文パスワードを保護形式に書き換える
int encrypt_plain_passwords(const std::string& path, std::string& err);

} // namespace sn
