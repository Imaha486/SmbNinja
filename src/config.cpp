// SmbNinja - 設定ファイル実装
#include "config.h"
#include "fsio.h"
#include "secret.h"
#include "util.h"
#include "i18n.h"

#include <cstdlib>

namespace sn {

static std::string lower_ascii(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return s;
}

static int parse_dialect(const std::string& v) {
    std::string s = trim(v);
    if (s == "2.0.2" || s == "2.0" || s == "202") return 0x202;
    if (s == "2.1" || s == "210") return 0x210;
    if (s == "3.0" || s == "300") return 0x300;
    if (s == "3.0.2" || s == "302") return 0x302;
    return 0x311;
}

static std::string dialect_str(int d) {
    switch (d) {
    case 0x202: return "2.0.2";
    case 0x210: return "2.1";
    case 0x300: return "3.0";
    case 0x302: return "3.0.2";
    default: return "3.1.1";
    }
}

std::string run_at_to_string(const std::vector<int>& v) {
    std::string s;
    for (int m : v) {
        if (!s.empty()) s += ",";
        s += fmt("%02d:%02d", m / 60, m % 60);
    }
    return s;
}

bool parse_run_at(const std::string& s, std::vector<int>& out) {
    out.clear();
    for (auto& part : split(s, ',')) {
        std::string t = trim(part);
        if (t.empty()) continue;
        size_t c = t.find(':');
        if (c == std::string::npos) return false;
        int h = atoi(t.substr(0, c).c_str()), m = atoi(t.substr(c + 1).c_str());
        if (h < 0 || h > 23 || m < 0 || m > 59) return false;
        out.push_back(h * 60 + m);
    }
    return true;
}

static bool to_bool(const std::string& v) {
    std::string s = lower_ascii(trim(v));
    return s == "1" || s == "true" || s == "yes" || s == "on";
}

std::string default_config_path() { return fs_join(exe_dir(), "SmbNinja.ini"); }

void split_user(const Job& j, std::string& user, std::string& domain) {
    user = j.user;
    domain = j.domain;
    size_t k = j.user.find('\\');
    if (k != std::string::npos && domain.empty()) {
        domain = j.user.substr(0, k);
        user = j.user.substr(k + 1);
    }
}

bool parse_unc(const std::string& unc, std::string& server, std::string& share, std::string& path) {
    std::string s = trim(unc);
    if (s.size() >= 6 && lower_ascii(s.substr(0, 6)) == "smb://") s = s.substr(6);
    for (auto& c : s) if (c == '/') c = '\\';
    while (!s.empty() && s[0] == '\\') s.erase(0, 1);
    std::vector<std::string> parts;
    for (auto& p : split(s, '\\')) if (!trim(p).empty()) parts.push_back(trim(p));
    if (parts.size() < 2) return false;
    server = parts[0];
    share = parts[1];
    path.clear();
    for (size_t i = 2; i < parts.size(); i++) path = join_remote(path, parts[i]);
    return true;
}

std::string build_unc(const std::string& server, const std::string& share, const std::string& path) {
    std::string s = "\\\\" + trim(server);
    std::string sh = normalize_remote_path(trim(share));
    if (!sh.empty()) s += "\\" + sh;
    std::string p = normalize_remote_path(trim(path));
    if (!p.empty()) s += "\\" + p;
    return s;
}

bool load_config(const std::string& path, Config& cfg, std::string& err) {
    cfg = Config();
    std::string text;
    if (!fs_read_all(path, text)) {
        if (!fs_exists(path)) return true; // 無ければ空設定
        err = tr("cfg.001", "設定ファイルを読み込めません: ") + path;
        return false;
    }
    if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF) text = text.substr(3);
    Job* cur = nullptr;
    bool in_general = false, in_mail = false;
    for (auto& raw : split(text, '\n')) {
        std::string line = trim(raw);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line[0] == '[' && line.back() == ']') {
            std::string sec = trim(line.substr(1, line.size() - 2));
            cur = nullptr;
            in_general = in_mail = false;
            if (lower_ascii(sec) == "general") in_general = true;
            else if (lower_ascii(sec) == "mail") in_mail = true;
            else if (lower_ascii(sec.substr(0, 4)) == "job:") {
                cfg.jobs.push_back(Job());
                cur = &cfg.jobs.back();
                cur->name = trim(sec.substr(4));
            }
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = lower_ascii(trim(line.substr(0, eq)));
        std::string v = trim(line.substr(eq + 1));
        if (in_general) {
            if (k == "logdays") cfg.log_days = atoi(v.c_str());
            else if (k == "detaillog") cfg.detail_log = to_bool(v);
            else if (k == "language") cfg.language = v;
            else if (k == "networkcontrol") cfg.net_control = to_bool(v);
            else if (k == "networkadapter") cfg.net_adapter = v;
            else if (k == "networkadaptername") cfg.net_adapter_name = v;
            else if (k == "networkwait") cfg.net_wait_sec = atoi(v.c_str()) > 0 ? atoi(v.c_str()) : 60;
            continue;
        }
        if (in_mail) {
            if (k == "enabled") cfg.mail_enabled = to_bool(v);
            else if (k == "server") cfg.smtp_server = v;
            else if (k == "port") cfg.smtp_port = atoi(v.c_str());
            else if (k == "security") {
                std::string s = lower_ascii(v);
                cfg.smtp_security = (s == "none" || s == "0") ? 0 : (s == "ssl" || s == "tls" || s == "2") ? 2 : 1;
            }
            else if (k == "user") cfg.smtp_user = v;
            else if (k == "password") {
                cfg.smtp_password_stored = v;
                std::string e;
                if (!unprotect_secret(v, cfg.smtp_password, e)) cfg.mail_load_error = e;
            }
            else if (k == "nocertcheck") cfg.smtp_no_cert_check = to_bool(v);
            else if (k == "from") cfg.mail_from = v;
            else if (k == "to") cfg.mail_to = v;
            else if (k == "sendon") { std::string s = lower_ascii(v); cfg.mail_on = (s == "error" || s == "1") ? 1 : 0; }
            continue;
        }
        if (!cur) continue;
        Job& j = *cur;
        if (k == "enabled") j.enabled = to_bool(v);
        else if (k == "server") j.server = v;
        else if (k == "unc") {
            std::string sv, sh, p;
            if (parse_unc(v, sv, sh, p)) { j.server = sv; j.share = sh; j.remote_path = p; }
        }
        else if (k == "generations") j.generations = atoi(v.c_str()) > 0 ? atoi(v.c_str()) : 0;
        else if (k == "pathstyle") j.unc_style = lower_ascii(v) != "split";
        else if (k == "port") j.port = atoi(v.c_str());
        else if (k == "share") j.share = v;
        else if (k == "remotepath") j.remote_path = normalize_remote_path(v);
        else if (k == "user") j.user = v;
        else if (k == "domain") j.domain = v;
        else if (k == "password") {
            j.password_stored = v;
            std::string e;
            if (!unprotect_secret(v, j.password, e)) j.load_error = e;
        }
        else if (k == "localpath") j.local_path = v;
        else if (k == "movedeleted") j.move_deleted = to_bool(v);
        else if (k == "deletedfolder") j.deleted_folder = v;
        else if (k == "deletedkeepdays") j.deleted_keep_days = atoi(v.c_str());
        else if (k == "intervalminutes") j.interval_minutes = atoi(v.c_str());
        else if (k == "runat") parse_run_at(v, j.run_at);
        else if (k == "requireencryption") j.require_encryption = to_bool(v);
        else if (k == "exclude") {
            j.excludes.clear();
            for (auto& p : split(v, ';')) if (!trim(p).empty()) j.excludes.push_back(trim(p));
        }
        else if (k == "maxdialect") j.max_dialect = parse_dialect(v);
        else if (k == "timeout") j.timeout_sec = atoi(v.c_str()) > 0 ? atoi(v.c_str()) : 60;
    }
    return true;
}

bool save_config(const std::string& path, const Config& cfg, std::string& err) {
    std::string s;
    s += tr("cfg.002", "; SmbNinja 設定ファイル（UTF-8）\r\n");
    s += tr("cfg.003", "; Password は GUI で保存すると dpapi: 形式（このPC専用の暗号化）になります。\r\n");
    s += tr("cfg.004", "; 手で書く場合は Password=plain:パスワード と書き、SmbNinja.exe /encrypt-passwords で暗号化できます。\r\n\r\n");
    s += "[General]\r\n";
    s += "Language=" + cfg.language + "\r\n";
    s += fmt("LogDays=%d\r\n", cfg.log_days);
    s += tr("cfg.005", "; 1にすると、コピー・退避した各ファイル名をログファイルに記録します（画面には出しません）\r\n");
    s += fmt("DetailLog=%d\r\n", cfg.detail_log ? 1 : 0);
    s += fmt("NetworkControl=%d\r\n", cfg.net_control ? 1 : 0);
    s += "NetworkAdapter=" + cfg.net_adapter + "\r\n";
    s += "NetworkAdapterName=" + cfg.net_adapter_name + "\r\n";
    s += fmt("NetworkWait=%d\r\n\r\n", cfg.net_wait_sec);
    s += "[Mail]\r\n";
    s += fmt("Enabled=%d\r\n", cfg.mail_enabled ? 1 : 0);
    s += "Server=" + cfg.smtp_server + "\r\n";
    s += fmt("Port=%d\r\n", cfg.smtp_port);
    s += std::string("Security=") + (cfg.smtp_security == 0 ? "None" : cfg.smtp_security == 2 ? "SSL" : "STARTTLS") + "\r\n";
    s += "User=" + cfg.smtp_user + "\r\n";
    {
        std::string stored = cfg.smtp_password_stored;
        if (stored.empty() || stored.rfind("dpapi:", 0) != 0) stored = cfg.smtp_password.empty() ? "" : protect_secret(cfg.smtp_password);
        s += "Password=" + stored + "\r\n";
    }
    if (cfg.smtp_no_cert_check) s += "NoCertCheck=1\r\n";
    s += "From=" + cfg.mail_from + "\r\n";
    s += "To=" + cfg.mail_to + "\r\n";
    s += std::string("SendOn=") + (cfg.mail_on == 1 ? "Error" : "Always") + "\r\n\r\n";
    for (auto& j : cfg.jobs) {
        s += "[Job:" + j.name + "]\r\n";
        s += fmt("Enabled=%d\r\n", j.enabled ? 1 : 0);
        s += std::string("PathStyle=") + (j.unc_style ? "UNC" : "Split") + "\r\n";
        s += fmt("Generations=%d\r\n", j.generations);
        s += "Server=" + j.server + "\r\n";
        s += fmt("Port=%d\r\n", j.port);
        s += "Share=" + j.share + "\r\n";
        s += "RemotePath=" + j.remote_path + "\r\n";
        s += "User=" + j.user + "\r\n";
        if (!j.domain.empty()) s += "Domain=" + j.domain + "\r\n";
        std::string stored = j.password_stored;
        if (stored.empty() || stored.rfind("dpapi:", 0) != 0) stored = j.password.empty() ? "" : protect_secret(j.password);
        s += "Password=" + stored + "\r\n";
        s += "LocalPath=" + j.local_path + "\r\n";
        s += fmt("MoveDeleted=%d\r\n", j.move_deleted ? 1 : 0);
        s += "DeletedFolder=" + j.deleted_folder + "\r\n";
        s += fmt("DeletedKeepDays=%d\r\n", j.deleted_keep_days);
        s += fmt("IntervalMinutes=%d\r\n", j.interval_minutes);
        s += "RunAt=" + run_at_to_string(j.run_at) + "\r\n";
        s += fmt("RequireEncryption=%d\r\n", j.require_encryption ? 1 : 0);
        std::string ex;
        for (auto& e : j.excludes) { if (!ex.empty()) ex += ";"; ex += e; }
        s += "Exclude=" + ex + "\r\n";
        if (j.max_dialect != 0x311) s += "MaxDialect=" + dialect_str(j.max_dialect) + "\r\n";
        if (j.timeout_sec != 60) s += fmt("Timeout=%d\r\n", j.timeout_sec);
        s += "\r\n";
    }
    std::string bom = "\xEF\xBB\xBF";
    return fs_write_all(path, bom + s, err);
}

bool validate_job(const Job& j, std::string& err) {
    if (trim(j.name).empty()) { err = tr("cfg.006", "ジョブ名が空です"); return false; }
    if (j.name.find_first_of("[]\\/") != std::string::npos) { err = tr("cfg.007", "ジョブ名に [ ] \\ / は使えません"); return false; }
    if (trim(j.server).empty()) { err = tr("cfg.008", "サーバーが指定されていません"); return false; }
    if (trim(j.share).empty()) { err = tr("cfg.009", "共有名が指定されていません"); return false; }
    if (trim(j.user).empty()) { err = tr("cfg.010", "ユーザー名が指定されていません（ゲスト接続には対応していません）"); return false; }
    if (trim(j.local_path).empty()) { err = tr("cfg.011", "保存先フォルダが指定されていません"); return false; }
    if (j.port <= 0 || j.port > 65535) { err = tr("cfg.012", "ポート番号が不正です"); return false; }
    if (j.move_deleted && (trim(j.deleted_folder).empty() || j.deleted_folder.find_first_of("\\/:*?\"<>|") != std::string::npos)) {
        err = tr("cfg.013", "退避フォルダ名が不正です（フォルダ名だけを指定してください）");
        return false;
    }
    if (!j.load_error.empty()) { err = j.load_error; return false; }
    return true;
}

int encrypt_plain_passwords(const std::string& path, std::string& err) {
    Config cfg;
    if (!load_config(path, cfg, err)) return -1;
    int n = 0;
    for (auto& j : cfg.jobs) {
        if (!j.password_stored.empty() && j.password_stored.rfind("dpapi:", 0) != 0 && j.load_error.empty()) {
            j.password_stored.clear();
            n++;
        }
    }
    if (!cfg.smtp_password_stored.empty() && cfg.smtp_password_stored.rfind("dpapi:", 0) != 0 && cfg.mail_load_error.empty()) {
        cfg.smtp_password_stored.clear();
        n++;
    }
    if (n && !save_config(path, cfg, err)) return -1;
    return n;
}

} // namespace sn
