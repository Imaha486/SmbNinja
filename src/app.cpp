// SmbNinja - アプリ共通処理実装
#include "app.h"
#include "fsio.h"
#include "util.h"
#include "netctl.h"
#include "smtp.h"
#include "i18n.h"

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <sddl.h>
#endif

namespace sn {

JobLock::JobLock(const std::string& job_name) {
#if defined(_WIN32)
    // ジョブ名のハッシュでグローバルミューテックスを作る（サービスとユーザーの両方から開けるDACL）
    uint32_t h = 2166136261u;
    for (unsigned char c : job_name) { h ^= c; h *= 16777619u; }
    std::wstring name = L"Global\\SmbNinja_Job_" + std::to_wstring(h);
    SECURITY_ATTRIBUTES sa = {sizeof sa, nullptr, FALSE};
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, nullptr))
        sa.lpSecurityDescriptor = sd;
    HANDLE m = CreateMutexW(&sa, FALSE, name.c_str());
    if (!m) m = OpenMutexW(SYNCHRONIZE, FALSE, name.c_str());
    if (sd) LocalFree(sd);
    if (m) {
        DWORD r = WaitForSingleObject(m, 0);
        ok_ = (r == WAIT_OBJECT_0 || r == WAIT_ABANDONED);
        if (!ok_) { CloseHandle(m); m = nullptr; }
    }
    h_ = m;
#else
    (void)job_name;
    ok_ = true;
#endif
}

JobLock::~JobLock() {
#if defined(_WIN32)
    if (h_) {
        ReleaseMutex((HANDLE)h_);
        CloseHandle((HANDLE)h_);
    }
#endif
}

NetSession::NetSession(const Config& cfg, Logger& log, const std::atomic<bool>* cancel) : cfg_(cfg), log_(log) {
    if (!cfg.net_control) return;
    active_ = true;
    if (trim(cfg.net_adapter).empty()) {
        log_.error(tr("net2.005", "ネットワーク制御が有効ですが、アダプタが選ばれていません（全体設定）"));
        return;
    }
    std::string err;
    bool en = false;
    if (!netctl_is_enabled(cfg.net_adapter, en, err)) { log_.error(err); return; }
    if (!en) {
        log_.info(tr("net2.006", "ネットワークアダプタを有効にします: ") + cfg.net_adapter_name);
        if (!netctl_set_enabled(cfg.net_adapter, true, err)) { log_.error(err); return; }
    }
    if (!netctl_wait_ready(cfg.net_adapter, cfg.net_wait_sec, cancel, err)) log_.error(err);
}

NetSession::~NetSession() { close(); }

void NetSession::close() {
    if (!active_ || closed_) return;
    closed_ = true;
    if (trim(cfg_.net_adapter).empty()) return;
    std::string err;
    if (netctl_set_enabled(cfg_.net_adapter, false, err)) log_.info(tr("net2.007", "ネットワークアダプタを無効にしました: ") + cfg_.net_adapter_name);
    else log_.error(tr("net2.008", "ネットワークアダプタを無効にできませんでした: ") + err);
}

static std::string result_text(int r) {
    return r == 0 ? tr("mail.004", "成功") : r == 1 ? tr("mail.005", "一部エラー") : tr("mail.006", "失敗");
}

bool send_report(const Config& cfg, const std::vector<JobReport>& reports, int worst, Logger& log) {
    if (!cfg.mail_enabled) return true;
    if (cfg.mail_on == 1 && worst == 0) return true;
    std::string pc = computer_name();
    std::string names;
    for (auto& r : reports) { if (!names.empty()) names += ", "; names += r.name; }
    std::string subject = "[SmbNinja] " + result_text(worst) + ": " + names + " (" + pc + ")";
    std::string body = std::string("SmbNinja ") + SMBNINJA_VERSION + "\n";
    body += tr("mail.007", "コンピューター: ") + pc + "\n";
    body += tr("mail.008", "結果: ") + result_text(worst) + "\n";
    for (auto& r : reports) {
        body += "\n== " + r.name + " (" + result_text(r.result) + ") ==\n";
        for (auto& l : r.lines) body += l + "\n";
    }
    std::string err;
    if (smtp_send(cfg, subject, body, err)) {
        log.info(tr("mail.009", "完了報告メールを送信しました: ") + cfg.mail_to);
        return true;
    }
    log.error(tr("mail.010", "完了報告メールを送信できませんでした: ") + err);
    return false;
}

int run_jobs(const Config& cfg, const std::vector<std::string>& names, bool dry_run, Logger& log,
             const std::atomic<bool>* cancel, JobProgressFn progress) {
    log.set_detail(cfg.detail_log);
    int worst = 0;
    for (auto& n : names) {
        bool found = false;
        for (auto& j : cfg.jobs) if (j.name == n) found = true;
        if (!found) { log.error(tr("app.001", "ジョブ「") + n + tr("app.002", "」は設定ファイルにありません")); worst = 2; }
    }
    std::vector<const Job*> selected;
    for (auto& j : cfg.jobs) {
        bool sel = names.empty() ? j.enabled : false;
        for (auto& n : names) if (j.name == n) sel = true;
        if (sel) selected.push_back(&j);
    }
    if (selected.empty()) {
        if (names.empty()) log.warn(tr("app.004", "有効なジョブがありません"));
        return worst;
    }

    // 実行中だけネットワークを有効にする（設定時）
    NetSession net(cfg, log, cancel);
    std::vector<JobReport> reports;
    for (const Job* jp : selected) {
        const Job& j = *jp;
        if (cancel && cancel->load()) break;
        JobReport rep;
        rep.name = j.name;
        log.set_capture(&rep.lines);
        log.set_prefix(j.name);
        JobLock lock(j.name);
        if (!lock.acquired()) {
            log.warn(tr("app.003", "このジョブは別の場所（サービス/タスク/画面）で実行中のためスキップしました"));
            rep.result = 1;
        } else {
            SyncStats st;
            SyncOptions o;
            o.dry_run = dry_run;
            o.cancel = cancel;
            if (progress) {
                std::string name = j.name;
                o.progress = [progress, name](const SyncStats& s, double sec, bool final) { progress(name, s, sec, final); };
            }
            rep.result = run_job(j, log, o, st);
        }
        if (rep.result > worst) worst = rep.result;
        log.set_prefix("");
        log.set_capture(nullptr);
        reports.push_back(rep);
    }
    // 回線を切る前に完了報告メールを送る
    if (!dry_run && !reports.empty()) send_report(cfg, reports, worst, log);
    net.close();
    return worst;
}

std::string usage_text() {
    return std::string("SmbNinja ") + SMBNINJA_VERSION + tr("app.005", " - SMB差分コピーツール\r\n\r\n使い方:\r\n  SmbNinja.exe                      設定画面を開く\r\n  SmbNinja.exe /run [ジョブ名 ...]    同期を1回実行（省略時は有効な全ジョブ）\r\n  SmbNinja.exe /dryrun [ジョブ名 ...] 書き込まずに、コピー・退避の予定だけをログに出す\r\n  SmbNinja.exe /test ジョブ名         接続テスト\r\n  SmbNinja.exe /list                 ジョブ一覧\r\n  SmbNinja.exe /encrypt-passwords    設定ファイル中の平文パスワードを暗号化\r\n  SmbNinja.exe /testmail             完了報告メールをテスト送信\r\n  SmbNinja.exe /install              Windowsサービスとして登録・開始（管理者）\r\n  SmbNinja.exe /uninstall            Windowsサービスを停止・削除（管理者）\r\n\r\nオプション:\r\n  /config パス    設定ファイルを指定（既定: EXEと同じフォルダの SmbNinja.ini）\r\n\r\n終了コード: 0=成功 1=一部エラー 2=失敗\r\n");
}

void init_language(const std::string& cfgpath) {
    Config c;
    std::string e;
    load_config(cfgpath, c, e);
    i18n_load(c.language);
}

int cli_main(const std::vector<std::string>& args, bool& handled) {
    handled = false;
    std::string cfgpath = default_config_path();
    std::string cmd;
    std::vector<std::string> rest;
    for (size_t i = 0; i < args.size(); i++) {
        std::string a = args[i];
        std::string la = a;
        for (auto& c : la) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (!la.empty() && la[0] == '-') la[0] = '/';
        if (la == "/config" && i + 1 < args.size()) { cfgpath = args[++i]; continue; }
        if (cmd.empty() && !la.empty() && la[0] == '/') cmd = la;
        else rest.push_back(a);
    }
    init_language(cfgpath);
    if (cmd != "/run" && cmd != "/dryrun" && cmd != "/test" && cmd != "/list" && cmd != "/encrypt-passwords" && cmd != "/testmail" &&
        cmd != "/help" && cmd != "/?") return 0;
    handled = true;
    if (cmd == "/help" || cmd == "/?") { console_write(usage_text()); return 0; }

    if (cmd == "/encrypt-passwords") {
        std::string err;
        int n = encrypt_plain_passwords(cfgpath, err);
        if (n < 0) { console_write(tr("app.006", "エラー: ") + err + "\r\n"); return 2; }
        console_write(fmt(tr("app.007", "%d 件のパスワードを暗号化しました\r\n").c_str(), n));
        return 0;
    }

    Config cfg;
    std::string err;
    if (!load_config(cfgpath, cfg, err)) { console_write(tr("app.006", "エラー: ") + err + "\r\n"); return 2; }
    if (cmd == "/list") {
        for (auto& j : cfg.jobs)
            console_write(fmt(tr("app.008", "%s %s  \\\\%s\\%s\\%s → %s\r\n").c_str(), (j.enabled ? tr("app.009", "[有効]") : tr("app.010", "[無効]")).c_str(), j.name.c_str(),
                              j.server.c_str(), j.share.c_str(), j.remote_path.c_str(), j.local_path.c_str()));
        if (cfg.jobs.empty()) console_write(tr("app.011", "ジョブがありません（") + cfgpath + tr("app.012", "）\r\n"));
        return 0;
    }
    if (cmd == "/test") {
        int worst = 0;
        if (rest.empty()) { console_write(tr("app.013", "ジョブ名を指定してください\r\n")); return 2; }
        Logger tlog;
        tlog.set_console(true);
        NetSession net(cfg, tlog, nullptr);
        for (auto& n : rest) {
            const Job* jp = nullptr;
            for (auto& j : cfg.jobs) if (j.name == n) jp = &j;
            if (!jp) { console_write(tr("app.001", "ジョブ「") + n + tr("app.014", "」がありません\r\n")); worst = 2; continue; }
            std::string rep;
            bool ok = test_job(*jp, rep);
            console_write("[" + n + "] " + (ok ? "OK\r\n" : "NG\r\n") + rep + "\r\n");
            if (!ok) worst = 2;
        }
        return worst;
    }
    if (cmd == "/testmail") {
        Logger tlog;
        tlog.set_console(true);
        NetSession net(cfg, tlog, nullptr);
        std::string err;
        bool ok = smtp_send(cfg, "[SmbNinja] " + tr("mail.011", "テストメール"), tr("mail.012", "SmbNinja からのテストメールです。") + "\n" + computer_name() + "\n", err);
        console_write(ok ? tr("mail.013", "テストメールを送信しました\r\n") : tr("mail.014", "送信できませんでした: ") + err + "\r\n");
        return ok ? 0 : 2;
    }
    Logger log;
    log.set_dir(fs_join(fs_parent(cfgpath).empty() ? exe_dir() : fs_parent(cfgpath), "logs"), cfg.log_days);
    log.set_console(true);
    return run_jobs(cfg, rest, cmd == "/dryrun", log, nullptr,
                    [&log](const std::string& job, const SyncStats& s, double sec, bool final) {
                        log.console_progress("[" + job + "] " + format_progress(s, sec), final);
                    });
}

} // namespace sn
