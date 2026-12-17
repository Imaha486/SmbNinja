// SmbNinja - Windowsサービス（ログオフ中も常駐して定期実行）
#if defined(_WIN32)
#include "app.h"
#include "netctl.h"
#include "fsio.h"
#include "util.h"
#include "winapp.h"
#include "i18n.h"

#include <shellapi.h>
#include <cstdlib>
#include <map>
#include <set>

namespace sn {

static const wchar_t* kServiceName = L"SmbNinja";
static std::wstring display_name() { return trw("svc.001", "SmbNinja（SMB差分コピー）"); }

static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static SERVICE_STATUS g_ss = {};
static HANDLE g_stop = nullptr;
static std::atomic<bool> g_cancel(false);

static void report(DWORD state, DWORD wait_hint = 0) {
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = state;
    g_ss.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    g_ss.dwWin32ExitCode = NO_ERROR;
    g_ss.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) g_ss.dwCheckPoint++;
    else g_ss.dwCheckPoint = 0;
    SetServiceStatus(g_ssh, &g_ss);
}

static DWORD WINAPI handler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING, 60000);
        g_cancel = true;
        SetEvent(g_stop);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

struct JobState {
    uint64_t next_due = 0; // 間隔実行の次回時刻（FILETIME）
    int day = -1;          // 実行時刻管理用の日付（YYYYMMDD）
    std::set<int> done;    // 今日すでに処理した実行時刻（分）
};

static int today_key(uint64_t ft) { return atoi(format_local_time(ft, "YMD").c_str()); }
static int minute_of_day(uint64_t ft) {
    std::string s = format_local_time(ft, "hm");
    return atoi(s.substr(0, 2).c_str()) * 60 + atoi(s.substr(2, 2).c_str());
}

static void scheduler_loop() {
    std::string cfgpath = default_config_path();
    Logger log;
    Config cfg;
    std::string err;
    load_config(cfgpath, cfg, err);
    i18n_load(cfg.language);
    log.set_dir(fs_join(exe_dir(), "logs"), cfg.log_days);
    log.info(std::string(tr("svc.002", "サービス開始（SmbNinja ")) + SMBNINJA_VERSION + tr("svc.003", "）設定: ") + cfgpath);
    if (!err.empty()) log.error(err);
    uint64_t cfg_mtime = fs_mtime(cfgpath);
    // ネットワーク制御を使う場合は、まず無効の状態にそろえる（前回の異常終了などで有効のまま残っていても隠れるように）
    if (cfg.net_control && !trim(cfg.net_adapter).empty()) {
        bool en = false;
        std::string e;
        if (netctl_is_enabled(cfg.net_adapter, en, e) && en) {
            if (netctl_set_enabled(cfg.net_adapter, false, e)) log.info(tr("net2.007", "ネットワークアダプタを無効にしました: ") + cfg.net_adapter_name);
            else log.error(tr("net2.008", "ネットワークアダプタを無効にできませんでした: ") + e);
        }
    }
    std::map<std::string, JobState> states;
    const uint64_t kMinute = 600000000ULL;

    for (;;) {
        if (WaitForSingleObject(g_stop, 15000) == WAIT_OBJECT_0) break;
        uint64_t mt = fs_mtime(cfgpath);
        if (mt != cfg_mtime) {
            Sleep(500); // 保存途中を避ける
            Config nc;
            std::string e;
            if (load_config(cfgpath, nc, e)) {
                cfg = nc;
                i18n_load(cfg.language);
                log.set_dir(fs_join(exe_dir(), "logs"), cfg.log_days);
                log.info(tr("svc.004", "設定ファイルの変更を検出し、再読み込みしました"));
                // 間隔が変わったジョブは次回時刻を計算し直す
                for (auto& kv : states) kv.second.next_due = 0;
            } else {
                log.error(tr("svc.005", "設定ファイルの再読み込みに失敗: ") + e);
            }
            cfg_mtime = mt;
        }
        for (auto& j : cfg.jobs) {
            if (WaitForSingleObject(g_stop, 0) == WAIT_OBJECT_0) break;
            if (!j.enabled) continue;
            uint64_t now = filetime_now();
            bool fresh = !states.count(j.name);
            JobState& s = states[j.name];
            bool due = false;
            if (j.interval_minutes > 0) {
                if (s.next_due == 0) s.next_due = now + kMinute; // 起動直後は1分待つ（ネットワーク準備待ち）
                if (now >= s.next_due) due = true;
            }
            if (!j.run_at.empty()) {
                int day = today_key(now), mod = minute_of_day(now);
                if (s.day != day) {
                    s.day = day;
                    s.done.clear();
                    if (fresh) for (int t : j.run_at) if (t < mod) s.done.insert(t); // 起動前の時刻はさかのぼらない
                }
                for (int t : j.run_at) {
                    if (t <= mod && !s.done.count(t)) { s.done.insert(t); due = true; }
                }
            }
            if (!due) continue;
            g_cancel = false;
            run_jobs(cfg, {j.name}, false, log, &g_cancel);
            if (j.interval_minutes > 0) s.next_due = filetime_now() + (uint64_t)j.interval_minutes * kMinute;
            // 実行中に過ぎた時刻は済み扱い
            if (!j.run_at.empty()) {
                uint64_t n2 = filetime_now();
                if (today_key(n2) == s.day) for (int t : j.run_at) if (t <= minute_of_day(n2)) s.done.insert(t);
            }
        }
    }
    log.info(tr("svc.006", "サービス停止"));
}

static void WINAPI service_main(DWORD, LPWSTR*) {
    g_ssh = RegisterServiceCtrlHandlerExW(kServiceName, handler, nullptr);
    if (!g_ssh) return;
    report(SERVICE_START_PENDING, 10000);
    g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    report(SERVICE_RUNNING);
    scheduler_loop();
    report(SERVICE_STOPPED);
}

int service_entry() {
    SERVICE_TABLE_ENTRYW table[] = {{(LPWSTR)kServiceName, service_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        MessageBoxW(nullptr, trw("svc.007", "/service はWindowsサービスとして起動されたときに使う引数です。\n常駐させるには /install で登録してください。").c_str(),
                    L"SmbNinja", MB_ICONINFORMATION);
        return 2;
    }
    return 0;
}

bool is_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION e = {};
    DWORD n = 0;
    bool r = GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated;
    CloseHandle(tok);
    return r;
}

int run_elevated_self(const std::wstring& args, HWND owner) {
    wchar_t exe[32768];
    GetModuleFileNameW(nullptr, exe, 32768);
    SHELLEXECUTEINFOW sei = {sizeof sei};
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = owner;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = args.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) return -1;
    if (!sei.hProcess) return -1;
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    return (int)code;
}

static std::string win_err(DWORD e) {
    wchar_t* buf = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0,
                   (LPWSTR)&buf, 0, nullptr);
    std::string s = buf ? trim(U(buf)) : "";
    if (buf) LocalFree(buf);
    return fmt(tr("svc.008", "%s (エラー %lu)").c_str(), s.c_str(), (unsigned long)e);
}

int service_install(bool from_gui) {
    if (!is_elevated()) {
        if (from_gui) return 5;
        console_write(tr("svc.009", "管理者権限で再実行します…\r\n"));
        int r = run_elevated_self(L"/install", nullptr);
        console_write(r == 0 ? tr("svc.010", "サービスを登録・開始しました。\r\n") : fmt(tr("svc.011", "失敗しました（コード %d）\r\n").c_str(), r));
        return r == 0 ? 0 : 2;
    }
    wchar_t exe[32768];
    GetModuleFileNameW(nullptr, exe, 32768);
    std::wstring bin = L"\"" + std::wstring(exe) + L"\" /service";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { console_write(tr("svc.012", "サービス管理に接続できません: ") + win_err(GetLastError()) + "\r\n"); return 3; }
    std::wstring dname = display_name();
    SC_HANDLE svc = CreateServiceW(scm, kServiceName, dname.c_str(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(), nullptr, nullptr, nullptr,
                                   nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
        if (svc) ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, bin.c_str(), nullptr,
                                      nullptr, nullptr, nullptr, nullptr, dname.c_str());
    }
    if (!svc) {
        console_write(tr("svc.013", "サービスを登録できません: ") + win_err(GetLastError()) + "\r\n");
        CloseServiceHandle(scm);
        return 4;
    }
    std::wstring desc_text = trw("svc.014", "SMB共有（NAS等）から指定フォルダへ差分コピーを行います。設定は SmbNinja.ini（EXEと同じフォルダ）。");
    SERVICE_DESCRIPTIONW desc = {(LPWSTR)desc_text.c_str()};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    SERVICE_DELAYED_AUTO_START_INFO delayed = {TRUE}; // ネットワーク準備後に起動
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed);
    SC_ACTION actions[3] = {{SC_ACTION_RESTART, 60000}, {SC_ACTION_RESTART, 60000}, {SC_ACTION_NONE, 0}};
    SERVICE_FAILURE_ACTIONSW fa = {86400, nullptr, nullptr, 3, actions};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    SERVICE_STATUS st;
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 120 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; i++) Sleep(500);
    }
    int rc = 0;
    if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        console_write(tr("svc.015", "サービスを開始できません: ") + win_err(GetLastError()) + "\r\n");
        rc = 6;
    } else {
        console_write(tr("svc.016", "サービス「SmbNinja」を登録して開始しました。\r\n"));
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

int service_uninstall(bool from_gui) {
    if (!is_elevated()) {
        if (from_gui) return 5;
        console_write(tr("svc.009", "管理者権限で再実行します…\r\n"));
        int r = run_elevated_self(L"/uninstall", nullptr);
        console_write(r == 0 ? tr("svc.017", "サービスを削除しました。\r\n") : fmt(tr("svc.011", "失敗しました（コード %d）\r\n").c_str(), r));
        return r == 0 ? 0 : 2;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return 3;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        CloseServiceHandle(scm);
        console_write(tr("svc.018", "サービスは登録されていません。\r\n"));
        return 0;
    }
    SERVICE_STATUS st;
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 120 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; i++) Sleep(500);
    }
    int rc = DeleteService(svc) ? 0 : 4;
    console_write(rc == 0 ? tr("svc.019", "サービスを停止・削除しました。\r\n") : tr("svc.020", "サービスを削除できません: ") + win_err(GetLastError()) + "\r\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

std::wstring service_state_text() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return trw("svc.021", "不明").c_str();
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!svc) { CloseServiceHandle(scm); return trw("svc.022", "未登録").c_str(); }
    std::wstring r = trw("svc.021", "不明").c_str();
    SERVICE_STATUS st;
    if (QueryServiceStatus(svc, &st)) {
        switch (st.dwCurrentState) {
        case SERVICE_RUNNING: r = trw("svc.023", "実行中（常駐しています）").c_str(); break;
        case SERVICE_STOPPED: r = trw("svc.024", "停止中").c_str(); break;
        case SERVICE_START_PENDING: r = trw("svc.025", "開始処理中").c_str(); break;
        case SERVICE_STOP_PENDING: r = trw("svc.026", "停止処理中").c_str(); break;
        default: r = trw("svc.027", "その他").c_str();
        }
    }
    // 登録済みEXEのパスが今のEXEと違う場合は注意を出す
    BYTE buf[8192];
    DWORD need = 0;
    if (QueryServiceConfigW(svc, (LPQUERY_SERVICE_CONFIGW)buf, sizeof buf, &need)) {
        std::wstring bin = ((LPQUERY_SERVICE_CONFIGW)buf)->lpBinaryPathName;
        wchar_t exe[32768];
        GetModuleFileNameW(nullptr, exe, 32768);
        if (bin.find(exe) == std::wstring::npos) r += trw("svc.028", "／別の場所のEXEが登録されています").c_str();
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return r;
}

} // namespace sn
#endif
