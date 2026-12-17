// SmbNinja - 設定画面（Win32 ネイティブ）
#if defined(_WIN32)
#include "app.h"
#include "netctl.h"
#include "smtp.h"
#include "fsio.h"
#include "util.h"
#include "winapp.h"

#include <commctrl.h>
#include <shellapi.h>
#include <cstdlib>
#include <shobjidl.h>
#include <atomic>
#include <thread>

#include "resource.h"
#include "i18n.h"

namespace sn {
namespace {

enum {
    IDC_JOBLIST = 1001, IDC_NEW, IDC_DUP, IDC_DEL,
    IDC_NAME, IDC_ENABLED, IDC_SERVER, IDC_PORT, IDC_SHARE, IDC_REMOTE, IDC_USER, IDC_PASS, IDC_LOCAL, IDC_BROWSE,
    IDC_MOVEDEL, IDC_DELFOLDER, IDC_KEEPDAYS, IDC_INTERVAL, IDC_RUNAT, IDC_REQENC, IDC_UNC, IDC_STYLE_UNC, IDC_STYLE_SPLIT, IDC_GENS,
    IDC_EXCLUDE,
    IDC_SAVE, IDC_TEST, IDC_RUN, IDC_DRYRUN, IDC_STOP,
    IDC_SVCSTATE, IDC_SVCINSTALL, IDC_SVCREMOVE, IDC_TASKCMD, IDC_LOGDIR,
    IDC_LOG, IDC_PASSHINT, IDC_STATUS, IDC_LANG, IDC_SETTINGS
};
// 位置を動かすラベル
enum {
    IDL_NAME = 2001, IDL_STYLE, IDL_UNC, IDL_UNCHINT, IDL_SERVER, IDL_PORT, IDL_SHARE, IDL_REMOTE, IDL_USER, IDL_USERHINT,
    IDL_PASS, IDL_LOCAL, IDL_DELFOLDER, IDL_KEEPDAYS, IDL_INTERVAL, IDL_RUNAT, IDL_RUNATHINT, IDL_EXCLUDE, IDL_GENS, IDL_GENSHINT
};
const UINT WM_APP_LOG = WM_APP + 1;
const UINT WM_APP_DONE = WM_APP + 2;
const UINT WM_APP_TESTDONE = WM_APP + 3;
const UINT WM_APP_PROGRESS = WM_APP + 4;

struct Gui {
    HINSTANCE inst = nullptr;
    HWND wnd = nullptr;
    HFONT font = nullptr;
    int dpi = 96;
    Config cfg;
    std::string cfgpath;
    int cur = -1;
    bool dirty = false;
    bool loading = false;
    std::atomic<bool> busy{false};
    std::atomic<bool> cancel{false};
    std::thread worker;
    HWND logbox = nullptr;
    HWND groupsvc = nullptr;
    std::wstring last_progress;
    std::vector<std::string> lang_codes;
    bool unc_mode = true; // 接続先の書き方（true=UNC表記）
};
Gui g;

int S(int v) { return MulDiv(v, g.dpi, 96); }
HWND ctl(int id) { return GetDlgItem(g.wnd, id); }

std::wstring get_text(int id) {
    HWND h = ctl(id);
    int n = GetWindowTextLengthW(h);
    std::wstring s(n + 1, L'\0');
    GetWindowTextW(h, &s[0], n + 1);
    s.resize(n);
    return s;
}
void set_text(int id, const std::wstring& s) { SetWindowTextW(ctl(id), s.c_str()); }
bool get_check(int id) { return SendMessageW(ctl(id), BM_GETCHECK, 0, 0) == BST_CHECKED; }
void set_check(int id, bool v) { SendMessageW(ctl(id), BM_SETCHECK, v ? BST_CHECKED : BST_UNCHECKED, 0); }
bool is_check_ctl(int id) {
    return id == IDC_ENABLED || id == IDC_MOVEDEL || id == IDC_REQENC || id == IDC_STYLE_UNC || id == IDC_STYLE_SPLIT;
}

HWND mk(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id, DWORD ex = 0) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h), g.wnd,
                             (HMENU)(INT_PTR)id, g.inst, nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
    return c;
}
HWND label(const wchar_t* t, int x, int y, int w, int id = -1) { return mk(L"STATIC", t, SS_LEFT, x, y + 3, w, 18, id); }
HWND edit(int id, int x, int y, int w, DWORD extra = 0) {
    return mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL | extra, x, y, w, 23, id, WS_EX_CLIENTEDGE);
}
HWND button(const wchar_t* t, int id, int x, int y, int w, DWORD extra = 0) {
    return mk(L"BUTTON", t, WS_TABSTOP | BS_PUSHBUTTON | extra, x, y, w, 26, id);
}
HWND check(const wchar_t* t, int id, int x, int y, int w) {
    return mk(L"BUTTON", t, WS_TABSTOP | BS_AUTOCHECKBOX, x, y, w, 22, id);
}

void append_log(const std::wstring& line) {
    int len = GetWindowTextLengthW(g.logbox);
    if (len > 400000) {
        SendMessageW(g.logbox, EM_SETSEL, 0, 200000);
        SendMessageW(g.logbox, EM_REPLACESEL, FALSE, (LPARAM)L"");
        len = GetWindowTextLengthW(g.logbox);
    }
    SendMessageW(g.logbox, EM_SETSEL, len, len);
    SendMessageW(g.logbox, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
    SendMessageW(g.logbox, EM_SCROLLCARET, 0, 0);
}

void status(const std::wstring& s) { set_text(IDC_STATUS, s); }

void refresh_list() {
    HWND lb = ctl(IDC_JOBLIST);
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (auto& j : g.cfg.jobs) {
        std::wstring s = (j.enabled ? L"" : trw("gui.001", "（無効）").c_str()) + W(j.name);
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)s.c_str());
    }
    if (g.cur >= 0) SendMessageW(lb, LB_SETCURSEL, g.cur, 0);
}

void enable_form(bool on) {
    for (int id = IDC_NAME; id <= IDC_EXCLUDE; id++) EnableWindow(ctl(id), on);
    EnableWindow(ctl(IDC_DUP), on);
    EnableWindow(ctl(IDC_DEL), on);
}

void update_buttons() {
    bool b = g.busy.load();
    bool has = g.cur >= 0;
    EnableWindow(ctl(IDC_TEST), !b && has);
    EnableWindow(ctl(IDC_RUN), !b && has);
    EnableWindow(ctl(IDC_DRYRUN), !b && has);
    EnableWindow(ctl(IDC_STOP), b);
    bool gens = _wtoi(get_text(IDC_GENS).c_str()) > 0;
    EnableWindow(ctl(IDC_MOVEDEL), has && !gens);
    bool md = get_check(IDC_MOVEDEL) && has && !gens;
    EnableWindow(ctl(IDC_DELFOLDER), md);
    EnableWindow(ctl(IDC_KEEPDAYS), md);
}

void place(int id, int x, int y, int w, int h) {
    SetWindowPos(ctl(id), nullptr, S(x), S(y), S(w), S(h), SWP_NOZORDER | SWP_NOACTIVATE);
}
void show(int id, bool v) { ShowWindow(ctl(id), v ? SW_SHOWNA : SW_HIDE); }

// 右側のジョブ設定欄を、接続先の書き方（UNC表記／個別入力）に合わせて並べ直す
void layout_form() {
    const int lx = 228, fx = 360, fw = 430;
    int y = 8;
    auto lab = [&](int id, int x, int w) { place(id, x, y + 3, w, 18); };
    lab(IDL_NAME, lx, 130); place(IDC_NAME, fx, y, 280, 23); place(IDC_ENABLED, fx + 295, y, 120, 22); y += 30;
    lab(IDL_STYLE, lx, 130);
    place(IDC_STYLE_UNC, fx, y, 210, 22); place(IDC_STYLE_SPLIT, fx + 220, y, 150, 22); y += 30;
    bool u = g.unc_mode;
    for (int id : {(int)IDL_UNC, (int)IDC_UNC, (int)IDL_UNCHINT}) show(id, u);
    for (int id : {(int)IDL_SERVER, (int)IDC_SERVER, (int)IDL_SHARE, (int)IDC_SHARE, (int)IDL_REMOTE, (int)IDC_REMOTE}) show(id, !u);
    if (u) {
        lab(IDL_UNC, lx, 130); place(IDC_UNC, fx, y, 280, 23);
        lab(IDL_PORT, fx + 295, 50); place(IDC_PORT, fx + 345, y, 85, 23); y += 26;
        place(IDL_UNCHINT, fx, y, fw, 18); y += 24;
    } else {
        lab(IDL_SERVER, lx, 130); place(IDC_SERVER, fx, y, 280, 23);
        lab(IDL_PORT, fx + 295, 50); place(IDC_PORT, fx + 345, y, 85, 23); y += 30;
        lab(IDL_SHARE, lx, 130); place(IDC_SHARE, fx, y, fw, 23); y += 30;
        lab(IDL_REMOTE, lx, 130); place(IDC_REMOTE, fx, y, fw, 23); y += 30;
    }
    lab(IDL_USER, lx, 130); place(IDC_USER, fx, y, 280, 23); lab(IDL_USERHINT, fx + 290, 150); y += 30;
    lab(IDL_PASS, lx, 130); place(IDC_PASS, fx, y, 280, 23); lab(IDC_PASSHINT, fx + 290, 230); y += 30;
    lab(IDL_LOCAL, lx, 130); place(IDC_LOCAL, fx, y, fw - 80, 23); place(IDC_BROWSE, fx + fw - 72, y - 1, 72, 26); y += 32;
    place(IDC_MOVEDEL, lx, y, 250, 22);
    lab(IDL_DELFOLDER, fx + 130, 100); place(IDC_DELFOLDER, fx + 230, y, 100, 23);
    lab(IDL_KEEPDAYS, fx + 340, 60); place(IDC_KEEPDAYS, fx + 400, y, 50, 23); y += 30;
    lab(IDL_INTERVAL, lx, 140); place(IDC_INTERVAL, fx + 10, y, 60, 23);
    lab(IDL_RUNAT, fx + 90, 110); place(IDC_RUNAT, fx + 200, y, 160, 23); lab(IDL_RUNATHINT, fx + 365, 110); y += 30;
    place(IDC_REQENC, lx, y, 300, 22);
    lab(IDL_GENS, fx + 180, 110); place(IDC_GENS, fx + 290, y, 50, 23); lab(IDL_GENSHINT, fx + 345, 100); y += 30;
    lab(IDL_EXCLUDE, lx, 130); place(IDC_EXCLUDE, fx, y, fw, 23);
    InvalidateRect(g.wnd, nullptr, TRUE);
}

// UNC表記として不完全な入力（共有名なし等）でも、分かる部分だけ取り出す
void parse_unc_loose(const std::string& text, std::string& sv, std::string& sh, std::string& rp) {
    sv.clear(); sh.clear(); rp.clear();
    if (parse_unc(text, sv, sh, rp)) return;
    std::string t = trim(text);
    for (auto& c : t) if (c == '/') c = '\\';
    while (!t.empty() && t[0] == '\\') t.erase(0, 1);
    while (!t.empty() && t.back() == '\\') t.pop_back();
    sv = t;
}

std::wstring unc_from_fields() {
    std::string sv = trim(U(get_text(IDC_SERVER))), sh = trim(U(get_text(IDC_SHARE))), rp = trim(U(get_text(IDC_REMOTE)));
    while (!sh.empty() && (sh[0] == '\\' || sh[0] == '/')) sh.erase(0, 1);
    if (sv.empty() && sh.empty() && rp.empty()) return L"";
    return W(build_unc(sv, sh, rp));
}

// 書き方を切り替える。convert=true なら今の入力内容をもう一方の書式へ変換する
void set_style(bool unc, bool convert) {
    bool was_loading = g.loading;
    g.loading = true;
    if (convert && unc != g.unc_mode) {
        if (unc) {
            set_text(IDC_UNC, unc_from_fields());
        } else {
            std::string sv, sh, rp;
            parse_unc_loose(U(get_text(IDC_UNC)), sv, sh, rp);
            set_text(IDC_SERVER, W(sv));
            set_text(IDC_SHARE, W(sh));
            set_text(IDC_REMOTE, W(rp));
        }
    }
    g.unc_mode = unc;
    set_check(IDC_STYLE_UNC, unc);
    set_check(IDC_STYLE_SPLIT, !unc);
    g.loading = was_loading;
    layout_form();
}

void load_form() {
    g.loading = true;
    if (g.cur < 0 || g.cur >= (int)g.cfg.jobs.size()) {
        for (int id = IDC_NAME; id <= IDC_EXCLUDE; id++) {
            if (id == IDC_BROWSE) continue;
            if (is_check_ctl(id)) set_check(id, false);
            else set_text(id, L"");
        }
        enable_form(false);
        set_text(IDC_PASSHINT, L"");
        g.loading = false;
        update_buttons();
        return;
    }
    enable_form(true);
    const Job& j = g.cfg.jobs[g.cur];
    set_text(IDC_NAME, W(j.name));
    set_check(IDC_ENABLED, j.enabled);
    set_text(IDC_SERVER, W(j.server));
    set_text(IDC_PORT, std::to_wstring(j.port));
    set_text(IDC_SHARE, W(j.share));
    set_text(IDC_REMOTE, W(j.remote_path));
    set_text(IDC_UNC, j.server.empty() && j.share.empty() ? L"" : W(build_unc(j.server, j.share, j.remote_path)));
    g.unc_mode = !j.unc_style; // set_style で確実に切り替わるように
    set_style(j.unc_style, false);
    set_text(IDC_USER, W(j.domain.empty() ? j.user : j.domain + "\\" + j.user));
    set_text(IDC_PASS, L"");
    set_text(IDC_PASSHINT, !j.load_error.empty() ? trw("gui.002", "復号できません。入れ直してください").c_str()
                           : (j.password.empty() ? trw("gui.003", "未設定").c_str() : trw("gui.004", "保存済み（変更するときだけ入力）").c_str()));
    set_text(IDC_LOCAL, W(j.local_path));
    set_check(IDC_MOVEDEL, j.move_deleted);
    set_text(IDC_DELFOLDER, W(j.deleted_folder));
    set_text(IDC_KEEPDAYS, std::to_wstring(j.deleted_keep_days));
    set_text(IDC_INTERVAL, std::to_wstring(j.interval_minutes));
    set_text(IDC_RUNAT, W(run_at_to_string(j.run_at)));
    set_check(IDC_REQENC, j.require_encryption);
    set_text(IDC_GENS, std::to_wstring(j.generations));
    std::string ex;
    for (auto& e : j.excludes) { if (!ex.empty()) ex += ";"; ex += e; }
    set_text(IDC_EXCLUDE, W(ex));
    g.loading = false;
    update_buttons();
}

// 画面の内容を g.cfg.jobs[g.cur] に反映（ファイルにはまだ書かない）
bool commit_form(std::wstring* problem = nullptr) {
    if (g.cur < 0 || g.cur >= (int)g.cfg.jobs.size()) return true;
    Job& j = g.cfg.jobs[g.cur];
    j.name = trim(U(get_text(IDC_NAME)));
    j.enabled = get_check(IDC_ENABLED);
    j.server = trim(U(get_text(IDC_SERVER)));
    j.port = _wtoi(get_text(IDC_PORT).c_str());
    if (j.port <= 0) j.port = 445;
    j.share = trim(U(get_text(IDC_SHARE)));
    while (!j.share.empty() && (j.share[0] == '\\' || j.share[0] == '/')) j.share.erase(0, 1);
    j.remote_path = normalize_remote_path(trim(U(get_text(IDC_REMOTE))));
    j.user = trim(U(get_text(IDC_USER)));
    j.domain.clear();
    std::wstring pw = get_text(IDC_PASS);
    if (!pw.empty()) {
        j.password = U(pw);
        j.password_stored.clear();
        j.load_error.clear();
    }
    j.local_path = trim(U(get_text(IDC_LOCAL)));
    j.move_deleted = get_check(IDC_MOVEDEL);
    j.deleted_folder = trim(U(get_text(IDC_DELFOLDER)));
    if (j.deleted_folder.empty()) j.deleted_folder = "_deleted";
    j.deleted_keep_days = _wtoi(get_text(IDC_KEEPDAYS).c_str());
    j.interval_minutes = _wtoi(get_text(IDC_INTERVAL).c_str());
    std::vector<int> ra;
    if (!parse_run_at(U(get_text(IDC_RUNAT)), ra)) {
        if (problem) *problem = trw("gui.005", "毎日の実行時刻の書き方が不正です（例: 02:00,12:30）").c_str();
        return false;
    }
    j.run_at = ra;
    j.require_encryption = get_check(IDC_REQENC);
    j.generations = _wtoi(get_text(IDC_GENS).c_str());
    if (j.generations < 0) j.generations = 0;
    j.excludes.clear();
    for (auto& p : split(U(get_text(IDC_EXCLUDE)), ';')) if (!trim(p).empty()) j.excludes.push_back(trim(p));
    j.unc_style = g.unc_mode;
    if (g.unc_mode) {
        // UNC表記 → サーバー・共有名・フォルダに分解して保持
        std::string t = U(get_text(IDC_UNC));
        std::string sv, sh, rp;
        bool ok = trim(t).empty() || parse_unc(t, sv, sh, rp);
        if (!ok) parse_unc_loose(t, sv, sh, rp);
        j.server = sv;
        j.share = sh;
        j.remote_path = rp;
        if (!ok) {
            if (problem) *problem = trw("gui.006", "UNCパスは \\\\サーバー\\共有名 または \\\\サーバー\\共有名\\フォルダ の形式で入力してください").c_str();
            return false;
        }
    }
    return true;
}

bool save_all() {
    std::wstring prob;
    if (!commit_form(&prob)) { MessageBoxW(g.wnd, prob.c_str(), L"SmbNinja", MB_ICONWARNING); return false; }
    for (size_t i = 0; i < g.cfg.jobs.size(); i++) {
        std::string err;
        if (!validate_job(g.cfg.jobs[i], err)) {
            g.cur = (int)i;
            refresh_list();
            load_form();
            MessageBoxW(g.wnd, (trw("app.001", "ジョブ「").c_str() + W(g.cfg.jobs[i].name) + trw("gui.007", "」: ").c_str() + W(err)).c_str(), trw("gui.008", "保存できません").c_str(), MB_ICONWARNING);
            return false;
        }
        for (size_t k = 0; k < i; k++) {
            if (g.cfg.jobs[k].name == g.cfg.jobs[i].name) {
                MessageBoxW(g.wnd, (trw("gui.009", "ジョブ名「").c_str() + W(g.cfg.jobs[i].name) + trw("gui.010", "」が重複しています").c_str()).c_str(), trw("gui.008", "保存できません").c_str(), MB_ICONWARNING);
                return false;
            }
        }
    }
    std::string err;
    if (!save_config(g.cfgpath, g.cfg, err)) {
        MessageBoxW(g.wnd, (trw("gui.011", "設定ファイルを保存できません。\n").c_str() + W(err) +
                            trw("gui.012", "\n\nEXEを Program Files など書き込みできない場所に置いていないか確認してください。").c_str()).c_str(),
                    L"SmbNinja", MB_ICONERROR);
        return false;
    }
    // 保存後は dpapi 形式で読み直す
    Config reloaded;
    if (load_config(g.cfgpath, reloaded, err)) g.cfg = reloaded;
    g.dirty = false;
    refresh_list();
    load_form();
    status(trw("gui.013", "保存しました（常駐中のサービスは自動で読み直します）").c_str());
    return true;
}

void browse_folder() {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) return;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    dlg->SetTitle(trw("gui.014", "保存先フォルダを選択").c_str());
    if (SUCCEEDED(dlg->Show(g.wnd))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->GetResult(&item))) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                // SmbNinja.exe のあるフォルダの中を選んだら .\ 形式にする（USBメモリ等で持ち運べるように）
                std::string sel = U(path), base = exe_dir();
                if (!base.empty() && base.back() != '\\') base += '\\';
                if (sel.size() >= base.size() && fold_case(sel.substr(0, base.size())) == fold_case(base))
                    sel = ".\\" + sel.substr(base.size());
                else if (fold_case(sel + "\\") == fold_case(base))
                    sel = ".";
                set_text(IDC_LOCAL, W(sel));
                CoTaskMemFree(path);
            }
            item->Release();
        }
    }
    dlg->Release();
}

void post_log(const std::string& line) {
    std::wstring* p = new std::wstring(W(line));
    if (!PostMessageW(g.wnd, WM_APP_LOG, 0, (LPARAM)p)) delete p;
}

void start_run(bool dry) {
    std::wstring prob;
    if (!commit_form(&prob)) { MessageBoxW(g.wnd, prob.c_str(), L"SmbNinja", MB_ICONWARNING); return; }
    if (g.busy) return;
    if (g.worker.joinable()) g.worker.join();
    Config one = g.cfg; // 全体設定（ネットワーク制御・メール）を含める
    one.jobs.assign(1, g.cfg.jobs[g.cur]);
    Job job = one.jobs[0];
    int log_days = g.cfg.log_days;
    g.busy = true;
    g.cancel = false;
    update_buttons();
    g.last_progress.clear();
    status(dry ? trw("gui.015", "ドライラン実行中…").c_str() : trw("gui.016", "同期実行中…").c_str());
    g.worker = std::thread([one, job, dry, log_days]() {
        Logger log;
        log.set_dir(fs_join(exe_dir(), "logs"), log_days);
        log.set_sink(post_log);
        int r = run_jobs(one, {job.name}, dry, log, &g.cancel,
                         [](const std::string&, const SyncStats& s, double sec, bool) {
                             std::wstring* p = new std::wstring(W(format_progress(s, sec)));
                             if (!PostMessageW(g.wnd, WM_APP_PROGRESS, 0, (LPARAM)p)) delete p;
                         });
        PostMessageW(g.wnd, WM_APP_DONE, (WPARAM)r, 0);
    });
}

void start_test() {
    std::wstring prob;
    if (!commit_form(&prob)) { MessageBoxW(g.wnd, prob.c_str(), L"SmbNinja", MB_ICONWARNING); return; }
    if (g.busy) return;
    if (g.worker.joinable()) g.worker.join();
    Job job = g.cfg.jobs[g.cur];
    Config cfg = g.cfg;
    g.busy = true;
    update_buttons();
    status(trw("gui.017", "接続テスト中…").c_str());
    g.worker = std::thread([job, cfg]() {
        std::string rep;
        std::vector<std::string> lines;
        Logger nlog;
        nlog.set_capture(&lines);
        bool ok;
        {
            NetSession net(cfg, nlog, nullptr);
            ok = test_job(job, rep);
        }
        nlog.set_capture(nullptr);
        std::string pre;
        for (auto& l : lines) pre += l + "\r\n";
        rep = pre + rep;
        std::wstring* p = new std::wstring(W(rep));
        PostMessageW(g.wnd, WM_APP_TESTDONE, ok ? 1 : 0, (LPARAM)p);
    });
}

// ---------------------------------------------------------------- 全体設定（ネットワーク制御・完了報告メール）
namespace {
enum {
    IDS_NETCTL = 3001, IDS_ADAPTER, IDS_NETWAIT, IDS_MAIL, IDS_SERVER, IDS_PORT, IDS_SEC, IDS_NOCERT, IDS_USER, IDS_PASS,
    IDS_FROM, IDS_TO, IDS_SENDON, IDS_TESTMAIL, IDS_PASSHINT
};
struct SettingsDlg {
    HWND wnd = nullptr;
    bool done = false, ok = false;
    std::vector<NetAdapter> adapters;
} sd;

HWND sctl(int id) { return GetDlgItem(sd.wnd, id); }
std::wstring sget(int id) {
    int n = GetWindowTextLengthW(sctl(id));
    std::wstring s(n + 1, L'\0');
    GetWindowTextW(sctl(id), &s[0], n + 1);
    s.resize(n);
    return s;
}
HWND smk(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id, DWORD ex = 0) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h), sd.wnd,
                             (HMENU)(INT_PTR)id, g.inst, nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
    return c;
}
HWND slabel(const std::wstring& t, int x, int y, int w, int id = -1) { return smk(L"STATIC", t.c_str(), SS_LEFT, x, y + 3, w, 18, id); }
HWND sedit(int id, int x, int y, int w, DWORD extra = 0) { return smk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL | extra, x, y, w, 23, id, WS_EX_CLIENTEDGE); }

void settings_enable() {
    bool n = SendMessageW(sctl(IDS_NETCTL), BM_GETCHECK, 0, 0) == BST_CHECKED;
    EnableWindow(sctl(IDS_ADAPTER), n);
    EnableWindow(sctl(IDS_NETWAIT), n);
    bool m = SendMessageW(sctl(IDS_MAIL), BM_GETCHECK, 0, 0) == BST_CHECKED;
    for (int id = IDS_SERVER; id <= IDS_TESTMAIL; id++) EnableWindow(sctl(id), m);
}

// 画面の内容を Config に反映
void settings_to_config(Config& c) {
    c.net_control = SendMessageW(sctl(IDS_NETCTL), BM_GETCHECK, 0, 0) == BST_CHECKED;
    int a = (int)SendMessageW(sctl(IDS_ADAPTER), CB_GETCURSEL, 0, 0);
    if (a >= 0 && a < (int)sd.adapters.size()) {
        c.net_adapter = sd.adapters[a].guid;
        c.net_adapter_name = sd.adapters[a].name;
    }
    c.net_wait_sec = _wtoi(sget(IDS_NETWAIT).c_str());
    if (c.net_wait_sec <= 0) c.net_wait_sec = 60;
    c.mail_enabled = SendMessageW(sctl(IDS_MAIL), BM_GETCHECK, 0, 0) == BST_CHECKED;
    c.smtp_server = trim(U(sget(IDS_SERVER)));
    c.smtp_port = _wtoi(sget(IDS_PORT).c_str());
    c.smtp_security = (int)SendMessageW(sctl(IDS_SEC), CB_GETCURSEL, 0, 0);
    if (c.smtp_security < 0) c.smtp_security = 1;
    c.smtp_no_cert_check = SendMessageW(sctl(IDS_NOCERT), BM_GETCHECK, 0, 0) == BST_CHECKED;
    c.smtp_user = trim(U(sget(IDS_USER)));
    std::wstring pw = sget(IDS_PASS);
    if (!pw.empty()) { c.smtp_password = U(pw); c.smtp_password_stored.clear(); c.mail_load_error.clear(); }
    c.mail_from = trim(U(sget(IDS_FROM)));
    c.mail_to = trim(U(sget(IDS_TO)));
    c.mail_on = (int)SendMessageW(sctl(IDS_SENDON), CB_GETCURSEL, 0, 0) == 1 ? 1 : 0;
}

LRESULT CALLBACK settings_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if ((id == IDS_NETCTL || id == IDS_MAIL) && code == BN_CLICKED) { settings_enable(); return 0; }
        if (id == IDS_NETCTL && code == BN_CLICKED) return 0;
        if (id == IDS_SEC && code == CBN_SELCHANGE) {
            // よく使うポート番号に合わせる（ユーザーが独自の番号を入れていなければ）
            int p = _wtoi(sget(IDS_PORT).c_str());
            if (p == 0 || p == 25 || p == 587 || p == 465) {
                int s = (int)SendMessageW(sctl(IDS_SEC), CB_GETCURSEL, 0, 0);
                SetWindowTextW(sctl(IDS_PORT), s == 0 ? L"25" : s == 2 ? L"465" : L"587");
            }
            return 0;
        }
        if (id == IDS_TESTMAIL) {
            Config c = g.cfg;
            settings_to_config(c);
            SetCursor(LoadCursorW(nullptr, IDC_WAIT));
            std::string err;
            bool ok = smtp_send(c, "[SmbNinja] " + tr("mail.011", "テストメール"),
                                tr("mail.012", "SmbNinja からのテストメールです。") + "\n" + computer_name() + "\n", err);
            MessageBoxW(h, ok ? trw("mail.013", "テストメールを送信しました\r\n").c_str() : (trw("mail.014", "送信できませんでした: ") + W(err)).c_str(),
                        L"SmbNinja", ok ? MB_ICONINFORMATION : MB_ICONWARNING);
            return 0;
        }
        if (id == IDOK) {
            if (SendMessageW(sctl(IDS_NETCTL), BM_GETCHECK, 0, 0) == BST_CHECKED &&
                SendMessageW(sctl(IDS_ADAPTER), CB_GETCURSEL, 0, 0) < 0) {
                MessageBoxW(h, trw("gset.002", "制御するネットワークアダプタを選んでください").c_str(), L"SmbNinja", MB_ICONWARNING);
                return 0;
            }
            sd.ok = true;
            settings_to_config(g.cfg);
            DestroyWindow(h);
            return 0;
        }
        if (id == IDCANCEL) { DestroyWindow(h); return 0; }
        break;
    }
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: sd.done = true; return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}
} // namespace

void open_settings() {
    if (g.busy) return;
    WNDCLASSEXW wc = {sizeof wc};
    wc.lpfnWndProc = settings_proc;
    wc.hInstance = g.inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"SmbNinjaSettings";
    RegisterClassExW(&wc);
    RECT rc = {0, 0, S(600), S(500)};
    DWORD style = WS_CAPTION | WS_SYSMENU | WS_POPUP;
    AdjustWindowRect(&rc, style, FALSE);
    RECT pr;
    GetWindowRect(g.wnd, &pr);
    int w = rc.right - rc.left, hgt = rc.bottom - rc.top;
    sd = SettingsDlg();
    sd.wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, trw("gset.003", "全体設定").c_str(), style,
                             pr.left + S(40), pr.top + S(40), w, hgt, g.wnd, nullptr, g.inst, nullptr);
    const Config& c = g.cfg;
    int y = 10;
    smk(L"BUTTON", trw("gset.004", "ネットワーク制御").c_str(), BS_GROUPBOX, 10, y, 580, 132, -1);
    y += 22;
    smk(L"BUTTON", trw("gset.005", "実行中だけネットワークアダプタを有効にし、終わったら無効にする").c_str(), WS_TABSTOP | BS_AUTOCHECKBOX, 22, y, 550, 22, IDS_NETCTL);
    y += 28;
    slabel(trw("gset.006", "アダプタ"), 22, y, 110);
    HWND cb = smk(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 140, y, 440, 300, IDS_ADAPTER);
    sd.adapters = netctl_list();
    int sel = -1;
    for (size_t i = 0; i < sd.adapters.size(); i++) {
        auto& a = sd.adapters[i];
        std::wstring s = W(a.name) + L"  (" + W(a.desc) + L")  " +
                         (a.enabled ? trw("gset.007", "[有効]") : trw("gset.008", "[無効]"));
        SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)s.c_str());
        if (fold_case(a.guid) == fold_case(c.net_adapter)) sel = (int)i;
    }
    SendMessageW(cb, CB_SETCURSEL, sel, 0);
    y += 30;
    slabel(trw("gset.009", "接続待ち(秒)"), 22, y, 110);
    sedit(IDS_NETWAIT, 140, y, 60, ES_NUMBER);
    SetWindowTextW(sctl(IDS_NETWAIT), std::to_wstring(c.net_wait_sec).c_str());
    slabel(trw("gset.010", "※管理者権限（サービス等）で実行したときだけ動作します。リモート接続で操作中のPCでは使わないでください。"), 210, y - 6, 370);
    SetWindowPos(GetWindow(sctl(IDS_NETWAIT), GW_HWNDNEXT), nullptr, S(210), S(y - 4), S(370), S(36), SWP_NOZORDER);
    SendMessageW(sctl(IDS_NETCTL), BM_SETCHECK, c.net_control ? BST_CHECKED : BST_UNCHECKED, 0);

    y = 152;
    smk(L"BUTTON", trw("gset.011", "完了報告メール").c_str(), BS_GROUPBOX, 10, y, 580, 296, -1);
    y += 22;
    smk(L"BUTTON", trw("gset.012", "完了報告メールを送る（回線を切る前に送信）").c_str(), WS_TABSTOP | BS_AUTOCHECKBOX, 22, y, 550, 22, IDS_MAIL);
    SendMessageW(sctl(IDS_MAIL), BM_SETCHECK, c.mail_enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += 28;
    slabel(trw("gset.013", "SMTPサーバー"), 22, y, 110); sedit(IDS_SERVER, 140, y, 250);
    slabel(trw("gui.046", "ポート"), 400, y, 50); sedit(IDS_PORT, 450, y, 70, ES_NUMBER);
    SetWindowTextW(sctl(IDS_SERVER), W(c.smtp_server).c_str());
    SetWindowTextW(sctl(IDS_PORT), std::to_wstring(c.smtp_port).c_str());
    y += 30;
    slabel(trw("gset.014", "暗号化"), 22, y, 110);
    HWND sec = smk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 140, y, 150, 200, IDS_SEC);
    SendMessageW(sec, CB_ADDSTRING, 0, (LPARAM)trw("smb.001", "なし").c_str());
    SendMessageW(sec, CB_ADDSTRING, 0, (LPARAM)L"STARTTLS");
    SendMessageW(sec, CB_ADDSTRING, 0, (LPARAM)L"SSL/TLS");
    SendMessageW(sec, CB_SETCURSEL, c.smtp_security, 0);
    smk(L"BUTTON", trw("gset.015", "証明書を検証しない").c_str(), WS_TABSTOP | BS_AUTOCHECKBOX, 300, y, 270, 22, IDS_NOCERT);
    SendMessageW(sctl(IDS_NOCERT), BM_SETCHECK, c.smtp_no_cert_check ? BST_CHECKED : BST_UNCHECKED, 0);
    y += 30;
    slabel(trw("gui.049", "ユーザー名"), 22, y, 110); sedit(IDS_USER, 140, y, 250);
    SetWindowTextW(sctl(IDS_USER), W(c.smtp_user).c_str());
    y += 30;
    slabel(trw("gui.051", "パスワード"), 22, y, 110); sedit(IDS_PASS, 140, y, 250, ES_PASSWORD);
    slabel(!c.mail_load_error.empty() ? trw("gui.002", "復号できません。入れ直してください")
                                       : (c.smtp_password.empty() ? trw("gui.003", "未設定") : trw("gui.004", "保存済み（変更するときだけ入力）")),
           400, y, 185, IDS_PASSHINT);
    y += 30;
    slabel(trw("gset.016", "送信元"), 22, y, 110); sedit(IDS_FROM, 140, y, 430);
    SetWindowTextW(sctl(IDS_FROM), W(c.mail_from).c_str());
    y += 30;
    slabel(trw("gset.017", "宛先（;区切り）"), 22, y, 110); sedit(IDS_TO, 140, y, 430);
    SetWindowTextW(sctl(IDS_TO), W(c.mail_to).c_str());
    y += 30;
    slabel(trw("gset.018", "送る条件"), 22, y, 110);
    HWND on = smk(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 140, y, 200, 200, IDS_SENDON);
    SendMessageW(on, CB_ADDSTRING, 0, (LPARAM)trw("gset.019", "毎回").c_str());
    SendMessageW(on, CB_ADDSTRING, 0, (LPARAM)trw("gset.020", "エラーがあったときだけ").c_str());
    SendMessageW(on, CB_SETCURSEL, c.mail_on, 0);
    smk(L"BUTTON", trw("gset.021", "テスト送信").c_str(), WS_TABSTOP | BS_PUSHBUTTON, 450, y - 1, 120, 26, IDS_TESTMAIL);

    smk(L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 380, 460, 100, 28, IDOK);
    smk(L"BUTTON", trw("gset.022", "キャンセル").c_str(), WS_TABSTOP | BS_PUSHBUTTON, 488, 460, 100, 28, IDCANCEL);
    settings_enable();

    EnableWindow(g.wnd, FALSE);
    ShowWindow(sd.wnd, SW_SHOWNORMAL);
    MSG m;
    while (!sd.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(sd.wnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    EnableWindow(g.wnd, TRUE);
    SetForegroundWindow(g.wnd);
    if (!sd.ok) return;
    // 全体設定だけを設定ファイルに保存する（編集中のジョブはまだ保存しない）
    Config onfile;
    std::string err;
    load_config(g.cfgpath, onfile, err);
    std::vector<Job> jobs = onfile.jobs;
    std::string lang = onfile.language;
    int logdays = onfile.log_days;
    bool detail = onfile.detail_log;
    onfile = g.cfg;
    onfile.jobs = jobs;
    onfile.language = lang;
    onfile.log_days = logdays;
    onfile.detail_log = detail;
    if (!save_config(g.cfgpath, onfile, err)) {
        MessageBoxW(g.wnd, W(err).c_str(), L"SmbNinja", MB_ICONERROR);
        return;
    }
    Config re;
    if (load_config(g.cfgpath, re, err)) {
        g.cfg.smtp_password_stored = re.smtp_password_stored;
    }
    status(trw("gset.023", "全体設定を保存しました").c_str());
}

void refresh_service() {
    set_text(IDC_SVCSTATE, trw("gui.018", "状態: ").c_str() + service_state_text());
}

void service_action(bool install) {
    if (install) {
        if (g.dirty || g.cfg.jobs.empty()) {
            if (!g.cfg.jobs.empty() && !save_all()) return;
        }
        bool any_sched = false;
        for (auto& j : g.cfg.jobs) if (j.enabled && (j.interval_minutes > 0 || !j.run_at.empty())) any_sched = true;
        if (!any_sched &&
            MessageBoxW(g.wnd, trw("gui.019", "「実行間隔」または「毎日の実行時刻」が設定された有効なジョブがありません。\nこのままサービスを登録しても何も実行されませんが、続けますか？").c_str(),
                        L"SmbNinja", MB_YESNO | MB_ICONQUESTION) != IDYES)
            return;
    } else {
        if (MessageBoxW(g.wnd, trw("gui.020", "常駐サービスを停止して登録を解除します。よろしいですか？").c_str(), L"SmbNinja", MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    }
    status(trw("gui.021", "管理者権限で処理しています…").c_str());
    int r = run_elevated_self(install ? L"/install --from-gui" : L"/uninstall --from-gui", g.wnd);
    refresh_service();
    if (r == -1) { status(trw("gui.022", "キャンセルされました").c_str()); return; }
    if (r == 0) {
        status(install ? trw("gui.023", "サービスを登録・開始しました。ログオフ中も動作します").c_str() : trw("gui.024", "サービスを停止・削除しました").c_str());
    } else {
        status(trw("gui.025", "失敗しました").c_str());
        MessageBoxW(g.wnd, (trw("gui.026", "サービスの").c_str() + std::wstring(install ? trw("gui.027", "登録").c_str() : trw("gui.028", "削除").c_str()) + trw("gui.029", "に失敗しました（コード ").c_str() + std::to_wstring(r) +
                            trw("gui.030", "）。\nコマンドプロンプト（管理者）で SmbNinja.exe ").c_str() + (install ? L"/install" : L"/uninstall") + trw("gui.031", " を実行すると詳細が表示されます。").c_str()).c_str(),
                    L"SmbNinja", MB_ICONERROR);
    }
}

void copy_task_command() {
    if (g.cur < 0) return;
    commit_form();
    wchar_t exe[32768];
    GetModuleFileNameW(nullptr, exe, 32768);
    std::wstring cmd = L"\"" + std::wstring(exe) + L"\" /run \"" + W(g.cfg.jobs[g.cur].name) + L"\"";
    if (OpenClipboard(g.wnd)) {
        EmptyClipboard();
        size_t bytes = (cmd.size() + 1) * sizeof(wchar_t);
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (h) {
            memcpy(GlobalLock(h), cmd.c_str(), bytes);
            GlobalUnlock(h);
            SetClipboardData(CF_UNICODETEXT, h);
        }
        CloseClipboard();
    }
    MessageBoxW(g.wnd,
                (trw("gui.032", "次のコマンドをクリップボードにコピーしました。\n\n").c_str() + cmd +
                 trw("gui.033", "\n\nタスクスケジューラで使う場合:\n・［操作］のプログラムに EXE のパス、引数に /run \"ジョブ名\" を指定\n・［全般］で「ユーザーがログオンしているかどうかにかかわらず実行する」を選ぶとログオフ中も動きます\n・設定を変更したら先に［保存］してください（タスクは保存済みの設定を使います）").c_str()).c_str(),
                trw("gui.034", "タスクスケジューラ用コマンド").c_str(), MB_ICONINFORMATION);
}

void select_job(int idx) {
    if (idx == g.cur) return;
    std::wstring prob;
    if (!g.loading && !commit_form(&prob)) {
        MessageBoxW(g.wnd, prob.c_str(), L"SmbNinja", MB_ICONWARNING);
        SendMessageW(ctl(IDC_JOBLIST), LB_SETCURSEL, g.cur, 0);
        return;
    }
    g.cur = idx;
    refresh_list();
    load_form();
}

void layout(int cw, int ch) {
    int top = S(502);
    int h = ch - top - S(10);
    if (h < S(60)) h = S(60);
    MoveWindow(g.logbox, S(10), top, cw - S(20), h, TRUE);
}

std::wstring window_title() {
    return L"SmbNinja " + W(SMBNINJA_VERSION) + trw("gui.089", " - SMB差分コピー");
}

void create_controls();
void refresh_service();

void write_header_log() {
    append_log(L"SmbNinja " + W(SMBNINJA_VERSION) + trw("gui.074", "  設定ファイル: ").c_str() + W(g.cfgpath) + L"\r\n");
    for (auto& j : g.cfg.jobs)
        if (!j.load_error.empty()) append_log(trw("gui.075", "［").c_str() + W(j.name) + trw("gui.076", "］").c_str() + W(j.load_error) + L"\r\n");
}

// 表示言語を切り替えたときに画面を作り直す（入力中の内容は保持）
void rebuild_ui() {
    bool dirty = g.dirty;
    commit_form();
    g.lang_codes.clear();
    while (HWND c = GetWindow(g.wnd, GW_CHILD)) DestroyWindow(c);
    create_controls();
    refresh_list();
    load_form();
    refresh_service();
    RECT rc;
    GetClientRect(g.wnd, &rc);
    layout(rc.right, rc.bottom);
    SetWindowTextW(g.wnd, window_title().c_str());
    write_header_log();
    g.dirty = dirty;
    InvalidateRect(g.wnd, nullptr, TRUE);
}

void change_language() {
    if (g.busy) return;
    int sel = (int)SendMessageW(ctl(IDC_LANG), CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= (int)g.lang_codes.size()) return;
    std::string code = g.lang_codes[sel];
    if (code == i18n_current()) return;
    i18n_load(code);
    g.cfg.language = code;
    // 言語だけは即座に設定ファイルへ保存（編集中のジョブはまだ保存しない）
    Config onfile;
    std::string err;
    if (load_config(g.cfgpath, onfile, err)) {
        onfile.language = code;
        save_config(g.cfgpath, onfile, err);
    }
    PostMessageW(g.wnd, WM_APP + 10, 0, 0); // コンボボックスの通知処理中に壊さないよう後で作り直す
}

void create_controls() {
    // 左: ジョブ一覧
    label(trw("gui.035", "ジョブ").c_str(), 10, 8, 200);
    mk(L"LISTBOX", L"", WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, 10, 30, 200, 300, IDC_JOBLIST, WS_EX_CLIENTEDGE);
    button(trw("gui.036", "新規").c_str(), IDC_NEW, 10, 336, 64);
    button(trw("gui.037", "複製").c_str(), IDC_DUP, 78, 336, 64);
    button(trw("gui.028", "削除").c_str(), IDC_DEL, 146, 336, 64);
    // 表示言語（language フォルダの .lng ファイル）
    {
        HWND cb = mk(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 10, 372, 200, 300, IDC_LANG);
        std::string cur = i18n_current();
        int sel = -1, idx = 0;
        for (auto& li : i18n_list()) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)(L"Language: " + W(li.name)).c_str());
            g.lang_codes.push_back(li.code);
            if (li.code == cur) sel = idx;
            idx++;
        }
        if (idx == 0) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"Language: 日本語");
            g.lang_codes.push_back("ja");
            sel = 0;
        }
        SendMessageW(cb, CB_SETCURSEL, sel < 0 ? 0 : sel, 0);
    }

    // 右: ジョブ設定（位置は layout_form で決める。作成順＝Tabキーの移動順）
    label(trw("gui.038", "ジョブ名").c_str(), 0, 0, 10, IDL_NAME); edit(IDC_NAME, 0, 0, 10); check(trw("gui.039", "有効").c_str(), IDC_ENABLED, 0, 0, 10);
    label(trw("gui.040", "接続先の書き方").c_str(), 0, 0, 10, IDL_STYLE);
    mk(L"BUTTON", trw("gui.041", "UNC表記（\\\\サーバー\\共有）").c_str(), WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON, 0, 0, 10, 22, IDC_STYLE_UNC);
    mk(L"BUTTON", trw("gui.042", "個別に入力").c_str(), BS_AUTORADIOBUTTON, 0, 0, 10, 22, IDC_STYLE_SPLIT);
    label(trw("gui.043", "UNCパス").c_str(), 0, 0, 10, IDL_UNC); edit(IDC_UNC, 0, 0, 10, WS_GROUP);
    label(trw("gui.044", "例: \\\\192.168.0.11\\share\\経理（フォルダ部分は省略可）").c_str(), 0, 0, 10, IDL_UNCHINT);
    label(trw("gui.045", "サーバー").c_str(), 0, 0, 10, IDL_SERVER); edit(IDC_SERVER, 0, 0, 10, WS_GROUP);
    label(trw("gui.046", "ポート").c_str(), 0, 0, 10, IDL_PORT); edit(IDC_PORT, 0, 0, 10, ES_NUMBER);
    label(trw("gui.047", "共有名").c_str(), 0, 0, 10, IDL_SHARE); edit(IDC_SHARE, 0, 0, 10);
    label(trw("gui.048", "リモートフォルダ").c_str(), 0, 0, 10, IDL_REMOTE); edit(IDC_REMOTE, 0, 0, 10);
    label(trw("gui.049", "ユーザー名").c_str(), 0, 0, 10, IDL_USER); edit(IDC_USER, 0, 0, 10); label(trw("gui.050", "DOMAIN\\ユーザーも可").c_str(), 0, 0, 10, IDL_USERHINT);
    label(trw("gui.051", "パスワード").c_str(), 0, 0, 10, IDL_PASS); edit(IDC_PASS, 0, 0, 10, ES_PASSWORD); label(L"", 0, 0, 10, IDC_PASSHINT);
    label(trw("gui.052", "保存先フォルダ").c_str(), 0, 0, 10, IDL_LOCAL); edit(IDC_LOCAL, 0, 0, 10); button(trw("gui.053", "参照…").c_str(), IDC_BROWSE, 0, 0, 10);
    check(trw("gui.054", "NAS側で消えたファイルを退避する").c_str(), IDC_MOVEDEL, 0, 0, 10);
    label(trw("gui.055", "退避フォルダ名").c_str(), 0, 0, 10, IDL_DELFOLDER); edit(IDC_DELFOLDER, 0, 0, 10);
    label(trw("gui.056", "保持日数").c_str(), 0, 0, 10, IDL_KEEPDAYS); edit(IDC_KEEPDAYS, 0, 0, 10, ES_NUMBER);
    label(trw("gui.057", "常駐時の実行間隔(分)").c_str(), 0, 0, 10, IDL_INTERVAL); edit(IDC_INTERVAL, 0, 0, 10, ES_NUMBER);
    label(trw("gui.058", "毎日の実行時刻").c_str(), 0, 0, 10, IDL_RUNAT); edit(IDC_RUNAT, 0, 0, 10); label(trw("gui.059", "例 02:00,12:30").c_str(), 0, 0, 10, IDL_RUNATHINT);
    check(trw("gui.060", "暗号化を必須にする（SMB 3以上）").c_str(), IDC_REQENC, 0, 0, 10);
    label(trw("gen.012", "残す世代数").c_str(), 0, 0, 10, IDL_GENS); edit(IDC_GENS, 0, 0, 10, ES_NUMBER);
    label(trw("gen.013", "（0=世代なし）").c_str(), 0, 0, 10, IDL_GENSHINT);
    label(trw("gui.061", "除外パターン").c_str(), 0, 0, 10, IDL_EXCLUDE); edit(IDC_EXCLUDE, 0, 0, 10);

    const int lx = 228, by = 374;
    button(trw("gui.062", "保存").c_str(), IDC_SAVE, lx, by, 90);
    button(trw("gui.063", "接続テスト").c_str(), IDC_TEST, lx + 98, by, 100);
    button(trw("gui.064", "今すぐ実行").c_str(), IDC_RUN, lx + 206, by, 100);
    button(trw("gui.065", "ドライラン").c_str(), IDC_DRYRUN, lx + 314, by, 100);
    button(trw("gui.066", "中止").c_str(), IDC_STOP, lx + 422, by, 80);

    g.groupsvc = mk(L"BUTTON", trw("gui.067", "常駐（Windowsサービス：ログオフ中も実行）").c_str(), BS_GROUPBOX, 10, 408, 780, 58, -1);
    label(L"", 22, 432, 300, IDC_SVCSTATE);
    button(trw("gui.068", "サービス登録・開始").c_str(), IDC_SVCINSTALL, 330, 429, 140);
    button(trw("gui.069", "サービス停止・削除").c_str(), IDC_SVCREMOVE, 476, 429, 140);
    button(trw("gui.070", "タスク用コマンド").c_str(), IDC_TASKCMD, 622, 429, 120);
    button(trw("gui.071", "ログフォルダ").c_str(), IDC_LOGDIR, 10, 472, 100);
    button(trw("gset.001", "全体設定…").c_str(), IDC_SETTINGS, 116, 472, 110);
    label(L"", 236, 473, 554, IDC_STATUS);

    g.logbox = mk(L"EDIT", L"", WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                  10, 502, 780, 200, IDC_LOG, WS_EX_CLIENTEDGE);
    SendMessageW(g.logbox, EM_SETLIMITTEXT, 0, 0);
    // 長さ制限
    SendMessageW(ctl(IDC_PORT), EM_SETLIMITTEXT, 5, 0);
    SendMessageW(ctl(IDC_KEEPDAYS), EM_SETLIMITTEXT, 5, 0);
    SendMessageW(ctl(IDC_INTERVAL), EM_SETLIMITTEXT, 6, 0);
    set_style(true, false);
}

bool confirm_close() {
    if (g.busy) {
        if (MessageBoxW(g.wnd, trw("gui.072", "実行中の処理を中止して閉じますか？").c_str(), L"SmbNinja", MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
        g.cancel = true;
    }
    if (g.dirty) {
        int r = MessageBoxW(g.wnd, trw("gui.073", "変更が保存されていません。保存しますか？").c_str(), L"SmbNinja", MB_YESNOCANCEL | MB_ICONQUESTION);
        if (r == IDCANCEL) return false;
        if (r == IDYES && !save_all()) return false;
    }
    return true;
}

LRESULT CALLBACK wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g.wnd = h;
        create_controls();
        refresh_list();
        if (!g.cfg.jobs.empty()) g.cur = 0;
        refresh_list();
        load_form();
        refresh_service();
        SetTimer(h, 1, 3000, nullptr);
        write_header_log();
        return 0;
    }
    case WM_SIZE: layout(LOWORD(lp), HIWORD(lp)); return 0;
    case WM_APP + 10: rebuild_ui(); return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = S(820);
        mm->ptMinTrackSize.y = S(650);
        return 0;
    }
    case WM_TIMER: refresh_service(); return 0;
    case WM_CTLCOLORSTATIC:
        if ((HWND)lp == g.logbox) {
            SetBkColor((HDC)wp, GetSysColor(COLOR_WINDOW));
            SetTextColor((HDC)wp, GetSysColor(COLOR_WINDOWTEXT));
            return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
        }
        break;
    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if (code == EN_CHANGE && !g.loading && id >= IDC_NAME && id <= IDC_EXCLUDE) {
            g.dirty = true;
            if (id == IDC_GENS) update_buttons();
            return 0;
        }
        if (code == BN_CLICKED && !g.loading && (id == IDC_STYLE_UNC || id == IDC_STYLE_SPLIT)) {
            bool unc = (id == IDC_STYLE_UNC);
            if (unc != g.unc_mode) { set_style(unc, true); g.dirty = true; }
            return 0;
        }
        if (code == BN_CLICKED && !g.loading && (id == IDC_ENABLED || id == IDC_MOVEDEL || id == IDC_REQENC)) {
            g.dirty = true;
            update_buttons();
            if (id == IDC_ENABLED) { commit_form(); refresh_list(); }
            return 0;
        }
        if (id == IDC_LANG) {
            if (code == CBN_SELCHANGE) {
                if (g.busy) {
                    // 実行中は切り替えない（元に戻す）
                    for (size_t i = 0; i < g.lang_codes.size(); i++)
                        if (g.lang_codes[i] == i18n_current()) SendMessageW(ctl(IDC_LANG), CB_SETCURSEL, i, 0);
                    return 0;
                }
                change_language();
            }
            return 0;
        }
        switch (id) {
        case IDC_JOBLIST:
            if (code == LBN_SELCHANGE) select_job((int)SendMessageW(ctl(IDC_JOBLIST), LB_GETCURSEL, 0, 0));
            return 0;
        case IDC_NEW: {
            std::wstring prob;
            if (!commit_form(&prob)) { MessageBoxW(h, prob.c_str(), L"SmbNinja", MB_ICONWARNING); return 0; }
            Job j;
            int n = 1;
            for (;;) {
                std::string name = fmt(tr("gui.077", "新しいジョブ%d").c_str(), n);
                bool used = false;
                for (auto& x : g.cfg.jobs) if (x.name == name) used = true;
                if (!used) { j.name = name; break; }
                n++;
            }
            j.excludes = {"Thumbs.db", "desktop.ini", ".DS_Store", "~$*", "*.tmp"};
            g.cfg.jobs.push_back(j);
            g.cur = (int)g.cfg.jobs.size() - 1;
            g.dirty = true;
            refresh_list();
            load_form();
            SetFocus(ctl(IDC_NAME));
            SendMessageW(ctl(IDC_NAME), EM_SETSEL, 0, -1);
            return 0;
        }
        case IDC_DUP: {
            if (g.cur < 0) return 0;
            commit_form();
            Job j = g.cfg.jobs[g.cur];
            j.name += tr("gui.078", " のコピー");
            g.cfg.jobs.push_back(j);
            g.cur = (int)g.cfg.jobs.size() - 1;
            g.dirty = true;
            refresh_list();
            load_form();
            return 0;
        }
        case IDC_DEL:
            if (g.cur < 0) return 0;
            if (MessageBoxW(h, (trw("app.001", "ジョブ「").c_str() + W(g.cfg.jobs[g.cur].name) + trw("gui.079", "」を削除しますか？\n（保存先のファイルは削除されません）").c_str()).c_str(),
                            L"SmbNinja", MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
            g.cfg.jobs.erase(g.cfg.jobs.begin() + g.cur);
            if (g.cur >= (int)g.cfg.jobs.size()) g.cur = (int)g.cfg.jobs.size() - 1;
            g.dirty = true;
            refresh_list();
            load_form();
            return 0;
        case IDC_BROWSE: browse_folder(); return 0;
        case IDC_SAVE: save_all(); return 0;
        case IDC_TEST: start_test(); return 0;
        case IDC_RUN: start_run(false); return 0;
        case IDC_DRYRUN: start_run(true); return 0;
        case IDC_STOP: g.cancel = true; status(trw("gui.080", "中止しています…").c_str()); return 0;
        case IDC_SVCINSTALL: service_action(true); return 0;
        case IDC_SVCREMOVE: service_action(false); return 0;
        case IDC_TASKCMD: copy_task_command(); return 0;
        case IDC_SETTINGS: open_settings(); return 0;
        case IDC_LOGDIR: {
            std::string dir = fs_join(exe_dir(), "logs");
            std::string err;
            fs_mkdirs(dir, err);
            ShellExecuteW(h, L"open", W(dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return 0;
        }
        }
        break;
    }
    case WM_APP_LOG: {
        std::wstring* p = (std::wstring*)lp;
        append_log(*p);
        delete p;
        return 0;
    }
    case WM_APP_PROGRESS: {
        std::wstring* p = (std::wstring*)lp;
        g.last_progress = *p;
        if (g.busy) status(trw("gui.081", "実行中… ").c_str() + *p);
        delete p;
        return 0;
    }
    case WM_APP_DONE: {
        if (g.worker.joinable()) g.worker.join();
        g.busy = false;
        update_buttons();
        std::wstring r = wp == 0 ? trw("gui.082", "完了").c_str() : wp == 1 ? trw("gui.083", "一部エラーあり（ログを確認）").c_str() : trw("gui.084", "失敗（ログを確認）").c_str();
        status(g.last_progress.empty() ? r : r + trw("gui.085", "： ").c_str() + g.last_progress);
        return 0;
    }
    case WM_APP_TESTDONE: {
        if (g.worker.joinable()) g.worker.join();
        g.busy = false;
        update_buttons();
        std::wstring* p = (std::wstring*)lp;
        append_log(trw("gui.086", "［接続テスト］").c_str() + *p + L"\r\n");
        status(wp ? trw("gui.087", "接続テスト成功").c_str() : trw("gui.088", "接続テスト失敗").c_str());
        MessageBoxW(h, p->c_str(), wp ? trw("gui.087", "接続テスト成功").c_str() : trw("gui.088", "接続テスト失敗").c_str(), wp ? MB_ICONINFORMATION : MB_ICONWARNING);
        delete p;
        return 0;
    }
    case WM_CLOSE:
        if (!confirm_close()) return 0;
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        g.cancel = true;
        if (g.worker.joinable()) g.worker.join();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

} // namespace

// ---------------------------------------------------------------- 初回の言語選択
namespace {
struct LangPick {
    std::vector<LangInfo> list;
    int sel = 0;
    bool done = false;
    HWND wnd = nullptr, lb = nullptr;
} lp;

LRESULT CALLBACK lang_proc(HWND h, UINT msg, WPARAM wp, LPARAM lparam) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK || (LOWORD(wp) == 100 && HIWORD(wp) == LBN_DBLCLK)) {
            int s = (int)SendMessageW(lp.lb, LB_GETCURSEL, 0, 0);
            if (s >= 0) lp.sel = s;
            DestroyWindow(h);
            return 0;
        }
        break;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: lp.done = true; return 0;
    }
    return DefWindowProcW(h, msg, wp, lparam);
}
} // namespace

std::string pick_language(HINSTANCE inst, const std::string& def) {
    lp.list = i18n_list();
    lp.sel = 0;
    for (size_t i = 0; i < lp.list.size(); i++) if (lp.list[i].code == def) lp.sel = (int)i;
    WNDCLASSEXW wc = {sizeof wc};
    wc.lpfnWndProc = lang_proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_APP));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"SmbNinjaLang";
    RegisterClassExW(&wc);
    RECT rc = {0, 0, S(300), S(260)};
    DWORD style = WS_CAPTION | WS_SYSMENU | WS_POPUP;
    AdjustWindowRect(&rc, style, FALSE);
    int w = rc.right - rc.left, hgt = rc.bottom - rc.top;
    lp.wnd = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, L"SmbNinja - Language", style,
                             (GetSystemMetrics(SM_CXSCREEN) - w) / 2, (GetSystemMetrics(SM_CYSCREEN) - hgt) / 2, w, hgt,
                             nullptr, nullptr, inst, nullptr);
    auto child = [&](const wchar_t* cls, const wchar_t* text, DWORD st, int x, int y, int cw, int ch, int id) {
        HWND c = CreateWindowExW(cls[0] == L'L' ? WS_EX_CLIENTEDGE : 0, cls, text, WS_CHILD | WS_VISIBLE | st, S(x), S(y), S(cw), S(ch),
                                 lp.wnd, (HMENU)(INT_PTR)id, inst, nullptr);
        SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        return c;
    };
    child(L"STATIC", L"Language / 言語 / 언어 / 语言", SS_LEFT, 12, 10, 276, 20, -1);
    lp.lb = child(L"LISTBOX", L"", WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, 12, 34, 276, 170, 100);
    for (auto& li : lp.list) SendMessageW(lp.lb, LB_ADDSTRING, 0, (LPARAM)W(li.name).c_str());
    SendMessageW(lp.lb, LB_SETCURSEL, lp.sel, 0);
    child(L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 188, 214, 100, 28, IDOK);
    ShowWindow(lp.wnd, SW_SHOWNORMAL);
    SetForegroundWindow(lp.wnd);
    SetFocus(lp.lb);
    MSG m;
    lp.done = false;
    while (!lp.done && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(lp.wnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return lp.list.empty() ? def : lp.list[lp.sel].code;
}

int gui_main(HINSTANCE inst) {
    g.inst = inst;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    HDC dc = GetDC(nullptr);
    g.dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    NONCLIENTMETRICSW ncm = {sizeof ncm};
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
    g.font = CreateFontIndirectW(&ncm.lfMessageFont);

    g.cfgpath = default_config_path();
    std::string err;
    bool first_run = !fs_exists(g.cfgpath);
    if (!load_config(g.cfgpath, g.cfg, err)) MessageBoxW(nullptr, W(err).c_str(), L"SmbNinja", MB_ICONWARNING);
    if (first_run && !i18n_list().empty()) {
        // 初回起動（設定ファイルなし）: 言語を選んでもらい、設定ファイルを作る
        std::string code = pick_language(inst, i18n_auto_code());
        i18n_load(code);
        g.cfg.language = code;
        save_config(g.cfgpath, g.cfg, err);
    } else {
        i18n_load(g.cfg.language);
    }

    WNDCLASSEXW wc = {sizeof wc};
    wc.lpfnWndProc = wndproc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_APP));
    wc.hIconSm = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                   GetSystemMetrics(SM_CYSMICON), 0);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"SmbNinjaMain";
    RegisterClassExW(&wc);

    RECT rc = {0, 0, S(800), S(722)};
    AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND w = CreateWindowExW(0, wc.lpszClassName, window_title().c_str(),
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                             nullptr, nullptr, inst, nullptr);
    ShowWindow(w, SW_SHOWNORMAL);
    UpdateWindow(w);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(w, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    DeleteObject(g.font);
    CoUninitialize();
    return 0;
}

} // namespace sn
#endif
