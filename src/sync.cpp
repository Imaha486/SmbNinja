// SmbNinja - 差分同期エンジン実装
#include "sync.h"
#include "fsio.h"
#include "smb2.h"
#include "util.h"
#include "i18n.h"

#include <algorithm>
#include <map>
#include <set>
#include <chrono>
#include <thread>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <unistd.h>
#endif

namespace sn {

static const char* kTmpSuffix = ".smbninja.tmp";

std::string format_progress(const SyncStats& st, double sec) {
    unsigned long t = (unsigned long)sec;
    return fmt(tr("sync.001", "コピー %llu 件 / フォルダ %llu / %s / 経過 %02lu:%02lu:%02lu").c_str(), (unsigned long long)st.files_copied,
               (unsigned long long)st.dirs, format_bytes(st.bytes_copied).c_str(), t / 3600, (t / 60) % 60, t % 60);
}

std::string computer_name() {
#if defined(_WIN32)
    wchar_t buf[256];
    DWORD n = 256;
    if (!GetComputerNameW(buf, &n)) return "";
    std::u16string u(buf, buf + n);
    return u16_to_utf8(u);
#else
    char buf[256] = {};
    gethostname(buf, sizeof buf - 1);
    return buf;
#endif
}

static SmbOptions make_options(const Job& job) {
    SmbOptions o;
    o.host = trim(job.server);
    o.port = (uint16_t)job.port;
    split_user(job, o.user, o.domain);
    o.password = job.password;
    o.workstation = computer_name();
    o.timeout_sec = job.timeout_sec;
    o.require_encryption = job.require_encryption;
    o.max_dialect = (uint16_t)job.max_dialect;
    return o;
}

namespace {

class Syncer {
public:
    Syncer(const Job& j, Logger& l, const SyncOptions& o, SyncStats& s) : job_(j), log_(l), opt_(o), st_(s) {}

    // 約1秒ごとに進捗を通知（コピー中のファイルの途中経過も容量に含める）
    void tick(bool final = false) {
        if (!opt_.progress) return;
        auto now = std::chrono::steady_clock::now();
        if (!final && now - last_tick_ < std::chrono::seconds(1)) return;
        last_tick_ = now;
        SyncStats s = st_;
        s.bytes_copied += cur_bytes_;
        opt_.progress(s, std::chrono::duration<double>(now - start_).count(), final);
    }

    SyncResult run() {
        start_ = last_tick_ = std::chrono::steady_clock::now();
        return run_inner();
    }

    SyncResult run_inner() {
        std::string err;
        if (!validate_job(job_, err)) { log_.error(tr("sync.002", "設定エラー: ") + err); return SYNC_FAILED; }
        so_ = make_options(job_);
        remote_root_ = normalize_remote_path(job_.remote_path);
        local_root_ = fs_resolve(job_.local_path);
        while (local_root_.size() > 3 && (local_root_.back() == '\\' || local_root_.back() == '/')) local_root_.pop_back();
        deleted_root_ = fs_join(local_root_, job_.deleted_folder);
        deleted_base_ = fs_join(deleted_root_, now_stamp());
        tol_ = fs_time_tolerance(local_root_);
        if (job_.generations > 0) {
            // 世代バックアップ: 保存先の中の「年-月-日」フォルダへ同期する
            gen_mode_ = true;
            gen_base_ = local_root_;
        }

        log_.info(fmt(tr("sync.003", "開始: \\\\%s\\%s\\%s → %s%s").c_str(), so_.host.c_str(), job_.share.c_str(), remote_root_.c_str(),
                      local_root_.c_str(), (opt_.dry_run ? tr("sync.004", "（ドライラン：書き込みなし）") : std::string()).c_str()));
        if (!opt_.dry_run && !fs_mkdirs(local_root_, err)) { log_.error(err); return SYNC_FAILED; }
        if (!connect()) return SYNC_FAILED;
        log_.info(tr("sync.005", "接続: ") + client_.describe());

        std::vector<SmbEntry> probe;
        if (!client_.list_dir(remote_root_, probe)) {
            log_.error(tr("sync.006", "リモートフォルダを開けません: ") + client_.error());
            client_.disconnect();
            return SYNC_FAILED;
        }
        if (gen_mode_ && !prepare_generation()) {
            client_.disconnect();
            return SYNC_FAILED;
        }

        sync_dir("", true);
        client_.disconnect();
        if (!opt_.dry_run && !gen_mode_ && job_.move_deleted && job_.deleted_keep_days > 0 && !aborted_) cleanup_deleted();
        if (!opt_.dry_run && gen_mode_ && !aborted_) prune_generations();

        tick(true);
        std::string summary = fmt(tr("sync.007", "完了: 確認 %llu 件 / コピー %llu 件 (%s) / 退避 %llu 件 / エラー %llu 件").c_str(),
                                  (unsigned long long)st_.files_seen, (unsigned long long)st_.files_copied,
                                  format_bytes(st_.bytes_copied).c_str(), (unsigned long long)st_.moved_deleted,
                                  (unsigned long long)st_.errors);
        if (aborted_) {
            log_.error(tr("sync.008", "中断: ") + abort_reason_ + " / " + summary);
            return SYNC_FAILED;
        }
        if (st_.errors) { log_.warn(summary); return SYNC_PARTIAL; }
        log_.info(summary);
        return SYNC_OK;
    }

private:
    bool connect() {
        for (int attempt = 0; attempt < 2; attempt++) {
            if (attempt) {
                log_.warn(tr("sync.009", "5秒後に再接続します"));
                std::this_thread::sleep_for(std::chrono::seconds(5));
            }
            if (client_.connect(so_) && client_.tree_connect(job_.share)) return true;
            log_.error(tr("sync.010", "接続失敗: ") + client_.error());
            // 認証失敗・共有なし等は再試行しても無駄
            uint32_t st = client_.status();
            if (st == 0xC000006D || st == 0xC00000CC || st == 0xC0000022 || st == 0xC0000072 || st == 0xC0000234) break;
        }
        return false;
    }

    // 接続が切れていれば再接続（1回の実行につき3回まで）
    bool ensure() {
        if (client_.connected()) return true;
        if (aborted_) return false;
        if (reconnects_ >= 3) { abort(tr("sync.011", "再接続の上限に達しました")); return false; }
        reconnects_++;
        log_.warn(tr("sync.012", "接続が切れたため再接続します"));
        if (!connect()) { abort(tr("sync.013", "再接続できませんでした")); return false; }
        return true;
    }

    void abort(const std::string& why) {
        if (!aborted_) { aborted_ = true; abort_reason_ = why; }
    }

    bool cancelled() {
        if (opt_.cancel && opt_.cancel->load()) { abort(tr("sync.014", "ユーザーにより中止されました")); return true; }
        return aborted_;
    }

    bool excluded(const std::string& name, const std::string& rel) const {
        for (auto& p : job_.excludes) {
            if (p.find('\\') != std::string::npos || p.find('/') != std::string::npos) {
                if (wildcard_match(normalize_remote_path(p), rel)) return true;
            } else if (wildcard_match(p, name)) {
                return true;
            }
        }
        return false;
    }

    static bool is_tmp(const std::string& name) {
        size_t n = strlen(kTmpSuffix);
        return name.size() > n && name.compare(name.size() - n, n, kTmpSuffix) == 0;
    }

    void move_to_deleted(const std::string& rel, const std::string& local_path, bool is_dir) {
        if (gen_mode_) {
            // 世代バックアップでは今回の世代から消すだけ（前の世代には残っている）
            if (opt_.dry_run) {
                log_.info(tr("gen.002", "[ドライラン] この世代から削除予定: ") + rel + (is_dir ? "\\" : ""));
                st_.moved_deleted++;
                return;
            }
            bool ok = is_dir ? fs_remove_tree(local_path) : fs_delete_file(local_path);
            if (ok) {
                log_.detail(tr("gen.003", "この世代から削除: ") + rel + (is_dir ? "\\" : ""));
                st_.moved_deleted++;
            } else {
                log_.error(tr("gen.004", "この世代から削除できません: ") + rel);
                st_.errors++;
            }
            return;
        }
        if (opt_.dry_run) {
            log_.info(std::string(tr("sync.015", "[ドライラン] 退避予定: ")) + rel + (is_dir ? "\\" : ""));
            st_.moved_deleted++;
            return;
        }
        std::string err;
        if (fs_move(local_path, fs_join(deleted_base_, rel), err)) {
            log_.detail(std::string(tr("sync.016", "退避: ")) + rel + (is_dir ? "\\" : ""));
            st_.moved_deleted++;
        } else {
            log_.error(err);
            st_.errors++;
        }
    }

    void copy_file(const std::string& rel, const std::string& local_path, const SmbEntry& e) {
        // 転送中に接続が切れた場合は、再接続して1回だけやり直す
        for (int attempt = 0; attempt < 2; attempt++) {
            bool retry = false;
            copy_file_once(rel, local_path, e, attempt == 0, retry);
            if (!retry) return;
            log_.warn(tr("sync.017", "接続が切れたため、再接続してやり直します: ") + rel);
        }
    }

    void copy_file_once(const std::string& rel, const std::string& local_path, const SmbEntry& e, bool can_retry, bool& retry) {
        retry = false;
        if (opt_.dry_run) {
            log_.info(fmt(tr("sync.018", "[ドライラン] コピー予定: %s (%s)").c_str(), rel.c_str(), format_bytes(e.size).c_str()));
            st_.files_copied++;
            st_.bytes_copied += e.size;
            return;
        }
        if (!ensure()) return;
        std::string remote = join_remote(remote_root_, rel);
        SmbFile f;
        if (!client_.open_read(remote, f)) {
            log_.error(tr("sync.019", "読み込み不可: ") + rel + " - " + client_.error());
            st_.errors++;
            return;
        }
        std::string tmp = local_path + kTmpSuffix;
        std::string err;
        LocalFile lf;
        if (!lf.create(tmp, err)) {
            log_.error(err);
            st_.errors++;
            client_.close_file(f);
            return;
        }
        std::string werr;
        bool disk_full = false;
        cur_bytes_ = 0;
        bool ok = client_.read_all(f, [&](const uint8_t* p, size_t n) {
            if (!lf.write(p, n, werr)) { disk_full = lf.disk_full; return false; }
            cur_bytes_ += n;
            tick();
            return true;
        }, opt_.cancel);
        cur_bytes_ = 0;
        if (ok) lf.set_times(f.ctime, f.mtime);
        lf.close();
        if (client_.connected()) client_.close_file(f);
        if (!ok) {
            fs_delete_file(tmp);
            if (can_retry && werr.empty() && !client_.connected() && !cancelled()) { retry = true; return; }
            if (!werr.empty()) log_.error(tr("sync.020", "コピー失敗: ") + rel + " - " + werr);
            else log_.error(tr("sync.020", "コピー失敗: ") + rel + " - " + client_.error());
            st_.errors++;
            if (disk_full) abort(tr("sync.021", "保存先の空き容量が不足しています"));
            return;
        }
        if (!fs_replace(tmp, local_path, err)) {
            fs_delete_file(tmp);
            log_.error(err);
            st_.errors++;
            return;
        }
        st_.files_copied++;
        st_.bytes_copied += f.size;
        log_.detail(fmt(tr("sync.022", "コピー: %s (%s)").c_str(), rel.c_str(), format_bytes(f.size).c_str()));
        tick();
    }

    void sync_dir(const std::string& rel, bool top) {
        if (cancelled()) return;
        st_.dirs++;
        tick();
        std::string remote = join_remote(remote_root_, rel);
        std::string local = rel.empty() ? local_root_ : fs_join(local_root_, rel);

        std::vector<SmbEntry> rlist;
        bool listed = false;
        for (int i = 0; i < 2 && !listed; i++) {
            if (!ensure()) return;
            listed = client_.list_dir(remote, rlist);
            if (!listed && client_.connected()) break; // 接続は生きている（権限等）→再試行しない
        }
        if (!listed) {
            log_.error(tr("sync.023", "フォルダ一覧取得失敗: ") + (rel.empty() ? std::string("\\") : rel) + " - " + client_.error());
            st_.errors++;
            return;
        }

        std::string err;
        if (!opt_.dry_run && !fs_mkdirs(local, err)) {
            log_.error(err);
            st_.errors++;
            return;
        }
        std::vector<LocalEntry> llist;
        bool local_ok = fs_list(local, llist, err);
        if (!local_ok) { log_.error(tr("sync.024", "保存先の一覧取得失敗: ") + err); st_.errors++; }
        std::map<std::string, LocalEntry> lmap;
        for (auto& l : llist) lmap[fold_case(l.name)] = l;

        std::set<std::string> rnames;
        std::vector<SmbEntry> subdirs;
        for (auto& e : rlist) {
            if (cancelled()) return;
            std::string crel = join_remote(rel, e.name);
            if (excluded(e.name, crel)) continue;
            std::string key = fold_case(e.name);
            if (top && !gen_mode_ && job_.move_deleted && key == fold_case(job_.deleted_folder)) {
                log_.warn(tr("sync.025", "リモートに退避フォルダと同名の「") + e.name + tr("sync.026", "」があるためスキップしました"));
                continue;
            }
            if (rnames.count(key)) {
                log_.warn(tr("sync.027", "大文字小文字だけが異なる同名項目のためスキップ: ") + crel);
                continue;
            }
            rnames.insert(key);
            if (e.attrs & FILE_ATTRIBUTE_REPARSE_POINT_) continue; // シンボリックリンク/ジャンクションは辿らない
            std::string lpath = fs_join(local, e.name);
            auto it = lmap.find(key);
            if (e.is_dir()) {
                if (it != lmap.end() && !it->second.is_dir) move_to_deleted(crel, lpath, false);
                subdirs.push_back(e);
                continue;
            }
            st_.files_seen++;
            tick();
            if (it != lmap.end()) {
                const LocalEntry& l = it->second;
                if (l.is_dir) {
                    move_to_deleted(crel, lpath, true);
                } else {
                    uint64_t d = l.mtime > e.mtime ? l.mtime - e.mtime : e.mtime - l.mtime;
                    if (l.size == e.size && d <= tol_) continue; // 変更なし
                }
            }
            copy_file(crel, lpath, e);
            if (aborted_) return;
        }

        for (auto& d : subdirs) {
            if (cancelled()) return;
            sync_dir(join_remote(rel, d.name), false);
        }
        if (aborted_) return;

        // NAS側に無くなったものを退避
        if (!local_ok) return;
        bool guard = top && rnames.empty();
        for (auto& l : llist) {
            if (cancelled()) return;
            std::string key = fold_case(l.name);
            if (top && !gen_mode_ && key == fold_case(job_.deleted_folder)) continue;
            std::string lpath = fs_join(local, l.name);
            if (!l.is_dir && is_tmp(l.name)) {
                if (!opt_.dry_run) fs_delete_file(lpath); // 前回中断時の残骸
                continue;
            }
            if (rnames.count(key)) continue;
            std::string crel = join_remote(rel, l.name);
            if (excluded(l.name, crel)) continue;
            if (!job_.move_deleted && !gen_mode_) continue;
            if (guard) {
                log_.warn(tr("sync.028", "リモートフォルダが空のため、安全のため退避処理を行いませんでした（NAS側の異常の可能性）"));
                return;
            }
            move_to_deleted(crel, lpath, l.is_dir);
        }
    }

    // 世代フォルダ名: 2026-12-18_0750（年-月-日_時分）。旧形式 2026-12-18 も世代として扱う
    static bool is_gen_name(const std::string& n) {
        if (n.size() != 10 && n.size() != 15) return false;
        if (n[4] != '-' || n[7] != '-') return false;
        for (int i : {0, 1, 2, 3, 5, 6, 8, 9}) if (n[i] < '0' || n[i] > '9') return false;
        if (n.size() == 15) {
            if (n[10] != '_') return false;
            for (int i = 11; i < 15; i++) if (n[i] < '0' || n[i] > '9') return false;
        }
        return true;
    }

    std::vector<std::string> list_generations() {
        std::vector<std::string> gens;
        std::vector<LocalEntry> list;
        std::string err;
        if (fs_list(gen_base_, list, err))
            for (auto& e : list) if (e.is_dir && is_gen_name(e.name)) gens.push_back(e.name);
        std::sort(gens.begin(), gens.end());
        return gens;
    }

    // 今回の世代フォルダを用意する（実行のたびに新しい世代を作り、直前の世代を引き継ぐ）
    bool prepare_generation() {
        std::string name = format_local_time(filetime_now(), "Y-M-D_hm");
        gen_name_ = name;
        std::vector<std::string> gens = list_generations();
        std::string prev = gens.empty() ? "" : gens.back();
        local_root_ = fs_join(gen_base_, name);
        if (prev == name) {
            // 同じ分のうちに再実行した場合は、その世代を更新する
            log_.info(fmt(tr("gen.005", "世代 %s に同期します（同じ時刻の世代を更新）").c_str(), name.c_str()));
            return true;
        }
        if (prev > name) {
            log_.warn(fmt(tr("gen.006", "未来の日付の世代 %s があります（PCの時計を確認してください）").c_str(), prev.c_str()));
        }
        if (opt_.dry_run) {
            if (!prev.empty()) local_root_ = fs_join(gen_base_, prev);
            log_.info(fmt(tr("gen.007", "[ドライラン] 新しい世代 %s を作成予定（前の世代: %s）").c_str(), name.c_str(),
                          prev.empty() ? "-" : prev.c_str()));
            return true;
        }
        std::string err;
        if (prev.empty()) {
            if (!fs_mkdirs(local_root_, err)) { log_.error(err); return false; }
            log_.info(fmt(tr("gen.008", "最初の世代 %s を作成します").c_str(), name.c_str()));
            return true;
        }
        uint64_t files = 0, copied = 0;
        auto t0 = std::chrono::steady_clock::now();
        if (!fs_clone_tree(fs_join(gen_base_, prev), local_root_, files, copied, err)) {
            log_.error(err);
            return false;
        }
        double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        log_.info(fmt(tr("gen.009", "新しい世代 %s を作成（前の世代 %s から %llu 件を引き継ぎ、うちコピー %llu 件、%.1f 秒）").c_str(),
                      name.c_str(), prev.c_str(), (unsigned long long)files, (unsigned long long)copied, sec));
        return true;
    }

    // 残す世代数を超えた古い世代を削除する
    void prune_generations() {
        std::vector<std::string> gens = list_generations();
        std::string cur = gen_name_;
        size_t keep = (size_t)job_.generations;
        while (gens.size() > keep) {
            std::string old = gens.front();
            gens.erase(gens.begin());
            if (old == cur) continue;
            if (fs_remove_tree(fs_join(gen_base_, old))) log_.info(tr("gen.010", "古い世代を削除: ") + old);
            else log_.warn(tr("gen.011", "古い世代を削除できませんでした: ") + old);
        }
    }

    void cleanup_deleted() {
        std::vector<LocalEntry> list;
        std::string err;
        if (!fs_list(deleted_root_, list, err)) return;
        std::string cutoff = format_local_time(filetime_now() - (uint64_t)job_.deleted_keep_days * 864000000000ULL, "Y-M-D_hms");
        for (auto& e : list) {
            if (!e.is_dir || e.name.size() != cutoff.size() || e.name[4] != '-' || e.name[10] != '_') continue;
            if (e.name < cutoff) {
                if (fs_remove_tree(fs_join(deleted_root_, e.name))) log_.info(tr("sync.029", "保持期間を過ぎた退避フォルダを削除: ") + e.name);
                else log_.warn(tr("sync.030", "退避フォルダを削除できませんでした: ") + e.name);
            }
        }
    }

    const Job& job_;
    Logger& log_;
    SyncOptions opt_;
    SyncStats& st_;
    Smb2Client client_;
    SmbOptions so_;
    std::string remote_root_, local_root_, deleted_root_, deleted_base_;
    uint64_t tol_ = 0;
    int reconnects_ = 0;
    bool aborted_ = false;
    std::string abort_reason_;
    std::chrono::steady_clock::time_point start_, last_tick_;
    uint64_t cur_bytes_ = 0;
    bool gen_mode_ = false;
    std::string gen_base_, gen_name_;
};

} // namespace

SyncResult run_job(const Job& job, Logger& log, const SyncOptions& opt, SyncStats& stats) {
    Syncer s(job, log, opt, stats);
    return s.run();
}

bool test_job(const Job& job, std::string& report) {
    std::string err;
    Job j = job;
    j.local_path = j.local_path.empty() ? "." : j.local_path; // 保存先未入力でも接続テストはできるように
    if (!validate_job(j, err)) { report = tr("sync.002", "設定エラー: ") + err; return false; }
    SmbOptions o = make_options(job);
    Smb2Client c;
    if (!c.connect(o)) { report = tr("sync.031", "接続/認証に失敗しました\r\n") + c.error(); return false; }
    report = tr("sync.032", "認証成功: ") + c.describe() + "\r\n";
    if (!c.tree_connect(job.share)) { report += c.error(); return false; }
    report += tr("sync.033", "共有「") + job.share + tr("sync.034", "」に接続しました\r\n");
    std::vector<SmbEntry> list;
    std::string rp = normalize_remote_path(job.remote_path);
    if (!c.list_dir(rp, list)) { report += c.error(); return false; }
    size_t files = 0, dirs = 0;
    for (auto& e : list) (e.is_dir() ? dirs : files)++;
    report += fmt(tr("sync.035", "フォルダ「\\%s」: フォルダ %zu 個・ファイル %zu 個（直下のみ）").c_str(), rp.c_str(), dirs, files);
    c.disconnect();
    return true;
}

} // namespace sn
