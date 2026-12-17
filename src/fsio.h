// SmbNinja - ローカルファイルシステム操作（保存先側）
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace sn {

struct LocalEntry {
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
    uint64_t mtime = 0; // FILETIME
    uint32_t attrs = 0;
};

char fs_sep();
std::string fs_join(const std::string& a, const std::string& b);
std::string fs_parent(const std::string& p);
std::string fs_native(const std::string& p); // 区切り文字をOS標準に
bool fs_list(const std::string& dir, std::vector<LocalEntry>& out, std::string& err);
bool fs_is_dir(const std::string& p);
bool fs_mkdirs(const std::string& dir, std::string& err);
bool fs_replace(const std::string& tmp, const std::string& dst, std::string& err);
bool fs_delete_file(const std::string& p);
bool fs_move(const std::string& src, const std::string& dst, std::string& err); // 親フォルダを作成し、衝突時は別名
bool fs_remove_tree(const std::string& p);
// src フォルダの中身を dst に複製する。ファイルはハードリンク（NTFS）で作り、
// 使えないファイルシステム（FAT/exFAT等）ではコピーする。files/links は件数の報告用
bool fs_clone_tree(const std::string& src, const std::string& dst, uint64_t& files, uint64_t& copied, std::string& err);
uint64_t fs_time_tolerance(const std::string& root); // 100ns単位の許容誤差
std::string exe_dir();
// 保存先パスを絶対パスに解決する。
//   .\backup  backup  ..\x  … SmbNinja.exe のあるフォルダからの相対パス
//   \backup             … SmbNinja.exe と同じドライブのルートから
// あわせて . と .. を取り除く（長いパス表記 \\?\ では . / .. が使えないため）
std::string fs_resolve(const std::string& path);
bool fs_read_all(const std::string& path, std::string& out);
bool fs_write_all(const std::string& path, const std::string& data, std::string& err); // 一時ファイル経由で置き換え
bool fs_exists(const std::string& path);
uint64_t fs_mtime(const std::string& path);

class LocalFile {
public:
    LocalFile();
    ~LocalFile();
    bool create(const std::string& path, std::string& err);
    bool write(const uint8_t* p, size_t n, std::string& err);
    bool set_times(uint64_t ctime, uint64_t mtime);
    void close();
    bool disk_full = false;
private:
    void* h_;
    std::string path_;          // POSIX実装用
    uint64_t pending_mtime_ = 0; // POSIX実装用
};

} // namespace sn
