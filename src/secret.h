// SmbNinja - パスワードの保護（Windows: DPAPI マシン単位）
#pragma once
#include <string>

namespace sn {

// 平文 → "dpapi:BASE64"（Windows）/ "plain:..."（その他）
std::string protect_secret(const std::string& plain);
// 保存形式 → 平文。"dpapi:" / "plain:" / 接頭辞なし（平文として扱う）
bool unprotect_secret(const std::string& stored, std::string& plain, std::string& err);

} // namespace sn
