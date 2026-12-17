// SmbNinja - 多言語対応
// 文字列は tr("キー", "日本語の既定文") で取得する。language\<コード>.lng にキーがあればその訳を返す。
#pragma once
#include <string>
#include <vector>

namespace sn {

struct LangInfo {
    std::string code; // ファイル名（拡張子なし）: ja, en, ko, zh-CN ...
    std::string name; // 表示名（その言語での名前）: 日本語, English ...
};

std::string tr(const char* key, const char* def);
std::wstring trw(const char* key, const char* def);

// language\<code>.lng を読み込む。code が空なら OS の表示言語から自動で選ぶ。
// 見つからなければ組み込みの日本語のまま。戻り値: 実際に使っている言語コード
std::string i18n_load(const std::string& code);
std::string i18n_current();
std::vector<LangInfo> i18n_list();
std::string i18n_language_dir();
std::string i18n_auto_code(); // OSの表示言語に合う言語コード（ファイルがあるもの）

} // namespace sn
