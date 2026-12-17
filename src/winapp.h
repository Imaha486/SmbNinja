// SmbNinja - Windows専用部分（GUI・サービス）の共通宣言
#pragma once
#if defined(_WIN32)
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace sn {

std::wstring W(const std::string& utf8);
std::string U(const std::wstring& w);

// サービス
int service_entry();                 // /service（SCMから起動される）
int service_install(bool from_gui);  // /install
int service_uninstall(bool from_gui);// /uninstall
std::wstring service_state_text();   // 画面表示用の状態
bool is_elevated();
// 管理者として自分自身を引数付きで起動し、終了コードを返す（-1=キャンセル）
int run_elevated_self(const std::wstring& args, HWND owner);

int gui_main(HINSTANCE inst);

} // namespace sn
#endif
