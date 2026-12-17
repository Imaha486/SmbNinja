// SmbNinja - Windows用エントリポイント（GUI／コマンドライン／サービス）
#if defined(_WIN32)
#include "app.h"
#include "util.h"
#include "winapp.h"
#include "i18n.h"

#include <shellapi.h>

namespace sn {

std::wstring W(const std::string& utf8) {
    std::u16string u = utf8_to_u16(utf8);
    return std::wstring(u.begin(), u.end());
}

std::string U(const std::wstring& w) {
    return u16_to_utf8(std::u16string(w.begin(), w.end()));
}

} // namespace sn

using namespace sn;

// GUIサブシステムのEXEでも、コマンドプロンプトから実行したときは親のコンソールに出力する
static void attach_parent_console() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) return; // リダイレクト済み
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
        if (out != INVALID_HANDLE_VALUE) {
            SetStdHandle(STD_OUTPUT_HANDLE, out);
            SetStdHandle(STD_ERROR_HANDLE, out);
            console_write("\r\n");
        }
    }
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> args;
    for (int i = 1; i < argc; i++) args.push_back(U(argv[i]));
    LocalFree(argv);

    std::string first;
    if (!args.empty()) {
        first = args[0];
        for (auto& c : first) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (!first.empty() && first[0] == '-') first[0] = '/';
    }

    if (first == "/service") return service_entry();
    if (!first.empty()) init_language(default_config_path()); // /config 指定時は cli_main で読み直す
    if (first == "/install" || first == "/uninstall") {
        bool from_gui = args.size() > 1 && args[1] == "--from-gui";
        if (!from_gui) attach_parent_console();
        return first == "/install" ? service_install(from_gui) : service_uninstall(from_gui);
    }
    if (!args.empty()) {
        attach_parent_console();
        bool handled = false;
        int r = cli_main(args, handled);
        if (handled) return r;
        console_write(tr("main.001", "不明な引数です。\r\n\r\n") + usage_text());
        return 2;
    }
    return gui_main(inst);
}
#endif
