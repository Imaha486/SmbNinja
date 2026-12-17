// SmbNinja - POSIX用エントリポイント（開発・テスト用。Windows版は main_win.cpp）
#if !defined(_WIN32)
#include "app.h"

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    bool handled;
    int r = sn::cli_main(args, handled);
    if (!handled) { sn::console_write(sn::usage_text()); return 2; }
    return r;
}
#endif
