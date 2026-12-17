// SmbNinja - パスワード保護実装
#include "secret.h"
#include "util.h"
#include "i18n.h"

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <wincrypt.h>
#endif

namespace sn {

#if defined(_WIN32)
static const char kEntropy[] = "SmbNinja-v1";
#endif

std::string protect_secret(const std::string& plain) {
#if defined(_WIN32)
    DATA_BLOB in{(DWORD)plain.size(), (BYTE*)plain.data()};
    DATA_BLOB ent{(DWORD)(sizeof kEntropy - 1), (BYTE*)kEntropy};
    DATA_BLOB out{};
    // マシン単位: サービス（SYSTEM）とログオンユーザーの両方で復号できる
    if (CryptProtectData(&in, L"SmbNinja", &ent, nullptr, nullptr,
                         CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        Bytes b(out.pbData, out.pbData + out.cbData);
        LocalFree(out.pbData);
        return "dpapi:" + base64_encode(b);
    }
#endif
    return "plain:" + plain;
}

bool unprotect_secret(const std::string& stored, std::string& plain, std::string& err) {
    if (stored.rfind("plain:", 0) == 0) { plain = stored.substr(6); return true; }
    if (stored.rfind("dpapi:", 0) == 0) {
#if defined(_WIN32)
        Bytes b;
        if (!base64_decode(stored.substr(6), b)) { err = tr("sec.001", "パスワード欄の形式が不正です"); return false; }
        DATA_BLOB in{(DWORD)b.size(), b.data()};
        DATA_BLOB ent{(DWORD)(sizeof kEntropy - 1), (BYTE*)kEntropy};
        DATA_BLOB out{};
        if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
            err = tr("sec.002", "パスワードを復号できません（別のPCで作った設定ファイルの可能性。パスワードを入れ直してください）");
            return false;
        }
        plain.assign((const char*)out.pbData, out.cbData);
        SecureZeroMemory(out.pbData, out.cbData);
        LocalFree(out.pbData);
        return true;
#else
        err = tr("sec.003", "dpapi形式はWindowsでのみ復号できます");
        return false;
#endif
    }
    plain = stored;
    return true;
}

} // namespace sn
