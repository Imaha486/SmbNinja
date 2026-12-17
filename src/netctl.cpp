// SmbNinja - ネットワークアダプタ制御の実装（SetupAPI / IP Helper）
#include "netctl.h"
#include "i18n.h"
#include "util.h"

#include <chrono>
#include <thread>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <cfgmgr32.h>
#  include <iphlpapi.h>
#  include <setupapi.h>
#  include <initguid.h>
#  include <devguid.h>
#endif

namespace sn {

#if defined(_WIN32)

namespace {

std::string narrow(const wchar_t* w) {
    std::u16string u;
    for (; w && *w; w++) u.push_back((char16_t)*w);
    return u16_to_utf8(u);
}
std::wstring widen(const std::string& s) {
    std::u16string u = utf8_to_u16(s);
    return std::wstring(u.begin(), u.end());
}

std::string reg_string(HKEY root, const std::wstring& sub, const wchar_t* value) {
    wchar_t buf[512] = {};
    DWORD size = sizeof(buf) - sizeof(wchar_t);
    if (RegGetValueW(root, sub.c_str(), value, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS) return "";
    return narrow(buf);
}

std::string win_err(DWORD e) {
    wchar_t* buf = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0,
                   (LPWSTR)&buf, 0, nullptr);
    std::string s = buf ? trim(narrow(buf)) : "";
    if (buf) LocalFree(buf);
    return fmt("%s (%lu)", s.c_str(), (unsigned long)e);
}

// 各ネットワーク機器を列挙し、fn(デバイス情報セット, デバイス, GUID) を呼ぶ。fn が true を返したら終了
template <class F>
void each_net_device(F fn) {
    HDEVINFO hdi = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (hdi == INVALID_HANDLE_VALUE) return;
    SP_DEVINFO_DATA dev = {sizeof dev};
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hdi, i, &dev); i++) {
        HKEY k = SetupDiOpenDevRegKey(hdi, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if (k == INVALID_HANDLE_VALUE) continue;
        wchar_t guid[64] = {};
        DWORD size = sizeof(guid) - sizeof(wchar_t);
        LONG r = RegGetValueW(k, nullptr, L"NetCfgInstanceId", RRF_RT_REG_SZ, nullptr, guid, &size);
        RegCloseKey(k);
        if (r != ERROR_SUCCESS) continue;
        if (fn(hdi, dev, narrow(guid))) break;
    }
    SetupDiDestroyDeviceInfoList(hdi);
}

bool dev_enabled(DEVINST inst) {
    ULONG status = 0, problem = 0;
    if (CM_Get_DevNode_Status(&status, &problem, inst, 0) != CR_SUCCESS) return false;
    return !(problem == CM_PROB_DISABLED || problem == CM_PROB_HARDWARE_DISABLED);
}

} // namespace

std::vector<NetAdapter> netctl_list() {
    std::vector<NetAdapter> out;
    each_net_device([&](HDEVINFO hdi, SP_DEVINFO_DATA& dev, const std::string& guid) {
        std::wstring conn = L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\" +
                            widen(guid) + L"\\Connection";
        std::string name = reg_string(HKEY_LOCAL_MACHINE, conn, L"Name");
        if (name.empty()) return false; // 接続名の無い仮想ミニポート等は除外
        wchar_t desc[512] = {};
        if (!SetupDiGetDeviceRegistryPropertyW(hdi, &dev, SPDRP_FRIENDLYNAME, nullptr, (PBYTE)desc, sizeof desc - 2, nullptr))
            SetupDiGetDeviceRegistryPropertyW(hdi, &dev, SPDRP_DEVICEDESC, nullptr, (PBYTE)desc, sizeof desc - 2, nullptr);
        NetAdapter a;
        a.guid = guid;
        a.name = name;
        a.desc = narrow(desc);
        a.enabled = dev_enabled(dev.DevInst);
        out.push_back(a);
        return false;
    });
    return out;
}

bool netctl_is_enabled(const std::string& guid, bool& enabled, std::string& err) {
    bool found = false;
    each_net_device([&](HDEVINFO, SP_DEVINFO_DATA& dev, const std::string& g) {
        if (fold_case(g) != fold_case(guid)) return false;
        found = true;
        enabled = dev_enabled(dev.DevInst);
        return true;
    });
    if (!found) err = tr("net2.001", "指定したネットワークアダプタが見つかりません（全体設定で選び直してください）");
    return found;
}

bool netctl_set_enabled(const std::string& guid, bool enable, std::string& err) {
    bool found = false, ok = false;
    each_net_device([&](HDEVINFO hdi, SP_DEVINFO_DATA& dev, const std::string& g) {
        if (fold_case(g) != fold_case(guid)) return false;
        found = true;
        SP_PROPCHANGE_PARAMS p = {};
        p.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        p.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        p.StateChange = enable ? DICS_ENABLE : DICS_DISABLE;
        p.Scope = DICS_FLAG_GLOBAL;
        p.HwProfile = 0;
        if (!SetupDiSetClassInstallParamsW(hdi, &dev, &p.ClassInstallHeader, sizeof p) ||
            !SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, hdi, &dev)) {
            DWORD e = GetLastError();
            err = (e == ERROR_ACCESS_DENIED || e == 0xE0000228 /*ERROR_ACCESS_DENIED(SetupAPI)*/)
                      ? tr("net2.002", "ネットワークアダプタを切り替えるには管理者権限が必要です（サービスで実行するか、タスクで「最上位の特権で実行する」にしてください）")
                      : tr("net2.003", "ネットワークアダプタを切り替えられません: ") + win_err(e);
        } else {
            ok = true;
        }
        return true;
    });
    if (!found) err = tr("net2.001", "指定したネットワークアダプタが見つかりません（全体設定で選び直してください）");
    return ok;
}

bool netctl_wait_ready(const std::string& guid, int timeout_sec, const std::atomic<bool>* cancel, std::string& err) {
    auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        ULONG size = 32768;
        std::vector<uint8_t> buf(size);
        ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        ULONG r = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &size);
        if (r == ERROR_BUFFER_OVERFLOW) {
            buf.resize(size);
            r = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &size);
        }
        if (r == NO_ERROR) {
            for (auto a = (PIP_ADAPTER_ADDRESSES)buf.data(); a; a = a->Next) {
                if (fold_case(a->AdapterName) != fold_case(guid)) continue;
                if (a->OperStatus != IfOperStatusUp) break;
                for (auto u = a->FirstUnicastAddress; u; u = u->Next) {
                    auto sin = (sockaddr_in*)u->Address.lpSockaddr;
                    if (sin->sin_family != AF_INET) continue;
                    uint32_t ip = ntohl(sin->sin_addr.s_addr);
                    if ((ip >> 16) == 0xA9FE) continue; // 169.254.x.x（DHCP未取得）
                    if (u->DadState != IpDadStatePreferred) continue;
                    std::this_thread::sleep_for(std::chrono::seconds(2)); // 経路が安定するまで少し待つ
                    return true;
                }
                break;
            }
        }
        if (cancel && cancel->load()) { err = tr("sync.014", "ユーザーにより中止されました"); return false; }
        if (std::chrono::steady_clock::now() - t0 > std::chrono::seconds(timeout_sec)) {
            err = fmt(tr("net2.004", "ネットワークアダプタを有効にしましたが、%d 秒以内に通信できる状態になりませんでした").c_str(), timeout_sec);
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

#else  // ---------------------------------------------------------------- 非Windows（テスト用ビルド）

std::vector<NetAdapter> netctl_list() { return {}; }
bool netctl_is_enabled(const std::string&, bool& enabled, std::string& err) { enabled = true; err = "not supported"; return false; }
bool netctl_set_enabled(const std::string&, bool, std::string& err) { err = "network control is only available on Windows"; return false; }
bool netctl_wait_ready(const std::string&, int, const std::atomic<bool>*, std::string&) { return true; }

#endif

} // namespace sn
