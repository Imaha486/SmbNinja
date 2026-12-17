// SmbNinja - TLS クライアント実装（Windows SChannel）
#include "tls.h"
#include "i18n.h"
#include "util.h"

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef SECURITY_WIN32
#    define SECURITY_WIN32
#  endif
#  include <windows.h>
#  include <schannel.h>
#  include <security.h>
#  include <sspi.h>
#endif

namespace sn {

#if defined(_WIN32)

struct TlsClient::Impl {
    TcpSocket* sock = nullptr;
    CredHandle cred = {};
    CtxtHandle ctx = {};
    bool have_cred = false, have_ctx = false;
    SecPkgContext_StreamSizes sizes = {};
    std::vector<uint8_t> enc; // 受信済みで未復号のデータ
    std::wstring host;

    ~Impl() {
        if (have_ctx) DeleteSecurityContext(&ctx);
        if (have_cred) FreeCredentialsHandle(&cred);
    }

    bool read_more(std::string& err) {
        uint8_t buf[16384];
        int n = sock->recv_some(buf, sizeof buf, err);
        if (n <= 0) return false;
        enc.insert(enc.end(), buf, buf + n);
        return true;
    }

    static std::string sec_err(SECURITY_STATUS ss) {
        switch ((unsigned long)ss) {
        case 0x80090325: return "SEC_E_UNTRUSTED_ROOT"; // 信頼されていない証明書
        case 0x80090322: return "SEC_E_WRONG_PRINCIPAL"; // 証明書のホスト名が違う
        case 0x80090328: return "SEC_E_CERT_EXPIRED";
        case 0x80090331: return "SEC_E_ALGORITHM_MISMATCH";
        case 0x80090308: return "SEC_E_INVALID_TOKEN";
        default: return fmt("0x%08lX", (unsigned long)ss);
        }
    }
};

TlsClient::TlsClient() : p_(new Impl) {}
TlsClient::~TlsClient() {}

bool TlsClient::handshake(TcpSocket& sock, const std::string& host, bool verify_cert, std::string& err) {
    Impl& s = *p_;
    s.sock = &sock;
    std::u16string uh = utf8_to_u16(host);
    s.host.assign(uh.begin(), uh.end());

    SCHANNEL_CRED sc = {};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_DEFAULT_CREDS |
                 (verify_cert ? SCH_CRED_AUTO_CRED_VALIDATION : (SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_SERVERNAME_CHECK));
    TimeStamp expiry;
    SECURITY_STATUS ss = AcquireCredentialsHandleW(nullptr, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, nullptr, &sc, nullptr,
                                                   nullptr, &s.cred, &expiry);
    if (ss != SEC_E_OK) { err = tr("tls.001", "TLSの初期化に失敗しました: ") + Impl::sec_err(ss); return false; }
    s.have_cred = true;

    const DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                        ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR;
    DWORD attrs = 0;
    SecBuffer outb = {0, SECBUFFER_TOKEN, nullptr};
    SecBufferDesc outd = {SECBUFFER_VERSION, 1, &outb};
    ss = InitializeSecurityContextW(&s.cred, nullptr, (SEC_WCHAR*)s.host.c_str(), flags, 0, 0, nullptr, 0, &s.ctx, &outd,
                                    &attrs, &expiry);
    if (ss != SEC_I_CONTINUE_NEEDED) { err = tr("tls.002", "TLSハンドシェイクに失敗しました: ") + Impl::sec_err(ss); return false; }
    s.have_ctx = true;
    if (outb.cbBuffer && outb.pvBuffer) {
        bool ok = sock.send_all((const uint8_t*)outb.pvBuffer, outb.cbBuffer, err);
        FreeContextBuffer(outb.pvBuffer);
        if (!ok) return false;
    }

    bool need_more = true;
    for (int guard = 0; guard < 100; guard++) {
        if (need_more || s.enc.empty()) {
            if (!s.read_more(err)) return false;
        }
        need_more = false;
        SecBuffer inb[2] = {{(unsigned long)s.enc.size(), SECBUFFER_TOKEN, s.enc.data()}, {0, SECBUFFER_EMPTY, nullptr}};
        SecBufferDesc ind = {SECBUFFER_VERSION, 2, inb};
        outb = {0, SECBUFFER_TOKEN, nullptr};
        ss = InitializeSecurityContextW(&s.cred, &s.ctx, (SEC_WCHAR*)s.host.c_str(), flags, 0, 0, &ind, 0, nullptr, &outd,
                                        &attrs, &expiry);
        if (ss == SEC_E_INCOMPLETE_MESSAGE) { need_more = true; continue; }
        if (outb.cbBuffer && outb.pvBuffer) {
            bool ok = sock.send_all((const uint8_t*)outb.pvBuffer, outb.cbBuffer, err);
            FreeContextBuffer(outb.pvBuffer);
            if (!ok) return false;
        }
        // 余ったデータ（次のレコード）を残す
        std::vector<uint8_t> extra;
        if (inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer > 0)
            extra.assign(s.enc.end() - inb[1].cbBuffer, s.enc.end());
        if (ss == SEC_E_OK) {
            s.enc.swap(extra);
            ss = QueryContextAttributesW(&s.ctx, SECPKG_ATTR_STREAM_SIZES, &s.sizes);
            if (ss != SEC_E_OK) { err = tr("tls.002", "TLSハンドシェイクに失敗しました: ") + Impl::sec_err(ss); return false; }
            return true;
        }
        if (ss == SEC_I_CONTINUE_NEEDED) {
            s.enc.swap(extra);
            if (s.enc.empty()) need_more = true;
            continue;
        }
        if (ss == SEC_I_INCOMPLETE_CREDENTIALS) {
            // クライアント証明書の要求。証明書なしで続行する
            s.enc.swap(extra);
            continue;
        }
        if (ss == (SECURITY_STATUS)0x80090325L || ss == (SECURITY_STATUS)0x80090322L)
            err = tr("tls.003", "メールサーバーの証明書を検証できません（自己署名やホスト名違いの場合は「証明書を検証しない」を有効にしてください）: ") + Impl::sec_err(ss);
        else
            err = tr("tls.002", "TLSハンドシェイクに失敗しました: ") + Impl::sec_err(ss);
        return false;
    }
    err = tr("tls.002", "TLSハンドシェイクに失敗しました: ") + "loop";
    return false;
}

bool TlsClient::send(const std::string& data, std::string& err) {
    Impl& s = *p_;
    size_t off = 0;
    while (off < data.size()) {
        size_t n = data.size() - off;
        if (n > s.sizes.cbMaximumMessage) n = s.sizes.cbMaximumMessage;
        std::vector<uint8_t> buf(s.sizes.cbHeader + n + s.sizes.cbTrailer);
        memcpy(buf.data() + s.sizes.cbHeader, data.data() + off, n);
        SecBuffer b[4] = {{s.sizes.cbHeader, SECBUFFER_STREAM_HEADER, buf.data()},
                          {(unsigned long)n, SECBUFFER_DATA, buf.data() + s.sizes.cbHeader},
                          {s.sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, buf.data() + s.sizes.cbHeader + n},
                          {0, SECBUFFER_EMPTY, nullptr}};
        SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
        SECURITY_STATUS ss = EncryptMessage(&s.ctx, 0, &d, 0);
        if (ss != SEC_E_OK) { err = tr("tls.004", "TLSの暗号化に失敗しました: ") + Impl::sec_err(ss); return false; }
        if (!s.sock->send_all(buf.data(), b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer, err)) return false;
        off += n;
    }
    return true;
}

bool TlsClient::recv_some(std::string& out, std::string& err) {
    Impl& s = *p_;
    for (int guard = 0; guard < 10000; guard++) {
        if (!s.enc.empty()) {
            SecBuffer b[4] = {{(unsigned long)s.enc.size(), SECBUFFER_DATA, s.enc.data()},
                              {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}, {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
            SECURITY_STATUS ss = DecryptMessage(&s.ctx, &d, 0, nullptr);
            if (ss == SEC_E_OK) {
                size_t before = out.size();
                std::vector<uint8_t> extra;
                for (auto& x : b) {
                    if (x.BufferType == SECBUFFER_DATA && x.cbBuffer) out.append((const char*)x.pvBuffer, x.cbBuffer);
                    if (x.BufferType == SECBUFFER_EXTRA && x.cbBuffer) extra.assign((uint8_t*)x.pvBuffer, (uint8_t*)x.pvBuffer + x.cbBuffer);
                }
                s.enc.swap(extra);
                if (out.size() > before) return true;
                continue;
            }
            if (ss == SEC_I_CONTEXT_EXPIRED) { err = tr("net.006", "サーバーが接続を閉じました"); return false; }
            if (ss != SEC_E_INCOMPLETE_MESSAGE) { err = tr("tls.005", "TLSの復号に失敗しました: ") + Impl::sec_err(ss); return false; }
        }
        if (!s.read_more(err)) return false;
    }
    err = tr("tls.005", "TLSの復号に失敗しました: ") + "loop";
    return false;
}

void TlsClient::shutdown() {}

#else  // ---------------------------------------------------------------- 非Windows（テスト用ビルド）

struct TlsClient::Impl {};
TlsClient::TlsClient() : p_(new Impl) {}
TlsClient::~TlsClient() {}
bool TlsClient::handshake(TcpSocket&, const std::string&, bool, std::string& err) {
    err = "TLS is only available in the Windows build";
    return false;
}
bool TlsClient::send(const std::string&, std::string& err) { err = "TLS unavailable"; return false; }
bool TlsClient::recv_some(std::string&, std::string& err) { err = "TLS unavailable"; return false; }
void TlsClient::shutdown() {}

#endif

} // namespace sn
