// SmbNinja - SMB2/SMB3 クライアント実装（MS-SMB2 準拠）
#include "smb2.h"
#include "i18n.h"

#include <algorithm>
#include <deque>
#include <map>

namespace sn {

namespace {
enum : uint16_t {
    SMB2_NEGOTIATE = 0, SMB2_SESSION_SETUP = 1, SMB2_LOGOFF = 2, SMB2_TREE_CONNECT = 3, SMB2_TREE_DISCONNECT = 4,
    SMB2_CREATE = 5, SMB2_CLOSE = 6, SMB2_READ = 8, SMB2_QUERY_DIRECTORY = 0x0E
};
const uint32_t SMB2_FLAGS_SERVER_TO_REDIR = 0x1, SMB2_FLAGS_ASYNC = 0x2, SMB2_FLAGS_SIGNED = 0x8;

const uint32_t STATUS_SUCCESS = 0, STATUS_PENDING = 0x103, STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016,
               STATUS_NO_MORE_FILES = 0x80000006, STATUS_END_OF_FILE = 0xC0000011;

const uint32_t CAP_DFS = 0x1, CAP_LARGE_MTU = 0x4, CAP_ENCRYPTION = 0x40;
const uint16_t SESSION_FLAG_IS_GUEST = 0x1, SESSION_FLAG_IS_NULL = 0x2, SESSION_FLAG_ENCRYPT_DATA = 0x4;
const uint32_t SHAREFLAG_ENCRYPT_DATA = 0x8000;

const uint16_t CIPHER_AES128_CCM = 1, CIPHER_AES128_GCM = 2, CIPHER_AES256_CCM = 3, CIPHER_AES256_GCM = 4;

const char* dialect_name(uint16_t d) {
    switch (d) {
    case 0x202: return "SMB 2.0.2";
    case 0x210: return "SMB 2.1";
    case 0x300: return "SMB 3.0";
    case 0x302: return "SMB 3.0.2";
    case 0x311: return "SMB 3.1.1";
    default: return "SMB ?";
    }
}
std::string cipher_name(uint16_t c) {
    switch (c) {
    case CIPHER_AES128_CCM: return "AES-128-CCM";
    case CIPHER_AES128_GCM: return "AES-128-GCM";
    case CIPHER_AES256_CCM: return "AES-256-CCM";
    case CIPHER_AES256_GCM: return "AES-256-GCM";
    default: return tr("smb.001", "なし");
    }
}
bool is_gcm(uint16_t c) { return c == CIPHER_AES128_GCM || c == CIPHER_AES256_GCM; }
} // namespace

std::string nt_status_text(uint32_t st) {
    switch (st) {
    case 0x00000000: return tr("smb.002", "成功");
    case 0xC000006D: return tr("smb.003", "ログオン失敗（ユーザー名またはパスワードが違います）");
    case 0xC000006E: return tr("smb.004", "アカウントの制限によりログオンできません");
    case 0xC000006F: return tr("smb.005", "ログオン可能な時間外です");
    case 0xC0000070: return tr("smb.006", "このワークステーションからのログオンは許可されていません");
    case 0xC0000071: return tr("smb.007", "パスワードの有効期限が切れています");
    case 0xC0000072: return tr("smb.008", "アカウントが無効になっています");
    case 0xC0000234: return tr("smb.009", "アカウントがロックされています");
    case 0xC0000224: return tr("smb.010", "パスワードの変更が必要です");
    case 0xC0000022: return tr("smb.011", "アクセスが拒否されました");
    case 0xC00000CC: return tr("smb.012", "共有名が見つかりません");
    case 0xC0000034: return tr("smb.013", "ファイル/フォルダが見つかりません");
    case 0xC000003A: return tr("smb.014", "パスが見つかりません");
    case 0xC0000033: return tr("smb.015", "パス名が不正です");
    case 0xC0000043: return tr("smb.016", "共有違反（他のプログラムが使用中）");
    case 0xC0000054: return tr("smb.017", "ファイルがロックされています");
    case 0xC00000BB: return tr("smb.018", "サーバーが要求をサポートしていません");
    case 0xC0000203: return tr("smb.019", "セッションが削除されました");
    case 0xC000035C: return tr("smb.020", "セッションの有効期限が切れました");
    case 0xC00000BA: return tr("smb.021", "対象はフォルダです");
    case 0xC0000103: return tr("smb.022", "対象はフォルダではありません");
    case 0xC0000011: return tr("smb.023", "ファイルの終端に達しました");
    case 0xC000000D: return tr("smb.024", "パラメータが不正です");
    case 0xC0000010: return tr("smb.025", "無効な要求です");
    case 0xC00000CA: return tr("smb.026", "ネットワークアクセスが拒否されました");
    case 0xC00000D0: return tr("smb.027", "要求が受け付けられませんでした");
    case 0xC0000205: return tr("smb.028", "サーバーのリソースが不足しています");
    case 0xC0000257: return tr("smb.029", "パスにDFSリンク（未対応）が含まれています");
    case 0xC0000016: return tr("smb.030", "追加の処理が必要");
    case 0x80000006: return tr("smb.031", "これ以上ファイルはありません");
    default: return tr("smb.032", "不明なエラー");
    }
}

Smb2Client::Smb2Client() {}
Smb2Client::~Smb2Client() { disconnect(); }

bool Smb2Client::fail(const std::string& msg) {
    error_ = msg;
    return false;
}

bool Smb2Client::fail_status(const std::string& what, uint32_t st) {
    status_ = st;
    error_ = fmt("%s: %s (0x%08X)", what.c_str(), nt_status_text(st).c_str(), st);
    return false;
}

std::string Smb2Client::describe() const {
    std::string s = dialect_name(dialect_);
    s += tr("smb.033", " / 署名: ");
    if (encrypt_) s += tr("smb.034", "（暗号化に含む）");
    else if (signing_) s += dialect_ >= 0x300 ? "AES-128-CMAC" : "HMAC-SHA256";
    else s += tr("smb.001", "なし");
    s += tr("smb.035", " / 暗号化: ");
    s += encrypt_ ? cipher_name(cipher_) : tr("smb.001", "なし");
    return s;
}

uint16_t Smb2Client::charge_for(size_t bytes) const {
    if (dialect_ == 0x202) return 0;
    if (!large_mtu_) return 1;
    if (bytes == 0) return 1;
    return (uint16_t)((bytes - 1) / 65536 + 1);
}

// ------------------------------------------------------------------ 送受信
bool Smb2Client::send_frame(const Bytes& msg) {
    uint8_t nb[4] = {0, (uint8_t)(msg.size() >> 16), (uint8_t)(msg.size() >> 8), (uint8_t)msg.size()};
    std::string err;
    // 小さなメッセージはまとめて1回で送る
    if (msg.size() < 65536) {
        Bytes all(nb, nb + 4);
        all.insert(all.end(), msg.begin(), msg.end());
        if (!sock_.send_all(all.data(), all.size(), err)) return fail(err);
        return true;
    }
    if (!sock_.send_all(nb, 4, err) || !sock_.send_all(msg.data(), msg.size(), err)) return fail(err);
    return true;
}

void Smb2Client::sign(Bytes& msg) {
    wr32(&msg[16], rd32(&msg[16]) | SMB2_FLAGS_SIGNED);
    memset(&msg[48], 0, 16);
    uint8_t sig[32];
    if (dialect_ >= 0x300) {
        aes_cmac(sign_aes_, msg.data(), msg.size(), sig);
    } else {
        hmac_sha256(session_key_, 16, msg.data(), msg.size(), sig);
    }
    memcpy(&msg[48], sig, 16);
}

bool Smb2Client::verify(const Bytes& msg) {
    Bytes copy = msg;
    uint8_t got[16];
    memcpy(got, &copy[48], 16);
    memset(&copy[48], 0, 16);
    uint8_t sig[32];
    if (dialect_ >= 0x300) aes_cmac(sign_aes_, copy.data(), copy.size(), sig);
    else hmac_sha256(session_key_, 16, copy.data(), copy.size(), sig);
    return const_time_equal(sig, got, 16);
}

bool Smb2Client::encrypt_msg(const Bytes& plain, Bytes& out) {
    out.assign(52, 0);
    out[0] = 0xFD; out[1] = 'S'; out[2] = 'M'; out[3] = 'B';
    uint8_t nonce[16] = {};
    nonce_counter_++;
    size_t nlen = is_gcm(cipher_) ? 12 : 11;
    size_t plen = nlen - 8;
    memcpy(nonce, nonce_prefix_, plen);
    wr64(nonce + plen, nonce_counter_);
    memcpy(&out[20], nonce, 16);
    wr32(&out[36], (uint32_t)plain.size());
    wr16(&out[40], 0);
    wr16(&out[42], 1);
    wr64(&out[44], session_id_);
    out.insert(out.end(), plain.begin(), plain.end());
    uint8_t tag[16];
    if (is_gcm(cipher_)) enc_gcm_->encrypt(nonce, &out[20], 32, out.data() + 52, plain.size(), tag);
    else aes_ccm_encrypt(enc_aes_, nonce, 11, &out[20], 32, out.data() + 52, plain.size(), tag);
    memcpy(&out[4], tag, 16);
    return true;
}

bool Smb2Client::decrypt_msg(const Bytes& in, Bytes& out) {
    if (in.size() < 52 + 64) return fail(tr("smb.036", "暗号化メッセージが短すぎます"));
    if (!cipher_ || !dec_aes_.valid()) return fail(tr("smb.037", "暗号化メッセージを受信しましたが鍵がありません"));
    uint32_t orig = rd32(&in[36]);
    if (orig != in.size() - 52) return fail(tr("smb.038", "暗号化メッセージの長さが不正です"));
    if (rd64(&in[44]) != session_id_) return fail(tr("smb.039", "暗号化メッセージのセッションIDが一致しません"));
    out.assign(in.begin() + 52, in.end());
    bool ok;
    if (is_gcm(cipher_)) ok = dec_gcm_->decrypt(&in[20], &in[20], 32, out.data(), out.size(), &in[4]);
    else ok = aes_ccm_decrypt(dec_aes_, &in[20], 11, &in[20], 32, out.data(), out.size(), &in[4]);
    if (!ok) return fail(tr("smb.040", "暗号化メッセージの認証に失敗しました（改ざんまたは鍵不一致）"));
    return true;
}

bool Smb2Client::send_msg(uint16_t cmd, const Bytes& body, uint16_t charge, uint64_t& mid, Bytes* raw) {
    if (!sock_.is_open()) return fail(tr("smb.041", "接続されていません"));
    if (dialect_ == 0x202) charge = 0;
    uint16_t need = charge ? charge : 1;
    if (credits_ < need) return fail(tr("smb.042", "サーバーから付与されたクレジットが不足しています"));
    mid = next_mid_;
    next_mid_ += need;
    credits_ -= need;

    Writer h;
    h.u8(0xFE); h.u8('S'); h.u8('M'); h.u8('B');
    h.u16(64);
    h.u16(charge);
    h.u32(0);
    h.u16(cmd);
    uint16_t req = (uint16_t)(credits_ < 256 ? 256 : need);
    h.u16(req);
    h.u32(0);
    h.u32(0);
    h.u64(mid);
    h.u32(0xFEFF);
    h.u32(cmd == SMB2_NEGOTIATE || cmd == SMB2_SESSION_SETUP ? 0 : tree_id_);
    h.u64(session_id_);
    h.zeros(16);
    h.raw(body);
    Bytes msg = std::move(h.b);

    if (session_ok_ && !encrypt_ && signing_ && cmd != SMB2_NEGOTIATE && cmd != SMB2_SESSION_SETUP) sign(msg);
    if (raw) *raw = msg;
    if (session_ok_ && encrypt_ && cmd != SMB2_NEGOTIATE && cmd != SMB2_SESSION_SETUP) {
        Bytes enc;
        encrypt_msg(msg, enc);
        return send_frame(enc);
    }
    return send_frame(msg);
}

bool Smb2Client::recv_msg(Msg& m) {
    for (;;) {
        uint8_t nb[4];
        std::string err;
        if (!sock_.recv_all(nb, 4, err)) return fail(err);
        size_t len = ((size_t)nb[1] << 16) | ((size_t)nb[2] << 8) | nb[3];
        if (nb[0] == 0x85) continue; // keep-alive
        if (nb[0] != 0) return fail(tr("smb.043", "不正なNetBIOSフレームを受信しました"));
        Bytes frame(len);
        if (len && !sock_.recv_all(frame.data(), len, err)) return fail(err);
        if (len < 4) return fail(tr("smb.044", "不正なメッセージを受信しました"));
        bool enc = false;
        if (frame[0] == 0xFD && frame[1] == 'S' && frame[2] == 'M' && frame[3] == 'B') {
            Bytes plain;
            if (!decrypt_msg(frame, plain)) { sock_.close(); return false; }
            frame.swap(plain);
            enc = true;
        }
        if (frame.size() < 64 || frame[0] != 0xFE || frame[1] != 'S' || frame[2] != 'M' || frame[3] != 'B') {
            sock_.close();
            return fail(tr("smb.045", "SMB2メッセージではない応答を受信しました（サーバーがSMB2/3に対応していない可能性があります）"));
        }
        m.cmd = rd16(&frame[12]);
        m.status = rd32(&frame[8]);
        m.flags = rd32(&frame[16]);
        m.mid = rd64(&frame[24]);
        m.encrypted = enc;
        credits_ += rd16(&frame[14]);
        if ((m.flags & SMB2_FLAGS_ASYNC) && m.status == STATUS_PENDING) continue; // 中間応答
        if (session_ok_ && encrypt_ && !enc) {
            sock_.close();
            return fail(tr("smb.046", "暗号化が必要な接続で暗号化されていない応答を受信しました"));
        }
        if (session_ok_ && !enc && signing_ && (m.flags & SMB2_FLAGS_SIGNED)) {
            if (!verify(frame)) {
                sock_.close();
                return fail(tr("smb.047", "応答の署名検証に失敗しました（改ざんの可能性）"));
            }
        }
        m.data.swap(frame);
        return true;
    }
}

bool Smb2Client::wait_for(uint64_t mid, Msg& m) {
    for (;;) {
        if (!recv_msg(m)) return false;
        if (m.mid == mid) return true;
        // 中断した先読み等の古い応答は捨てる
    }
}

bool Smb2Client::transact(uint16_t cmd, const Bytes& body, Msg& resp, uint16_t charge) {
    uint64_t mid;
    if (!send_msg(cmd, body, charge, mid)) return false;
    return wait_for(mid, resp);
}

// ------------------------------------------------------------------ ネゴシエート
bool Smb2Client::negotiate() {
    std::vector<uint16_t> dialects;
    for (uint16_t d : {0x202, 0x210, 0x300, 0x302, 0x311})
        if (d <= opt_.max_dialect) dialects.push_back(d);
    bool offer311 = opt_.max_dialect >= 0x311;

    uint8_t guid[16];
    random_bytes(guid, 16);
    Writer b;
    b.u16(36);
    b.u16((uint16_t)dialects.size());
    b.u16(1); // SIGNING_ENABLED
    b.u16(0);
    b.u32(opt_.max_dialect >= 0x300 ? (CAP_LARGE_MTU | CAP_ENCRYPTION) : CAP_LARGE_MTU);
    b.raw(guid, 16);
    size_t ctx_off_pos = b.size();
    b.u32(0); b.u16(0); b.u16(0); // NegotiateContextOffset/Count/Reserved2 または ClientStartTime
    for (uint16_t d : dialects) b.u16(d);
    if (offer311) {
        while ((64 + b.size()) % 8) b.u8(0);
        b.set32(ctx_off_pos, (uint32_t)(64 + b.size()));
        b.set16(ctx_off_pos + 4, 2);
        // PREAUTH_INTEGRITY_CAPABILITIES
        uint8_t salt[32];
        random_bytes(salt, 32);
        b.u16(1); b.u16(38); b.u32(0);
        b.u16(1); b.u16(32); b.u16(1); b.raw(salt, 32);
        while ((64 + b.size()) % 8) b.u8(0);
        // ENCRYPTION_CAPABILITIES
        b.u16(2); b.u16(10); b.u32(0);
        b.u16(4);
        b.u16(CIPHER_AES128_GCM); b.u16(CIPHER_AES128_CCM); b.u16(CIPHER_AES256_GCM); b.u16(CIPHER_AES256_CCM);
    }

    next_mid_ = 0;
    credits_ = 1;
    uint64_t mid;
    Bytes raw_req;
    if (!send_msg(SMB2_NEGOTIATE, b.b, 0, mid, &raw_req)) return false;
    Msg r;
    if (!wait_for(mid, r)) return false;
    if (r.status != STATUS_SUCCESS) return fail_status(tr("smb.048", "ネゴシエート失敗"), r.status);
    if (r.body_len() < 64) return fail(tr("smb.049", "ネゴシエート応答が短すぎます"));
    const uint8_t* p = r.body();
    server_secmode_ = rd16(p + 2);
    dialect_ = rd16(p + 4);
    server_caps_ = rd32(p + 24);
    max_transact_ = rd32(p + 28);
    max_read_ = rd32(p + 32);
    large_mtu_ = dialect_ != 0x202 && (server_caps_ & CAP_LARGE_MTU);
    if (std::find(dialects.begin(), dialects.end(), dialect_) == dialects.end())
        return fail(fmt(tr("smb.050", "サーバーが未対応のダイアレクト 0x%04X を選択しました（SMB1のみのNASかもしれません）").c_str(), dialect_));

    cipher_ = 0;
    if (dialect_ == 0x300 || dialect_ == 0x302) {
        if (server_caps_ & CAP_ENCRYPTION) cipher_ = CIPHER_AES128_CCM;
    }
    if (dialect_ == 0x311) {
        uint16_t cnt = rd16(p + 6);
        uint32_t off = rd32(p + 60);
        bool have_preauth = false;
        for (uint16_t i = 0; i < cnt; i++) {
            if (off + 8 > r.data.size()) break;
            const uint8_t* c = r.data.data() + off;
            uint16_t type = rd16(c), len = rd16(c + 2);
            if (off + 8 + len > r.data.size()) break;
            const uint8_t* d = c + 8;
            if (type == 1 && len >= 6 && rd16(d) >= 1 && rd16(d + 4) == 1) have_preauth = true;
            if (type == 2 && len >= 4 && rd16(d) >= 1) cipher_ = rd16(d + 2);
            off += 8 + len;
            off = (off + 7) & ~7u;
        }
        if (!have_preauth) return fail(tr("smb.051", "SMB 3.1.1 の事前認証整合性ネゴシエートに失敗しました"));
        uint8_t zero[64] = {};
        Sha512 h1;
        h1.update(zero, 64);
        h1.update(raw_req.data(), raw_req.size());
        h1.final(preauth_);
        Sha512 h2;
        h2.update(preauth_, 64);
        h2.update(r.data.data(), r.data.size());
        h2.final(preauth_);
        if (cipher_ > CIPHER_AES256_GCM) cipher_ = 0;
    }
    if (max_read_ < 4096) max_read_ = 65536;
    return true;
}

// ------------------------------------------------------------------ セッションセットアップ（NTLMv2）
void Smb2Client::derive_keys(const uint8_t* preauth) {
    if (dialect_ < 0x300) return;
    uint8_t enc_key[32], dec_key[32];
    uint32_t klen_bits = (cipher_ == CIPHER_AES256_CCM || cipher_ == CIPHER_AES256_GCM) ? 256 : 128;
    if (dialect_ == 0x311) {
        static const char lsign[] = "SMBSigningKey";
        static const char lc2s[] = "SMBC2SCipherKey";
        static const char ls2c[] = "SMBS2CCipherKey";
        kdf_sp800_108(session_key_, 16, (const uint8_t*)lsign, sizeof lsign, preauth, 64, 128, signing_key_);
        kdf_sp800_108(session_key_, 16, (const uint8_t*)lc2s, sizeof lc2s, preauth, 64, klen_bits, enc_key);
        kdf_sp800_108(session_key_, 16, (const uint8_t*)ls2c, sizeof ls2c, preauth, 64, klen_bits, dec_key);
    } else {
        static const char lsign[] = "SMB2AESCMAC";
        static const char csign[] = "SmbSign";
        static const char lenc[] = "SMB2AESCCM";
        static const char cin[] = "ServerIn ";
        static const char cout[] = "ServerOut";
        kdf_sp800_108(session_key_, 16, (const uint8_t*)lsign, sizeof lsign, (const uint8_t*)csign, sizeof csign, 128, signing_key_);
        kdf_sp800_108(session_key_, 16, (const uint8_t*)lenc, sizeof lenc, (const uint8_t*)cin, sizeof cin, 128, enc_key);
        kdf_sp800_108(session_key_, 16, (const uint8_t*)lenc, sizeof lenc, (const uint8_t*)cout, sizeof cout, 128, dec_key);
    }
    sign_aes_.set_key(signing_key_, 16);
    if (cipher_) {
        enc_aes_.set_key(enc_key, klen_bits / 8);
        dec_aes_.set_key(dec_key, klen_bits / 8);
        if (is_gcm(cipher_)) {
            enc_gcm_.reset(new AesGcm(enc_aes_));
            dec_gcm_.reset(new AesGcm(dec_aes_));
        }
        random_bytes(nonce_prefix_, sizeof nonce_prefix_);
        nonce_counter_ = 0;
    }
}

bool Smb2Client::session_setup() {
    Ntlm ntlm;
    Bytes token = ntlm.negotiate();
    uint8_t spre[64];
    memcpy(spre, preauth_, 64);
    session_id_ = 0;
    NtlmCredentials cred{opt_.user, opt_.domain, opt_.password, opt_.workstation, opt_.host};

    for (int round = 0; round < 4; round++) {
        Writer b;
        b.u16(25);
        b.u8(0);
        b.u8(1); // SIGNING_ENABLED
        b.u32(0);
        b.u32(0);
        b.u16(64 + 24);
        b.u16((uint16_t)token.size());
        b.u64(0);
        b.raw(token);
        uint64_t mid;
        Bytes raw_req;
        if (!send_msg(SMB2_SESSION_SETUP, b.b, 1, mid, &raw_req)) return false;
        if (dialect_ == 0x311) {
            Sha512 h; h.update(spre, 64); h.update(raw_req.data(), raw_req.size()); h.final(spre);
        }
        Msg r;
        if (!wait_for(mid, r)) return false;
        if (r.status == STATUS_MORE_PROCESSING_REQUIRED) {
            session_id_ = rd64(&r.data[40]);
            if (dialect_ == 0x311) {
                Sha512 h; h.update(spre, 64); h.update(r.data.data(), r.data.size()); h.final(spre);
            }
            if (r.body_len() < 8) return fail(tr("smb.052", "セッションセットアップ応答が短すぎます"));
            uint16_t so = rd16(r.body() + 4), sl = rd16(r.body() + 6);
            if ((size_t)so + sl > r.data.size()) return fail(tr("smb.053", "セッションセットアップ応答のセキュリティバッファが範囲外です"));
            Bytes chal;
            if (!extract_ntlmssp(r.data.data() + so, sl, chal))
                return fail(tr("smb.054", "サーバーがNTLM認証に対応していません（Kerberos専用の可能性）"));
            std::string err;
            if (!ntlm.authenticate(chal, cred, token, err)) return fail(err);
            memcpy(session_key_, ntlm.session_key(), 16);
            continue;
        }
        if (r.status != STATUS_SUCCESS) return fail_status(tr("smb.055", "認証失敗"), r.status);
        session_id_ = rd64(&r.data[40]);
        uint16_t sflags = r.body_len() >= 4 ? rd16(r.body() + 2) : 0;
        if (sflags & (SESSION_FLAG_IS_GUEST | SESSION_FLAG_IS_NULL)) {
            if (!opt_.allow_guest)
                return fail(tr("smb.056", "サーバーがゲスト（匿名）としてログオンさせました。ユーザー名・パスワードが正しいか確認してください"));
            signing_ = false;
        } else {
            signing_ = true;
        }
        derive_keys(spre);
        session_ok_ = true;
        if (signing_ && (r.flags & SMB2_FLAGS_SIGNED) && !verify(r.data))
            return fail(tr("smb.057", "セッション確立応答の署名検証に失敗しました（鍵導出の不一致）"));
        if (sflags & SESSION_FLAG_ENCRYPT_DATA) {
            if (!cipher_) return fail(tr("smb.058", "サーバーが暗号化を要求していますが、共通の暗号方式がありません"));
            encrypt_ = true;
        }
        if (opt_.require_encryption) {
            if (dialect_ < 0x300 || !cipher_)
                return fail(fmt(tr("smb.059", "暗号化を必須に設定していますが、サーバーは %s で暗号化に対応していません").c_str(), dialect_name(dialect_)));
            encrypt_ = true;
        }
        return true;
    }
    return fail(tr("smb.060", "認証のやり取りが規定回数を超えました"));
}

bool Smb2Client::connect(const SmbOptions& opt) {
    disconnect();
    opt_ = opt;
    error_.clear();
    status_ = 0;
    session_ok_ = signing_ = encrypt_ = false;
    tree_id_ = 0;
    std::string err;
    if (!sock_.connect(opt.host, opt.port, opt.timeout_sec, err)) return fail(err);
    if (!negotiate()) { sock_.close(); return false; }
    if (!session_setup()) { session_ok_ = false; sock_.close(); return false; }
    return true;
}

bool Smb2Client::tree_connect(const std::string& share) {
    std::string unc = "\\\\" + opt_.host + "\\" + share;
    Bytes path = utf8_to_utf16le(unc);
    Writer b;
    b.u16(9);
    b.u16(0);
    b.u16(64 + 8);
    b.u16((uint16_t)path.size());
    b.raw(path);
    Msg r;
    if (!transact(SMB2_TREE_CONNECT, b.b, r)) return false;
    if (r.status != STATUS_SUCCESS) return fail_status(fmt(tr("smb.061", "共有「%s」への接続失敗").c_str(), share.c_str()).c_str(), r.status);
    tree_id_ = rd32(&r.data[36]);
    if (r.body_len() >= 8) {
        uint32_t sflags = rd32(r.body() + 4);
        if ((sflags & SHAREFLAG_ENCRYPT_DATA) && !encrypt_) {
            if (!cipher_) return fail(tr("smb.062", "共有が暗号化を要求していますが、共通の暗号方式がありません"));
            encrypt_ = true;
        }
    }
    return true;
}

// ------------------------------------------------------------------ ファイル操作
bool Smb2Client::create(const std::string& path, bool dir, uint8_t fid[16], SmbFile* info) {
    Bytes name = utf8_to_utf16le(normalize_remote_path(path));
    Writer b;
    b.u16(57);
    b.u8(0);    // SecurityFlags
    b.u8(0);    // RequestedOplockLevel = NONE
    b.u32(2);   // Impersonation
    b.u64(0);
    b.u64(0);
    b.u32(dir ? 0x00100081u : 0x00120089u); // DesiredAccess（読み取りのみ）
    b.u32(0);   // FileAttributes
    b.u32(7);   // ShareAccess: READ|WRITE|DELETE
    b.u32(1);   // FILE_OPEN
    b.u32(dir ? 0x00000001u : 0x00000040u); // DIRECTORY_FILE / NON_DIRECTORY_FILE
    b.u16(64 + 56);
    b.u16((uint16_t)name.size());
    b.u32(0);
    b.u32(0);
    if (name.empty()) b.u8(0);
    else b.raw(name);
    Msg r;
    if (!transact(SMB2_CREATE, b.b, r)) return false;
    if (r.status != STATUS_SUCCESS) {
        status_ = r.status;
        return fail_status(fmt(tr("smb.063", "「%s」を開けません").c_str(), path.empty() ? "\\" : path.c_str()).c_str(), r.status);
    }
    if (r.body_len() < 88) return fail(tr("smb.064", "CREATE応答が短すぎます"));
    const uint8_t* p = r.body();
    memcpy(fid, p + 64, 16);
    if (info) {
        info->ctime = rd64(p + 8);
        info->mtime = rd64(p + 24);
        info->size = rd64(p + 48);
        info->attrs = rd32(p + 56);
        memcpy(info->id, fid, 16);
    }
    return true;
}

bool Smb2Client::close_file(const SmbFile& f) {
    Writer b;
    b.u16(24);
    b.u16(0);
    b.u32(0);
    b.raw(f.id, 16);
    Msg r;
    if (!transact(SMB2_CLOSE, b.b, r)) return false;
    return true;
}

bool Smb2Client::list_dir(const std::string& path, std::vector<SmbEntry>& out) {
    out.clear();
    SmbFile d;
    if (!create(path, true, d.id, nullptr)) return false;
    uint32_t outlen = std::min<uint32_t>(max_transact_, 65536);
    bool first = true;
    bool ok = true;
    for (;;) {
        Bytes pattern = utf8_to_utf16le("*");
        Writer b;
        b.u16(33);
        b.u8(0x01);                // FileDirectoryInformation
        b.u8(first ? 0x01 : 0x00); // RESTART_SCANS
        b.u32(0);
        b.raw(d.id, 16);
        b.u16(64 + 32);
        b.u16((uint16_t)pattern.size());
        b.u32(outlen);
        b.raw(pattern);
        first = false;
        Msg r;
        if (!transact(SMB2_QUERY_DIRECTORY, b.b, r, charge_for(outlen))) { ok = false; break; }
        if (r.status == STATUS_NO_MORE_FILES) break;
        if (r.status != STATUS_SUCCESS) {
            ok = fail_status(fmt(tr("smb.065", "フォルダ「%s」の一覧取得失敗").c_str(), path.c_str()).c_str(), r.status);
            break;
        }
        if (r.body_len() < 8) { ok = fail(tr("smb.066", "QUERY_DIRECTORY応答が短すぎます")); break; }
        uint16_t bo = rd16(r.body() + 2);
        uint32_t bl = rd32(r.body() + 4);
        if ((size_t)bo + bl > r.data.size()) { ok = fail(tr("smb.067", "QUERY_DIRECTORY応答が範囲外です")); break; }
        const uint8_t* p = r.data.data() + bo;
        size_t pos = 0;
        while (pos + 64 <= bl) {
            const uint8_t* e = p + pos;
            uint32_t next = rd32(e);
            uint32_t nlen = rd32(e + 60);
            if (pos + 64 + nlen > bl) break;
            SmbEntry ent;
            ent.ctime = rd64(e + 8);
            ent.atime = rd64(e + 16);
            ent.mtime = rd64(e + 24);
            ent.size = rd64(e + 40);
            ent.attrs = rd32(e + 56);
            ent.name = utf16le_to_utf8(e + 64, nlen);
            if (ent.name != "." && ent.name != "..") out.push_back(ent);
            if (next == 0) break;
            pos += next;
        }
    }
    std::string keep = error_;
    uint32_t keepst = status_;
    bool connected_still = sock_.is_open();
    if (connected_still) close_file(d);
    if (!ok) { error_ = keep; status_ = keepst; }
    return ok;
}

bool Smb2Client::open_read(const std::string& path, SmbFile& f) {
    return create(path, false, f.id, &f);
}

bool Smb2Client::read_all(const SmbFile& f, const Sink& sink, const std::atomic<bool>* cancel) {
    uint64_t size = f.size;
    uint32_t chunk = dialect_ == 0x202 || !large_mtu_ ? 65536 : std::min<uint32_t>(max_read_, 1024 * 1024);
    if (chunk > max_read_) chunk = max_read_;
    struct Range { uint64_t off; uint32_t len; };
    std::map<uint64_t, Range> inflight;
    std::map<uint64_t, Bytes> ready;
    std::deque<Range> refill;
    uint64_t next_off = 0, write_off = 0;
    const size_t max_inflight = std::max<size_t>(2, (16u * 1024 * 1024) / chunk);

    auto issue = [&](Range rg) -> bool {
        Writer b;
        b.u16(49);
        b.u8(0x50);
        b.u8(0);
        b.u32(rg.len);
        b.u64(rg.off);
        b.raw(f.id, 16);
        b.u32(0);
        b.u32(0);
        b.u32(0);
        b.u16(0);
        b.u16(0);
        b.u8(0);
        uint64_t mid;
        if (!send_msg(SMB2_READ, b.b, charge_for(rg.len), mid)) return false;
        inflight[mid] = rg;
        return true;
    };

    while (write_off < size) {
        if (cancel && cancel->load()) return fail(tr("smb.068", "中断されました"));
        while (inflight.size() < max_inflight) {
            Range rg;
            if (!refill.empty()) rg = refill.front();
            else if (next_off < size) rg = {next_off, (uint32_t)std::min<uint64_t>(chunk, size - next_off)};
            else break;
            uint16_t c = charge_for(rg.len);
            if (credits_ < (c ? c : 1)) break;
            if (!issue(rg)) return false;
            if (!refill.empty()) refill.pop_front();
            else next_off += rg.len;
        }
        if (inflight.empty()) return fail(tr("smb.042", "サーバーから付与されたクレジットが不足しています"));
        Msg m;
        if (!recv_msg(m)) return false;
        auto it = inflight.find(m.mid);
        if (it == inflight.end()) continue;
        Range rg = it->second;
        inflight.erase(it);
        if (m.status == STATUS_END_OF_FILE) return fail(tr("smb.069", "読み込み中にファイルが短くなりました（書き込み中の可能性）"));
        if (m.status != STATUS_SUCCESS) return fail_status(tr("smb.070", "読み込み失敗"), m.status);
        if (m.body_len() < 16) return fail(tr("smb.071", "READ応答が短すぎます"));
        uint8_t doff = m.body()[2];
        uint32_t dlen = rd32(m.body() + 4);
        if ((size_t)doff + dlen > m.data.size() || dlen > rg.len) return fail(tr("smb.072", "READ応答のデータ範囲が不正です"));
        if (dlen == 0) return fail(tr("smb.069", "読み込み中にファイルが短くなりました（書き込み中の可能性）"));
        if (dlen < rg.len) refill.push_back({rg.off + dlen, rg.len - dlen});
        const uint8_t* data = m.data.data() + doff;
        if (rg.off == write_off) {
            if (!sink(data, dlen)) return fail(tr("smb.073", "保存先への書き込みに失敗しました"));
            write_off += dlen;
            for (auto rit = ready.find(write_off); rit != ready.end(); rit = ready.find(write_off)) {
                if (!sink(rit->second.data(), rit->second.size())) return fail(tr("smb.073", "保存先への書き込みに失敗しました"));
                write_off += rit->second.size();
                ready.erase(rit);
            }
        } else {
            ready[rg.off].assign(data, data + dlen);
        }
    }
    // 念のため残りの応答を回収（通常は無い）
    while (!inflight.empty()) {
        Msg m;
        if (!recv_msg(m)) return false;
        inflight.erase(m.mid);
    }
    return true;
}

void Smb2Client::disconnect() {
    if (sock_.is_open() && session_ok_) {
        Msg r;
        if (tree_id_) {
            Writer b; b.u16(4); b.u16(0);
            transact(SMB2_TREE_DISCONNECT, b.b, r);
            tree_id_ = 0;
        }
        if (sock_.is_open()) {
            Writer b; b.u16(4); b.u16(0);
            transact(SMB2_LOGOFF, b.b, r);
        }
    }
    sock_.close();
    session_ok_ = false;
    encrypt_ = signing_ = false;
}

} // namespace sn
