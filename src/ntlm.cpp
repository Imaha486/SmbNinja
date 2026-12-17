// SmbNinja - NTLMv2 認証実装（MS-NLMP 準拠、MIC付き）
#include "ntlm.h"
#include "crypto.h"
#include "i18n.h"

namespace sn {

namespace {
const uint32_t NTLMSSP_NEGOTIATE_UNICODE = 0x00000001;
const uint32_t NTLMSSP_REQUEST_TARGET = 0x00000004;
const uint32_t NTLMSSP_NEGOTIATE_SIGN = 0x00000010;
const uint32_t NTLMSSP_NEGOTIATE_NTLM = 0x00000200;
const uint32_t NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000;
const uint32_t NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000;
const uint32_t NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000;
const uint32_t NTLMSSP_NEGOTIATE_VERSION = 0x02000000;
const uint32_t NTLMSSP_NEGOTIATE_128 = 0x20000000;
const uint32_t NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000;
const uint32_t NTLMSSP_NEGOTIATE_56 = 0x80000000;

const uint32_t kOurFlags = NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_REQUEST_TARGET | NTLMSSP_NEGOTIATE_SIGN |
                           NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
                           NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY | NTLMSSP_NEGOTIATE_TARGET_INFO |
                           NTLMSSP_NEGOTIATE_VERSION | NTLMSSP_NEGOTIATE_128 | NTLMSSP_NEGOTIATE_KEY_EXCH |
                           NTLMSSP_NEGOTIATE_56;

const uint16_t MsvAvEOL = 0, MsvAvNbComputerName = 1, MsvAvNbDomainName = 2, MsvAvFlags = 6,
               MsvAvTimestamp = 7, MsvAvTargetName = 9, MsvAvChannelBindings = 10;

void put_version(Writer& w) {
    // Windows 10 相当のバージョン情報（NTLMリビジョン15）
    w.u8(10); w.u8(0); w.u16(19041); w.zeros(3); w.u8(15);
}

const uint8_t kSig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
} // namespace

bool extract_ntlmssp(const uint8_t* p, size_t len, Bytes& out) {
    for (size_t i = 0; i + 8 <= len; i++) {
        if (memcmp(p + i, kSig, 8) == 0) {
            out.assign(p + i, p + len);
            return true;
        }
    }
    return false;
}

Bytes Ntlm::negotiate() {
    Writer w;
    w.raw(kSig, 8);
    w.u32(1);
    w.u32(kOurFlags);
    w.u16(0); w.u16(0); w.u32(0); // DomainNameFields
    w.u16(0); w.u16(0); w.u32(0); // WorkstationFields
    put_version(w);
    type1_ = w.b;
    return type1_;
}

bool Ntlm::authenticate(const Bytes& chal, const NtlmCredentials& cred, Bytes& out, std::string& err) {
    if (chal.size() < 48 || memcmp(chal.data(), kSig, 8) != 0 || rd32(&chal[8]) != 2) {
        err = tr("ntlm.001", "NTLMチャレンジの形式が不正です");
        return false;
    }
    uint32_t sflags = rd32(&chal[20]);
    uint8_t server_challenge[8];
    memcpy(server_challenge, &chal[24], 8);
    uint16_t ti_len = rd16(&chal[40]);
    uint32_t ti_off = rd32(&chal[44]);
    if ((uint64_t)ti_off + ti_len > chal.size()) {
        err = tr("ntlm.002", "NTLMチャレンジのTargetInfoが範囲外です");
        return false;
    }
    const uint8_t* ti = chal.data() + ti_off;

    // AVペアを解析し、Flags に MIC 存在ビットを立て、TargetName/ChannelBindings を追加した版を作る
    Writer av;
    bool have_ts = false;
    uint64_t server_ts = 0;
    uint32_t av_flags = 0;
    size_t pos = 0;
    while (pos + 4 <= ti_len) {
        uint16_t id = rd16(ti + pos), l = rd16(ti + pos + 2);
        if (pos + 4 + l > ti_len) break;
        const uint8_t* v = ti + pos + 4;
        if (id == MsvAvEOL) break;
        if (id == MsvAvFlags && l == 4) { av_flags = rd32(v); }
        else if (id == MsvAvTargetName || id == MsvAvChannelBindings) { /* 自前で付け直す */ }
        else {
            if (id == MsvAvTimestamp && l == 8) { have_ts = true; server_ts = rd64(v); }
            if (id == MsvAvNbDomainName) server_domain = utf16le_to_utf8(v, l);
            if (id == MsvAvNbComputerName) server_computer = utf16le_to_utf8(v, l);
            av.u16(id); av.u16(l); av.raw(v, l);
        }
        pos += 4 + l;
    }
    av.u16(MsvAvFlags); av.u16(4); av.u32(av_flags | 0x2);
    av.u16(MsvAvChannelBindings); av.u16(16); av.zeros(16);
    if (!cred.target_host.empty()) {
        Bytes spn = utf8_to_utf16le("cifs/" + cred.target_host);
        av.u16(MsvAvTargetName); av.u16((uint16_t)spn.size()); av.raw(spn);
    }
    av.u16(MsvAvEOL); av.u16(0);

    // NTOWFv2
    Bytes pw = utf8_to_utf16le(cred.password);
    uint8_t nthash[16];
    md4(pw.data(), pw.size(), nthash);
    std::u16string uu = u16_upper(utf8_to_u16(cred.user));
    std::u16string ud = utf8_to_u16(cred.domain);
    Bytes ident;
    for (char16_t c : uu) { ident.push_back((uint8_t)c); ident.push_back((uint8_t)(c >> 8)); }
    for (char16_t c : ud) { ident.push_back((uint8_t)c); ident.push_back((uint8_t)(c >> 8)); }
    uint8_t ntowf[16];
    hmac_md5(nthash, 16, ident.data(), ident.size(), ntowf);

    uint8_t client_challenge[8];
    random_bytes(client_challenge, 8);
    uint64_t ts = have_ts ? server_ts : filetime_now();

    Writer temp;
    temp.u8(1); temp.u8(1); temp.zeros(6);
    temp.u64(ts);
    temp.raw(client_challenge, 8);
    temp.zeros(4);
    temp.raw(av.b);
    temp.zeros(4);

    Bytes proof_in(server_challenge, server_challenge + 8);
    proof_in.insert(proof_in.end(), temp.b.begin(), temp.b.end());
    uint8_t ntproof[16];
    hmac_md5(ntowf, 16, proof_in.data(), proof_in.size(), ntproof);

    Bytes nt_resp(ntproof, ntproof + 16);
    nt_resp.insert(nt_resp.end(), temp.b.begin(), temp.b.end());

    Bytes lm_resp(24, 0);
    if (!have_ts) {
        uint8_t lmin[16];
        memcpy(lmin, server_challenge, 8);
        memcpy(lmin + 8, client_challenge, 8);
        uint8_t lmv2[16];
        hmac_md5(ntowf, 16, lmin, 16, lmv2);
        memcpy(lm_resp.data(), lmv2, 16);
        memcpy(lm_resp.data() + 16, client_challenge, 8);
    }

    uint8_t session_base[16];
    hmac_md5(ntowf, 16, ntproof, 16, session_base);

    uint32_t flags = (sflags & kOurFlags) | NTLMSSP_NEGOTIATE_UNICODE;
    Bytes enc_key;
    if (flags & NTLMSSP_NEGOTIATE_KEY_EXCH) {
        random_bytes(session_key_, 16);
        enc_key.resize(16);
        rc4(session_base, 16, session_key_, enc_key.data(), 16);
    } else {
        memcpy(session_key_, session_base, 16);
    }

    Bytes dom = utf8_to_utf16le(cred.domain);
    Bytes usr = utf8_to_utf16le(cred.user);
    Bytes wks = utf8_to_utf16le(cred.workstation);

    const uint32_t base = 88;
    Writer w;
    w.raw(kSig, 8);
    w.u32(3);
    uint32_t off = base;
    auto field = [&](size_t len) {
        w.u16((uint16_t)len); w.u16((uint16_t)len); w.u32(off);
        off += (uint32_t)len;
    };
    field(lm_resp.size());
    field(nt_resp.size());
    field(dom.size());
    field(usr.size());
    field(wks.size());
    field(enc_key.size());
    w.u32(flags);
    put_version(w);
    w.zeros(16); // MIC（後で埋める）
    w.raw(lm_resp); w.raw(nt_resp); w.raw(dom); w.raw(usr); w.raw(wks); w.raw(enc_key);

    // MIC = HMAC_MD5(ExportedSessionKey, Type1 || Type2 || Type3)
    Bytes all = type1_;
    all.insert(all.end(), chal.begin(), chal.end());
    all.insert(all.end(), w.b.begin(), w.b.end());
    uint8_t mic[16];
    hmac_md5(session_key_, 16, all.data(), all.size(), mic);
    memcpy(&w.b[72], mic, 16);

    out = w.b;
    return true;
}

} // namespace sn
