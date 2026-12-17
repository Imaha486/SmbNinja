// SmbNinja - SMTP クライアント実装
#include "smtp.h"
#include "crypto.h"
#include "i18n.h"
#include "netsock.h"
#include "sync.h"
#include "tls.h"
#include "util.h"

#include <ctime>
#include <memory>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace sn {

namespace {

class SmtpConn {
public:
    bool open(const Config& c, std::string& err) {
        if (!sock_.connect(trim(c.smtp_server), (uint16_t)c.smtp_port, 30, err)) return false;
        if (c.smtp_security == 2) return start_tls(c, err);
        return true;
    }
    bool start_tls(const Config& c, std::string& err) {
        tls_.reset(new TlsClient);
        return tls_->handshake(sock_, trim(c.smtp_server), !c.smtp_no_cert_check, err);
    }
    bool send(const std::string& s, std::string& err) {
        if (tls_) return tls_->send(s, err);
        return sock_.send_all((const uint8_t*)s.data(), s.size(), err);
    }
    bool read_line(std::string& line, std::string& err) {
        for (;;) {
            size_t p = buf_.find('\n');
            if (p != std::string::npos) {
                line = buf_.substr(0, p);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                buf_.erase(0, p + 1);
                return true;
            }
            if (tls_) {
                if (!tls_->recv_some(buf_, err)) return false;
            } else {
                uint8_t tmp[4096];
                int n = sock_.recv_some(tmp, sizeof tmp, err);
                if (n <= 0) return false;
                buf_.append((const char*)tmp, n);
            }
        }
    }
    // 応答（複数行可）を読み、コードを返す。lines には各行の本文
    int reply(std::vector<std::string>& lines, std::string& err) {
        lines.clear();
        for (;;) {
            std::string l;
            if (!read_line(l, err)) return -1;
            if (l.size() < 3) { err = "SMTP: " + l; return -1; }
            lines.push_back(l.size() > 4 ? l.substr(4) : "");
            if (l.size() < 4 || l[3] != '-') return atoi(l.substr(0, 3).c_str());
        }
    }
    void clear_buffer() { buf_.clear(); }
private:
    TcpSocket sock_;
    std::unique_ptr<TlsClient> tls_;
    std::string buf_;
};

std::string b64(const std::string& s) { return base64_encode(Bytes(s.begin(), s.end())); }

// RFC 2047（件名・表示名の UTF-8 エンコード）
std::string encode_header(const std::string& s) {
    bool ascii = true;
    for (unsigned char c : s) if (c >= 0x80) ascii = false;
    if (ascii) return s;
    // 1つのエンコード語が長くなりすぎないよう、文字の途中で切らずに分割する
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = i, n = 0;
        while (j < s.size() && n < 39) {
            unsigned char c = s[j];
            size_t len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4;
            j += len;
            n += len;
        }
        if (!out.empty()) out += "\r\n ";
        out += "=?UTF-8?B?" + b64(s.substr(i, j - i)) + "?=";
        i = j;
    }
    return out;
}

std::string rfc5322_date() {
    time_t t = time(nullptr);
    struct tm lt, gt;
#if defined(_WIN32)
    localtime_s(&lt, &t);
    gmtime_s(&gt, &t);
#else
    localtime_r(&t, &lt);
    gmtime_r(&t, &gt);
#endif
    // ローカル時刻とUTCの差（分）
    long diff = (long)((lt.tm_hour - gt.tm_hour) * 60 + (lt.tm_min - gt.tm_min));
    int dd = lt.tm_yday - gt.tm_yday;
    if (dd > 1) dd = -1; else if (dd < -1) dd = 1; // 年またぎ
    diff += dd * 24 * 60;
    static const char* wd[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char* mo[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char sign = diff < 0 ? '-' : '+';
    long ad = diff < 0 ? -diff : diff;
    return fmt("%s, %02d %s %04d %02d:%02d:%02d %c%02ld%02ld", wd[lt.tm_wday], lt.tm_mday, mo[lt.tm_mon], lt.tm_year + 1900,
               lt.tm_hour, lt.tm_min, lt.tm_sec, sign, ad / 60, ad % 60);
}

std::string extract_addr(const std::string& s) {
    size_t a = s.find('<'), b = s.find('>');
    if (a != std::string::npos && b != std::string::npos && b > a) return trim(s.substr(a + 1, b - a - 1));
    return trim(s);
}

bool expect(SmtpConn& c, int want, const char* step, std::string& err) {
    std::vector<std::string> lines;
    int code = c.reply(lines, err);
    if (code < 0) { err = std::string(step) + ": " + err; return false; }
    if (code / 100 != want / 100) {
        err = fmt("%s: %d %s", step, code, lines.empty() ? "" : lines.back().c_str());
        if (code == 535) err += tr("mail.001", "（ユーザー名・パスワード、またはアプリパスワードを確認してください）");
        return false;
    }
    return true;
}

} // namespace

bool smtp_send(const Config& cfg, const std::string& subject, const std::string& body, std::string& err) {
    if (trim(cfg.smtp_server).empty()) { err = tr("mail.002", "SMTPサーバーが指定されていません"); return false; }
    if (trim(cfg.mail_from).empty() || trim(cfg.mail_to).empty()) { err = tr("mail.003", "送信元または宛先が指定されていません"); return false; }
    if (!cfg.mail_load_error.empty()) { err = cfg.mail_load_error; return false; }
    std::vector<std::string> rcpts;
    std::string to_header;
    for (auto& t : split(cfg.mail_to, ';')) {
        for (auto& u : split(t, ',')) {
            if (trim(u).empty()) continue;
            rcpts.push_back(extract_addr(u));
            if (!to_header.empty()) to_header += ", ";
            to_header += trim(u);
        }
    }

    SmtpConn c;
    if (!c.open(cfg, err)) return false;
    if (!expect(c, 220, "CONNECT", err)) return false;
    std::string helo = computer_name();
    if (helo.empty()) helo = "smbninja";
    std::vector<std::string> caps;
    auto ehlo = [&](std::string& e) -> bool {
        if (!c.send("EHLO " + helo + "\r\n", e)) return false;
        int code = c.reply(caps, e);
        if (code != 250) { e = fmt("EHLO: %d %s", code, caps.empty() ? "" : caps.back().c_str()); return false; }
        return true;
    };
    if (!ehlo(err)) return false;
    if (cfg.smtp_security == 1) {
        if (!c.send("STARTTLS\r\n", err) || !expect(c, 220, "STARTTLS", err)) return false;
        c.clear_buffer();
        if (!c.start_tls(cfg, err)) return false;
        if (!ehlo(err)) return false;
    }
    if (!trim(cfg.smtp_user).empty()) {
        bool plain = false, login = false;
        for (auto& l : caps) {
            std::string u = l;
            for (auto& ch : u) ch = (char)toupper((unsigned char)ch);
            if (u.rfind("AUTH", 0) == 0) {
                if (u.find("PLAIN") != std::string::npos) plain = true;
                if (u.find("LOGIN") != std::string::npos) login = true;
            }
        }
        if (plain || !login) {
            std::string tok = std::string("\0", 1) + cfg.smtp_user + std::string("\0", 1) + cfg.smtp_password;
            if (!c.send("AUTH PLAIN " + b64(tok) + "\r\n", err) || !expect(c, 235, "AUTH", err)) return false;
        } else {
            if (!c.send("AUTH LOGIN\r\n", err) || !expect(c, 334, "AUTH", err)) return false;
            if (!c.send(b64(cfg.smtp_user) + "\r\n", err) || !expect(c, 334, "AUTH", err)) return false;
            if (!c.send(b64(cfg.smtp_password) + "\r\n", err) || !expect(c, 235, "AUTH", err)) return false;
        }
    }
    if (!c.send("MAIL FROM:<" + extract_addr(cfg.mail_from) + ">\r\n", err) || !expect(c, 250, "MAIL FROM", err)) return false;
    for (auto& r : rcpts)
        if (!c.send("RCPT TO:<" + r + ">\r\n", err) || !expect(c, 250, "RCPT TO", err)) return false;
    if (!c.send("DATA\r\n", err) || !expect(c, 354, "DATA", err)) return false;

    uint8_t rnd[8];
    random_bytes(rnd, sizeof rnd);
    std::string from_addr = extract_addr(cfg.mail_from);
    std::string domain = from_addr.find('@') != std::string::npos ? from_addr.substr(from_addr.find('@') + 1) : "smbninja.local";
    std::string msg;
    msg += "From: " + trim(cfg.mail_from) + "\r\n";
    msg += "To: " + to_header + "\r\n";
    msg += "Subject: " + encode_header(subject) + "\r\n";
    msg += "Date: " + rfc5322_date() + "\r\n";
    msg += "Message-ID: <" + to_hex(rnd, sizeof rnd) + "." + std::to_string((unsigned long long)time(nullptr)) + "@" + domain + ">\r\n";
    msg += "MIME-Version: 1.0\r\n";
    msg += "Content-Type: text/plain; charset=UTF-8\r\n";
    msg += "Content-Transfer-Encoding: base64\r\n";
    msg += "X-Mailer: SmbNinja\r\n\r\n";
    std::string body_crlf;
    for (size_t i = 0; i < body.size(); i++) {
        if (body[i] == '\n' && (i == 0 || body[i - 1] != '\r')) body_crlf += '\r';
        body_crlf += body[i];
    }
    std::string enc = b64(body_crlf);
    for (size_t i = 0; i < enc.size(); i += 76) msg += enc.substr(i, 76) + "\r\n";
    msg += ".\r\n";
    if (!c.send(msg, err) || !expect(c, 250, "DATA", err)) return false;
    c.send("QUIT\r\n", err);
    err.clear();
    return true;
}

} // namespace sn
