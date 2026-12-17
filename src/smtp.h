// SmbNinja - 完了報告メール送信（SMTP / STARTTLS / SSL、AUTH PLAIN・LOGIN）
#pragma once
#include <string>

#include "config.h"

namespace sn {

// cfg の [Mail] 設定で 1 通送信する。本文は UTF-8 のプレーンテキスト
bool smtp_send(const Config& cfg, const std::string& subject, const std::string& body, std::string& err);

} // namespace sn
