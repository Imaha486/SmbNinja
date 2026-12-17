#!/bin/sh
# Cross build with MinGW-w64 (build the Windows EXE on Linux/WSL)
# Usage: sh tools/build-mingw.sh   -> bin/SmbNinja.exe
set -e
cd "$(dirname "$0")/.."
mkdir -p bin obj
x86_64-w64-mingw32-windres -c 65001 -Isrc src/SmbNinja.rc -O coff -o obj/res.o
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -static -s \
  -DUNICODE -D_UNICODE -DNOMINMAX -D_WIN32_WINNT=0x0A00 \
  -o bin/SmbNinja.exe \
  src/app.cpp src/config.cpp src/crypto.cpp src/i18n.cpp src/fsio_win.cpp src/gui_win.cpp src/log.cpp src/main_win.cpp \
  src/netctl.cpp src/netsock.cpp src/ntlm.cpp src/secret.cpp src/service_win.cpp src/smb2.cpp src/smtp.cpp src/sync.cpp src/tls.cpp src/util.cpp \
  obj/res.o -lws2_32 -lbcrypt -lcrypt32 -ladvapi32 -lshell32 -lole32 -luuid -lcomctl32 -luser32 -lgdi32 -lsetupapi -liphlpapi -lcfgmgr32 -lsecur32
mkdir -p bin/language && cp language/*.lng bin/language/
echo "Created bin/SmbNinja.exe (language files copied)"
