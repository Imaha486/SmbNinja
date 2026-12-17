#!/bin/sh
# Linux command-line build (for development and testing; no GUI/service)
# Usage: sh tools/build-posix.sh   -> bin/smbninja
set -e
cd "$(dirname "$0")/.."
mkdir -p bin
g++ -std=c++17 -O2 -Wall -o bin/smbninja \
  src/app.cpp src/config.cpp src/crypto.cpp src/i18n.cpp src/fsio_posix.cpp src/log.cpp src/main_posix.cpp src/netctl.cpp \
  src/netsock.cpp src/ntlm.cpp src/secret.cpp src/smb2.cpp src/smtp.cpp src/sync.cpp src/tls.cpp src/util.cpp -lpthread
mkdir -p bin/language && cp language/*.lng bin/language/
echo "Created bin/smbninja"
