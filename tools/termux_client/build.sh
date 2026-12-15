#!/data/data/com.termux/files/usr/bin/sh
set -eu
clang++ -std=c++20 -O2 -Wall -Wextra -Iinclude \
  main.cpp \
  src/device_identity.cpp src/device_signing.cpp src/session_auth.cpp \
  src/trusted_peers.cpp src/pairing_transport.cpp src/protocol.cpp \
  src/filesystem_protocol.cpp \
  -lssl -lcrypto -o savlink-termux
echo "Built ./savlink-termux"
