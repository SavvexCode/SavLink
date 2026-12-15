# SavLink Termux physical-test client

This is a temporary native Android/Termux client for validating the real SavLink
Windows filesystem service before the native Android application is built.

It uses the same P-256 device identity, mutual pairing, pinned-key session
authentication, TLS 1.3 exporter binding, and filesystem wire protocol as SavLink.
It does not disable or bypass peer authentication.

## Install in Termux

```sh
pkg update
pkg install clang openssl
```

Transfer this folder's `main.cpp` and the SavLink `include/savlink` headers plus
the following source files to the phone, keeping their relative paths:

- `src/device_identity.cpp`
- `src/device_signing.cpp`
- `src/session_auth.cpp`
- `src/trusted_peers.cpp`
- `src/pairing_transport.cpp`
- `src/protocol.cpp`
- `src/filesystem_protocol.cpp`

Extract the package, enter its folder, and build:

```sh
cd ~/savlink-termux
sh build.sh
```

The binary stores its Android identity and trusted peers in `.savlink/` under
the current working directory. Keep using the same working directory so the
phone identity remains stable.

## Test sequence

1. Start the Windows pairing listener with `savlink-node --pair-listen-lan 45823`.
2. On Android: `./savlink-termux --pair WINDOWS_IP 45823`. Approve the displayed
   identity on both devices; compare the fingerprint through a trusted channel.
3. Start the Windows writable test share with
   `savlink-node --share-listen-write-lan "C:\\Users\\user\\Documents\\Projects\\SavLink\\physical-test-share" 45825`.
4. On Android: `./savlink-termux --list WINDOWS_IP`.
5. Upload: `./savlink-termux --put WINDOWS_IP local-test-file.bin phone-upload.bin`.
6. Download: `./savlink-termux --get WINDOWS_IP phone-upload.bin downloaded.bin`.
7. Compare the original and downloaded file hashes.

Only share the dedicated test folder. The LAN listener binds to all interfaces,
and write access is enabled by this explicit command. Stop it with Ctrl+C when
testing is finished. No firewall rules are changed automatically.
