# SavLink Phase 4 — Windows drive and Android physical integration

Keep this checklist focused on the first usable Windows ↔ Android MVP. Do not expand scope while validating the physical workflow.

## Windows filesystem milestone

- [x] WinFsp runtime and SDK integration.
- [x] Read-only and owner-approved writable mount modes.
- [x] Windows path-not-found handling for create operations.
- [x] Windows MSVC build.
- [x] Windows CTest suite: 9/9 passed on the last recorded run.
- [x] Writable WinFsp loopback test: create/write/read/copy/mkdir/rename/delete.
- [x] 3 MiB file read and SHA-256 comparison in the loopback test.

The writable integration test is `tests/winfsp_writable_mount_test.ps1`. It uses a temporary loopback share. It does not yet validate an Android device.

## Android implementation

- [x] Native Android Java app with SAF folder selection and persisted read/write permission.
- [x] Persistent device ID and Android Keystore P-256 signing identity.
- [x] UDP multicast discovery on 239.255.42.99:45821.
- [x] Explicit mutual-approval pairing listener on TCP 45823.
- [x] Peer public-key pin stored in app-private preferences after both sides approve.
- [x] TLS 1.3 server on TCP 45825.
- [x] TLS-exporter-bound SavLink session authentication against the pinned Windows public key.
- [x] Filesystem protocol server for LIST, STAT, OPEN, READ, WRITE, FLUSH, CLOSE, MKDIR, RENAME, REMOVE, LOCK and UNLOCK.
- [x] Android debug APK 0.2.5 builds successfully.
- [ ] Install/update APK 0.2.5 on the physical OPPO A32.
- [ ] Complete Windows-to-phone pairing on the physical LAN.
- [ ] Start Android share server and authenticate Windows session.
- [ ] Mount phone folder through WinFsp in File Explorer.
- [ ] Verify real bidirectional file copies and content hashes.

Implementation is present and compiles, but the Android runtime path is not yet physically verified. SAF provider support for random-access writes and TLS exporter compatibility must be confirmed on the OPPO A32.

## Current LAN

Last physical discovery reported:
- Windows PC: 192.168.8.101
- OPPO A32: 192.168.8.100
- Discovery multicast: 239.255.42.99:45821
- Pairing TCP: 45823
- Filesystem TLS TCP: 45825

The IP addresses can change when the router assigns new DHCP leases. Re-check discovery before pairing if the addresses change.

## Test procedure

1. Install APK 0.2.5 and open SavLink.
2. Confirm the previously selected folder is still selected; otherwise choose a test folder.
3. Tap **Pair with Windows PC**.
4. For first-time pairing only, run `.\build-msvc\savlink-node.exe --pair-connect-lan <phone-ip> 45823` from the project root.
5. Compare the displayed SHA-256 fingerprint and approve on the phone; type `YES` in the Windows pairing console. Skip these two steps for an already paired device.
6. Enable **Automatically share selected folders when SavLink opens** on Android. Discovery starts automatically when the app opens.
7. On Windows, run `build-msvc\savlink-node.exe --trusted-peers` to obtain the phone's trusted device ID.
8. Run `build-msvc\savlink-node.exe --auto-mount <phone-device-id> 45825 S:`. It waits for that exact trusted device and mounts it read-only as S:.
9. Browse S: in File Explorer and test opening folders and files. Keep SavLink open on Android while testing.

The regular `--mount-writable` command remains available for manual writable testing; automatic mounting is currently read-only.

## Automation milestone — 2026-12-03

- [x] Android starts LAN discovery automatically when the app opens.
- [x] Android has an explicit opt-in setting to start sharing saved folders automatically on app launch.
- [x] Android share server can be stopped cleanly, including active client sockets.
- [x] Windows `--auto-mount <device-id> [port] [drive]` verifies that the target has a full pinned public key before listening for it.
- [x] Windows auto-mount discovers the exact peer by persistent device ID, so DHCP address changes do not require manual IP entry.
- [ ] Physical OPPO A32 test of automatic discovery → auto-share → auto-mount.
- [ ] Validate Explorer behaviour after Wi-Fi loss and recovery.

The current automation requires the Android app to remain open. A foreground service for reliable background sharing, Windows sign-in startup/tray UI, writable auto-mount, and physical reconnect testing are still outstanding.

## Connectivity

- [x] IP-based transport retained for Wi-Fi and Ethernet.
- [ ] Physical PC-to-PC Ethernet test.
- [ ] Physical Android-to-Windows Ethernet-backed LAN test.

Ethernet has not been removed or replaced. It uses the same IP transport as Wi-Fi; direct cable testing remains outstanding.

## Explicitly deferred

Bluetooth/USB, Linux validation, Windows tray GUI and sign-in startup, Android foreground service/background sharing, physical reconnect/recovery validation, load testing and UI polish remain outstanding.
