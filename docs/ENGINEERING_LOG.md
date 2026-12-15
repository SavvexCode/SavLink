# SavLink Engineering Log

This document preserves historical implementation notes, diagnostic findings, dated test records, design evaluations, and development working principles. These records are historical evidence, not a guarantee that every command, version, or status remains current. Prefer the current source, tests, and focused documents in this directory when making implementation decisions.

## Historical Windows filesystem and toolchain notes

## Current WinFsp status â€” 2026-12-03

**Read-only mode:** `--mount-readonly` remains available and the read-only integration test passes.

**Writable mode:** `--mount-writable` now passes `tests/winfsp_writable_mount_test.ps1`. The root cause was Windows filesystem path lookup returning a generic I/O error for a missing remote path. The Windows filesystem service now translates the relevant NTSTATUS missing-path results into a not-found error, allowing WinFsp's create flow to proceed correctly. The test verified remote file creation and writing from Windows, reading/copying from the peer to Windows, remote directory creation, rename, delete, and a 3 MiB SHA-256 read comparison. The full CTest suite also passed 9/9 after the changes. Non-zero file shrinking and physical peer validation remain unverified.

## MSVC toolchain status

The active Visual Studio Build Tools installation is located at:

```text
C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools
```

The MSVC compiler and Windows SDK are installed. The `build-msvc` configuration builds successfully using the Visual Studio developer environment.

No additional compiler installation is required for the next WinFsp implementation steps.

**Current next step:** finish Android authenticated filesystem serving and validate it on the OPPO A32. Keep the working Windows writable mount intact.

---

# Physical Android test history

An initial experiment used:

- OPPO A32.
- Termux.
- Python 3.13.13.
- Windows laptop.
- Phone hotspot.

The laptop hotspot-network address used was `192.168.32.45`. The pairing listener used TCP port `45823`.

The physical pairing attempt did not complete successfully. A temporary Windows Firewall rule was created with the user's approval for the SavLink executable and relevant local-subnet TCP ports. The firewall remained enabled.

The physical end-to-end test is **not verified**. Android APK 0.2.0 now implements the pairing listener (TCP 45823), TLS 1.3 authenticated share server (TCP 45825), and SAF-backed SavLink filesystem operations. It compiles, but these new runtime paths have not yet been validated on the physical OPPO A32. The earlier 0.1.0 APK was installed and discovery was verified: Windows 192.168.8.101 discovered the phone at 192.168.8.100. ADB still reports no USB-connected device, so runtime testing is being done manually on the phone.

---

# Engineering roadmap

## MVP delivery order

1. Install/update Android APK 0.2.0 on the OPPO A32.
2. Pair the phone and Windows PC over the physical LAN.
3. Start the Android share server and mount it with WinFsp.
4. Verify Explorer browsing and bidirectional file copies with content hashes.
5. Add the simple Windows control interface.

The Windows writable loopback milestone is complete. PC-to-PC Ethernet remains in the architecture and has not been removed; direct two-PC Ethernet validation is still outstanding.

Bluetooth/USB, Linux validation, advanced recovery, performance/load work and GUI polish are post-MVP. Do not add new requirements while completing these steps.

## First real product demonstration

The first meaningful end-to-end milestone uses two physical devices: a Windows laptop and an Android phone.

1. Run SavLink on both devices.
2. Connect them over Wi-Fi or a phone hotspot.
3. Discover and pair the devices.
4. Approve trust on both sides.
5. Select a shared folder on each device.
6. Establish an authenticated encrypted session.
7. Access the phone's approved folder through Windows Explorer.
8. Browse the remote directory.
9. Open and read a real remote file.
10. Create a remote directory.
11. Upload a file and download another.
12. Compare transferred file contents.
13. Test access in the opposite direction.
14. Disconnect and reconnect.
15. Confirm access is restored safely.

This is the first milestone that demonstrates a real product workflow rather than isolated components.

---

# Master checklist

## Core engine

- [x] Persistent device identity.
- [x] Cryptographic signing keys.
- [x] Windows network-interface inspection.
- [x] UDP discovery prototype.
- [x] Trusted-device registry.
- [x] Cryptographic pairing prototype.
- [x] Authenticated TLS session prototype.
- [x] Read-only filesystem operations.
- [x] Writable filesystem operations.
- [x] Reusable remote filesystem client.
- [x] Rename and remove operations.
- [x] File locking operations.
- [x] Multiple simultaneous client sessions.
- [x] Nine automated tests passing.
- [x] WinFsp writable loopback integration verified.

## Windows

- [x] WinFsp runtime and SDK installed.
- [x] CMake integration.
- [x] Provider prototype compiles.
- [x] WinFsp callback dispatch works.
- [x] Explorer-style directory browsing and file reading work in loopback integration.
- [x] Explorer-style file creation and writing work in loopback integration.
- [x] Peer-to-Windows copy and Windows-to-peer write work in loopback integration.
- [ ] Windows desktop GUI.
- [ ] Automatic discovery-to-drive workflow.

## Android

- [x] Android test application project and debug APK.
- [x] UDP discovery announcement and peer display.
- [x] Storage Access Framework folder selection and persisted permission.
- [ ] Install/update APK 0.2.0 on physical OPPO A32.
- [x] Pairing and trust listener implemented (physical test pending).
- [x] Authenticated TLS 1.3 filesystem server implemented (physical test pending).
- [x] SAF-backed read/write protocol adapter implemented (provider test pending).
- [ ] Pairing and authenticated mount verified on OPPO A32.
- [ ] Explorer browsing and bidirectional upload/download verified.
- [ ] Background connection handling.

## Linux

- [ ] Linux build validation.
- [ ] Linux cryptographic validation.
- [ ] Linux filesystem validation.
- [ ] Linux integration.

## Connectivity

- [x] Initial Wi-Fi discovery experiment.
- [ ] Complete physical Wi-Fi/Android device-to-device test.
- [ ] PC-to-PC Ethernet validation.
- [ ] Bluetooth transport.
- [ ] Supported USB connectivity.

## Reliability and product completion

- [ ] Reconnection and recovery.
- [ ] Transfer cancellation and retries.
- [ ] Large-file stress testing.
- [ ] Concurrent-access stress testing.
- [ ] Complete metadata handling.
- [ ] Permission and security testing.
- [ ] Finished application interfaces.
- [ ] End-to-end product demonstration.

---

# Engineering principles

1. **Build the actual product.** Avoid unnecessary detours and experiments that do not advance a product milestone.
2. **Keep the architecture modular.** Filesystem operations should not depend on a particular transport.
3. **Prioritise working milestones.** A real device-to-device demonstration matters more than endless isolated polishing.
4. **Test every significant implementation slice.**
5. **Distinguish implementation from verification.** Code compiling is not proof that runtime behaviour works.
6. **Record unresolved issues honestly.**
7. **Avoid unnecessary software installation and unrelated computer changes.**
8. **Maintain this README and the detailed phase checklist as implementation progresses.**
9. **After every completed engineering slice, report what changed, what was tested, what remains, and update the checklist.**
10. **Keep the user experience simple while handling the technical complexity inside SavLink.**

---

## Dated investigations and diagnostics

## Physical Android TLS investigation - 2026-12-03

- Windows discovery and TCP reachability to the phone's share port were previously confirmed; TLS 1.3 handshake did not complete. No filesystem request or transfer has yet been verified over the physical Android connection.
- Inspected Android SavLinkShareServer and Windows Schannel secure_transport.cpp. Android source already reports the failing stage, Java exception class/message, and writes stack traces to Logcat tag SavLinkShare; the older generic phone status indicates the installed APK may predate these diagnostics.
- Built Android diagnostic APK 0.2.1 (versionCode 3). SHA-256: 14B5AFF1D99262AE2F18D2AC0A65962E6AAD1A19EEB169F8A20CEF3BDD3258D6.
- Temporary APK download server is running on the PC at TCP 8765. The APK endpoint returned HTTP 200 with 34,853 bytes from the PC itself. Phone-to-PC HTTP reachability is not yet physically confirmed.
- A clean build attempt was blocked because Windows could not delete the existing APK output directory; a normal ssembleDebug then completed successfully.
- Current status: diagnostic APK built; exact TLS failure and fix remain pending a physical retest using 0.2.1. Do not mark Android TLS, mount, or file transfer complete until those tests pass.

## Android TLS diagnostic build 0.2.2 - 2026-12-03

- Physical retest on the OPPO A32 using APK 0.2.1 reached the Android TLS handshake stage, then failed with SSLHandshakeException: Read error ... I/O error during system call, success. No authenticated session or filesystem request was reached.
- Inspected the Android TLS server identity configuration. The RSA TLS private key did not explicitly enable RSA-PSS signature padding, which is commonly required for RSA certificates in TLS 1.3. This was a compatibility hypothesis, not a proven root cause.
- Updated the TLS certificate key alias to savlink-tls-server-v2 so Android Keystore generates a fresh key, and explicitly enabled RSA-PSS and RSA-PKCS1 signature paddings with SHA-256/384/512 digests. Device signing identity and trusted-peer records are unchanged.
- Built APK 0.2.2 successfully. Package metadata verified as mw.savlink.android, versionCode 4, versionName 0.2.2. APK size 34,905 bytes; SHA-256 BC55A4B61981389D0F3FFE1C112455DAF897B94A454E042679999EFB7C6E6007.
- Temporary APK HTTP server remains listening on port 8765; the updated APK endpoint returned HTTP 200 from the PC. Phone download and physical TLS retest are pending.
- Do not mark TLS, Android mount, or file transfer complete until the physical retest passes.

## Android TLS diagnostic build 0.2.3 - 2026-12-03

- Physical test of 0.2.2 still failed at TLS handshake with the same Android SSL read error. The RSA-PSS key configuration change did not resolve it.
- Added full Java exception stack-trace reporting to the phone's share-session status, while retaining Android Logcat tag SavLinkShare.
- Built APK 0.2.3 successfully. Verified package mw.savlink.android, versionCode 5, versionName 0.2.3. APK size 35,005 bytes; SHA-256 B32697644F96F1F1003F50D28018FF98B9FD0A578BC4F1B805883EDBBB409C72.
- Local HTTP download endpoint on port 8765 returned HTTP 200. Physical phone download and retest pending.
- TLS, identity authentication, mount, and file transfer remain unverified.

## Android copyable share diagnostic - 2026-12-03
- Added a "Copy share error" button directly below the share status in the Android app. It copies the complete current share status, including the Java exception stack trace, to the clipboard and shows a confirmation toast.
- Corrected the diagnostic separator to use actual line breaks rather than displaying escaped newline characters.
- Android debug APK rebuilt successfully. SHA-256: 5A3CF45524C21DFF44AA8B223CC76C9C46D7B4309B98591FC750DE4510352921
- Local APK download endpoint returned HTTP 200 and 63,564 bytes.
- Phone installation and clipboard paste have not yet been physically tested.


## Windows Schannel handshake diagnostics - 2026-12-03

- Desktop Commander connectivity recovered; inspected `src/secure_transport.cpp` and the Schannel handshake loop used by the Windows TLS client.
- Added per-round diagnostic output to standard error: client/server role, handshake round, input byte count, Schannel status (hex), output-token byte count, and whether a security context existed before the call.
- Added receive-failure detail including role, round, recv result, `WSAGetLastError()`, and buffered input size. Generic socket send failures now include the Winsock error code.
- No TLS protocol, certificate, trust, authentication, or filesystem behaviour was intentionally changed. This is instrumentation only; the Android TLS failure's root cause is still unknown.
- Built `savlink-node.exe` successfully using the Visual Studio 2026 developer environment. A first build attempt outside that environment failed because the MSVC standard-library include path was not initialized; rerunning through `VsDevCmd.bat -arch=x64` succeeded.
- Rebuilt after the final diagnostic formatting adjustment and reran CTest: **9/9 passed**, including `authenticated_filesystem_loopback` and `winfsp_readonly_mount`.
- Next physical diagnostic: keep the Android 0.2.3 share server running, then run `savlink-node.exe --share-session-check 192.168.8.100 / 45825` from `build-msvc`. Capture the complete Windows console output, especially every `[TLS-DIAG]` line. That will show whether Schannel emits a ClientHello, how many bytes are sent/received, and the exact status/error before the Android-side read failure.
- Physical Android TLS, application identity authentication, Explorer mount, and file transfer remain **unverified**. Wi-Fi/Ethernet IP transport architecture is unchanged; physical Ethernet testing remains outstanding.
- Attempted the physical `--share-session-check 192.168.8.100 / 45825` immediately after the build. Windows reported `Could not connect to secure listener`, so the phone was not listening at that address/port at test time (or its address had changed). No TLS diagnostic line was generated in this attempt. Start the phone's share server and confirm its current Wi-Fi IP before repeating the test.
- Physical retest with the Android app reporting its share server listening: Windows TCP connectivity to 192.168.8.100:45825 succeeded (`Test-NetConnection TcpTestSucceeded=True`). The Windows TLS client then logged Schannel `0x00090312` (`SEC_I_CONTINUE_NEEDED`) on round 1 with a 392-byte output token, followed by `recv result=0` and `WSAGetLastError=0`. This indicates the peer closed the TCP connection before Windows received any TLS response. No TLS session, SavLink identity authentication, or filesystem operation completed. The next required evidence is the phone's current full share-error diagnostic from this same attempt, to correlate the Android-side exception with the Windows EOF.

## Alternative implementation evaluation ï¿½ 2026-12-03

Decision: evaluate WinDroidFS v1.1.0 as the ready-made replacement for the phone-to-Windows drive workflow rather than continuing to build a bespoke TLS/filesystem transport.

Reasons: its official documentation supports Windows 10/11, Android 7+, local Wi-Fi pairing without a cable, encrypted communication, selected-folder sharing, and a WinFsp-backed drive letter in Explorer. The user's OPPO A32 / Android 11 and Windows 11 meet the published minimum OS requirements. Wi-Fi pairing still needs physical validation on this specific OPPO device.

Official release: https://github.com/Wilsoon7721/WinDroidFS/releases/tag/v1.1.0

Downloaded official v1.1.0 assets to the PC at %USERPROFILE%\Downloads\WinDroidFS\:
- WinDroidFS-Setup-1.1.0.exe ï¿½ SHA-256 verified against the official release: bd6aff4d1ffce2ce887dd97921e86201d1f01243fe81f318fe070457d85d9f05
- WinDroidFS-1.1.0.apk ï¿½ SHA-256 verified against the official release: 5bd788f86f5a437b68c6228f7e3b78a5deb53c34280c382822c2e9bbdc2198

The Windows installer was launched interactively; installation completion has not yet been verified. The Android APK has been downloaded to the PC but has not yet been installed on the phone. SavLink source/build remain intact and have not been removed. No claim is made yet that WinDroidFS has connected or transferred files on this hardware.


## WinDroidFS source architecture review â€” 2026-12-03

A source-level review of `Wilsoon7721/WinDroidFS` v1.1.0 corrected the earlier high-level summary. WinDroidFS is a Rust Windows daemon/tray + Kotlin Android app + WinFsp + Protocol Buffers filesystem protocol. It supports USB AOA, ADB, USB tethering and LAN Wi-Fi. Its Wi-Fi path uses Android NSD/DNS-SD (`_windroidfs._tcp.local.`), TLS 1.3 mutual authentication, Android Keystore EC P-256 identity, persistent pinned certificates, and Rustls (ring provider) on Windows. Critically, its Android implementation explicitly rejects Wi-Fi pairing (`Pair over USB`): the PC must first be paired over USB before Wi-Fi is trusted. Therefore, it is not a wireless-only first-pairing solution for our current workflow.

The key transferable lesson for SavLink's current TLS EOF is that WinDroidFS uses Rustls on Windows with Conscrypt on Android, not Schannel with Conscrypt. It also authenticates both peers through mutual TLS and pinned EC certificates, rather than our current RSA TLS server identity plus separate TLS-exporter-bound app identity proof. The fact that both use TLS 1.3 alone is not the differentiator.

SavLink adaptation decision: retain SavLink's wireless user-approved pairing and IP transport (including Ethernet); exchange/pin TLS certificates during that pairing; use mutual TLS; evaluate replacing Schannel with a Rustls static library exposed through a narrow C ABI; retain existing C++ filesystem protocol and WinFsp layer for the first migration. Do not copy WinDroidFS source or impose its USB-first pairing requirement. Detailed evidence and staged migration are in `docs/windroidfs-architecture-review.md`.

No SavLink source code or PC settings were changed during this architecture review. This is a design decision only; physical TLS, Android mounting, and file transfer remain unverified.


## Rustls migration feasibility check â€” 2026-12-03

- Inspected the existing SavLink repository layout and CMake build. The Windows application is a C++/MSVC project; no Rust crate or Rust toolchain is currently present on the PC (`rustc` and `cargo` are not recognized commands).
- A Rustls migration therefore needs a deliberate build integration step (Rust static library/C ABI or an independently managed Rust transport process). It cannot be safely implemented as a one-line Schannel setting change.
- No Rust toolchain was installed and no production source code was modified during this check. Next implementation step is to add and test a minimal Rustls TLS bridge in isolation, then integrate it into the existing C++ transport only after the bridge builds and passes a local mutual-TLS test.
