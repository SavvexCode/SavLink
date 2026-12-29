# SavLink installation packages

## Windows â€” 0.5.10 Gaming Performance Test Build

**SavLink-Windows-Setup-0.5.10-Gaming-Performance.exe**

Install this same build on both Windows PCs for the direct-Ethernet and secure-session tests. It includes the Gaming Mode 4 MiB read-block upgrade (Normal Mode remains at 512 KiB). Gaming Mode is selected on the remote PC and applies to newly created mounts. This is an experimental test build, not a production release. It installs separately from the regular SavLink application.

After testing, collect both diagnostic logs from each PC:

- `%LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs\connection.log`
- `%LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs\pairing.log`

If either log has rotated, also collect its `.1` file. The logs contain timestamped TCP, TLS 1.3, identity-proof, approval, authentication, session-generation and transport-error events. They do not contain private keys, authentication secrets or file contents.

## Android â€” 0.5.3 Test Build

**SavLink-Android-0.5.3-Test.apk**

This is a test APK. Physical-device interoperability and all Android pairing workflows remain subject to separate validation.

## Testing notes

- Windows package: 64-bit.
- Install the same Windows 0.5.10 Gaming Performance build on both PCs.
- For the read-size comparison, unmount and remount after changing Gaming Mode; the setting applies to new mounts.
- Gaming Mode uses 4 MiB cache blocks and a 512 MiB cache; Normal Mode retains 512 KiB blocks and its 64 MiB cache.
- Verify the displayed device fingerprint before approving a pairing request.
- Direct Ethernet and physical two-PC file transfer still require real-device validation.
- Do not use experimental builds for sensitive data or treat them as production releases.
