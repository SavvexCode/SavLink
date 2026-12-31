# SavLink installation packages

## Windows â€” 0.5.13 Endpoint Fix Test Build

**SavLink-Windows-Setup-0.5.13-Endpoint-Fix.exe**

Install this same build on both Windows PCs for the direct-Ethernet and secure-session tests. It retains the Gaming Mode 4 MiB read-block upgrade (Normal Mode remains at 512 KiB), adds always-on WinFsp startup diagnostics, and clarifies simultaneous bidirectional share-and-mount operation. Gaming Mode is selected on the remote PC and applies to newly created mounts. The mount endpoint fix separates the pairing/discovery endpoint (45823) from the authenticated filesystem share endpoint (45825), preventing the mount worker from attempting a TLS filesystem handshake against the pairing listener. Both PCs must run this build. This is an experimental test build, not a production release. It installs separately from the regular SavLink application.

After testing, collect the following logs from each PC:

- `%LOCALAPPDATA%\Programs\SavLink-Ethernet-Test\bin\savlink-S.log` (mount-worker startup diagnostics)

- `%LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs\connection.log`
- `%LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs\pairing.log`

If either log has rotated, also collect its `.1` file. The logs contain timestamped TCP, TLS 1.3, identity-proof, approval, authentication, session-generation and transport-error events. They do not contain private keys, authentication secrets or file contents.

## Android â€” 0.5.3 Test Build

**SavLink-Android-0.5.3-Test.apk**

This is a test APK. Physical-device interoperability and all Android pairing workflows remain subject to separate validation.

## Testing notes

- Windows package: 64-bit.
- WinFsp startup diagnostics: look for `[WinFspStartup]` entries in the mount worker log `savlink-S.log` beside the installed application.
- Install the same Windows 0.5.13 Endpoint Fix build on both PCs.
- For the read-size comparison, unmount and remount after changing Gaming Mode; the setting applies to new mounts.
- Gaming Mode uses 4 MiB cache blocks and a 512 MiB cache; Normal Mode retains 512 KiB blocks and its 64 MiB cache.
- Verify the displayed device fingerprint before approving a pairing request.
- Automated loopback tests now verify simultaneous share listeners and authenticated transfers in both directions. Physical two-PC WinFsp mounts and performance still require real-device validation.
- Do not use experimental builds for sensitive data or treat them as production releases.
