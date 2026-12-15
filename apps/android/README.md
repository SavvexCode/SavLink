# SavLink Android Tester 0.2.4

Native Java Android test app for physical Windows ↔ Android integration.

## Implemented

- Storage Access Framework folder picker with persisted read/write permission; multiple independent folder roots can be added and removed.
- Persistent device ID and P-256 ECDSA identity backed by Android Keystore.
- UDP multicast discovery: group 239.255.42.99, port 45821.
- Explicit mutual-approval pairing listener on TCP 45823.
- Stores the Windows peer public key only after both sides approve.
- TLS 1.3 server on TCP 45825.
- TLS-exporter-bound mutual SavLink identity proof.
- Serves multiple selected SAF trees as named top-level folders through one authenticated SavLink filesystem session:
  LIST, STAT, OPEN, READ, WRITE, FLUSH, CLOSE, MKDIR, RENAME, REMOVE, LOCK and UNLOCK.

## Build

From this directory with Android SDK and Java 17 installed:

```powershell
.\gradlew.bat assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Physical test sequence

1. Install the APK on the OPPO A32 and keep the app open.
2. Add one or more folders to the sharing list. Use **Manage shared folders** to remove a root.
3. Tap **Pair with Windows PC**. The phone listens on TCP 45823.
4. On Windows, from the SavLink project root, run:
   `build-msvc\savlink-node.exe --pair-connect-lan <phone-ip> 45823`
5. Compare the SHA-256 fingerprint shown on the phone. Approve on the phone and type `YES` in the Windows pairing console.
6. Tap **Start sharing selected folders**. The phone listens on TCP 45825.
7. On Windows run:
   `build-msvc\savlink-node.exe --mount-writable <phone-ip> 45825 S:`
8. Browse S: in File Explorer and test copy in both directions.

Discovery uses UDP multicast 239.255.42.99:45821. The IP addresses in discovery are dynamic; do not hardcode them.

## Verification boundary

The Android pairing, TLS server, and SAF filesystem adapter require physical validation on the OPPO A32. In particular, verify Android TLS exporter support and random-access operations from the selected Storage Access Framework provider before calling phone-to-PC sharing complete. The app must remain open during this initial test; a persistent foreground service is not included yet.


## 2026-12-03 — Share-session diagnostics

- Added explicit Android share-session stage reporting: TLS 1.3 handshake, SavLink identity authentication, and filesystem session.
- Share-session failures now include the Java exception class and message in the app status, and the full stack trace is written to Android Logcat under `SavLinkShare`.
- Added a specific diagnostic wrapper around `SSLSockets.exportKeyingMaterial` so unsupported/unavailable TLS exporter support is distinguishable from handshake and peer-authentication failures.
- `gradle assembleDebug` completed successfully after these changes.
- Physical OPPO A32 retest is still required. This is a diagnostics build, not a claim that TLS/session interoperability is fixed.

## Diagnostic build 0.2.1 (2026-12-03)

- Incremented Android version to 0.2.1 so the diagnostic APK can be distinguished from the previously installed 0.2.0 build.
- The main screen displays the diagnostic build version.
- Share-session failures report the failing stage and Java exception class/message; full stack traces are logged under SavLinkShare.
- This is a diagnostic build, not a confirmed TLS interoperability fix. Physical retest is required to capture the precise Android TLS failure.

## Diagnostic build 0.2.2 (2026-12-03)

- Added explicit RSA-PSS signature-padding capability to the Android TLS server key, retaining RSA-PKCS1 support and SHA-256/384/512 digests.
- Rotated only the TLS server key alias to savlink-tls-server-v2; the persistent device signing key and trusted peer data are not changed.
- This addresses a possible TLS 1.3 RSA signature compatibility issue. It is not yet confirmed as the cause of the physical handshake failure; retest is required.

## Multi-folder sharing build 0.2.4 (2026-12-03)

- Android now supports adding multiple independent Storage Access Framework folder roots, persists the selected URI list, and provides a management action to remove a selected root.
- Existing installations using the earlier single `folder_uri` preference are migrated into the new list on load; the original permission URI is retained.
- The phone exposes each selected folder as a named top-level directory in the Windows SavLink mount. Duplicate display names are disambiguated with numbered suffixes.
- All roots are served through the existing single authenticated TLS/filesystem session; no extra listener or connection is created per folder.
- Adding or removing a folder while the server is running updates the active root list and asks Windows Explorer to refresh.
- Root-aware path resolution selects the correct SAF tree for nested listing, metadata, file access, and directory operations.
- Android app version is now 0.2.4 (versionCode 6).
- Windows-hosted Gradle command `gradlew.bat :app:assembleDebug --no-daemon` completed successfully after the multi-root changes.
- Physical validation is still required: add two distinct folders, browse both and their nested directories in Explorer, test read/write operations in each, then add/remove a root while connected.
- This build does not yet include the planned latency optimizations. Video startup/seek performance remains a separate profiling milestone.

## SavLink Android 0.3.0 — refreshed mobile dashboard

- Replaced the diagnostic-style single-column screen with a polished dark dashboard, clearer hierarchy, status panel, section cards, and touch-friendly actions.
- Kept the existing Android Keystore device identity, persisted Storage Access Framework folder grants, discovery listener, pairing approval flow, and foreground share service.
- Retained multi-folder add/remove management, automatic sharing preference, peer discovery, pairing, share start/stop, and diagnostic copy action.
- Incremented app version to 0.3.0 (versionCode 9).
- Build verification: `gradlew.bat :app:assembleDebug --no-daemon --console=plain` completed successfully.
- Physical UI and PC-to-phone session validation remain outstanding; this build result alone does not prove TLS interoperability or background behavior on the OPPO A32.
