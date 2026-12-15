# SavLink application automation milestone — 2026-12-04

## Windows desktop app — V1.3 unmount-control build

The first GUI attempt had a real selection flaw: it rebuilt the entire device list every 1.2 seconds, which made selecting the second trusted device unreliable. It also displayed generated pairing names (peer-<ID prefix>), which looked like device IDs. The first implementation's one-size-fits-all S: default also made mounting a second device awkward.

Corrections carried forward from V1.2 and added in V1.3:
- The device list refreshes only on startup, manual Refresh, or when a worker exits. The periodic timer checks worker process state and no longer resets the list selection.
- Refresh preserves the selected device by its internal device ID, not by row index.
- Generated peer-<ID> labels are hidden and shown as Device 1 / Device 2. Users can save their own short friendly names (letters, numbers, hyphens and underscores; no spaces yet).
- Drive letters are suggested independently for each selected device, starting at S: and moving to the next free letter.
- If the drive field is stale or a drive becomes occupied between selection and clicking Mount, the app automatically chooses the next free SavLink letter rather than repeatedly attempting the occupied letter.
- Each mount worker receives its own named unmount event including device identity and drive letter.
- Each worker's WinFsp service identity is unique per drive (SavLink-S, SavLink-T, etc.) instead of all workers sharing the same service name.
- Worker stdout/stderr are redirected to a per-drive log beside the app (savlink-S.log, savlink-T.log, etc.).
- Unmount is asynchronous: the GUI thread only signals the worker and continues pumping Windows messages.
- The manager checks worker state every 250 ms. WinFsp receives a 12-second graceful shutdown window to drain active filesystem callbacks.
- If the isolated `savlink-node.exe` worker has not exited after 12 seconds, the manager terminates that worker only, then waits for its process handle to signal before removing the session from the UI. This is a last-resort recovery path and can interrupt an active transfer; close files before unmounting.
- This timeout is intended to cap how long Explorer can wait on a stuck remote callback; it does not guarantee that every Windows shell extension or open file handle releases instantly.
- Existing read-only filesystem callbacks and TLS peer authentication remain unchanged.

Build:
- Earlier V1.3 configure/build: build-winfsp-v1d; the V1.3 source contains the 12-second graceful unmount window, isolated-worker termination fallback, and 250 ms session polling.
- User live-tested the V1.3 two-device workflow and reported that mounting and normal unmounting worked correctly. The forced 12-second fallback has not been deliberately triggered.
- New Ethernet work is built separately in build-winfsp-ethernet so existing app/worker binaries and live mounts are not overwritten.
- Configure: cmake -S . -B build-winfsp-ethernet -G Ninja -DCMAKE_BUILD_TYPE=Release
- Build: cmake --build build-winfsp-ethernet --config Release
- Output: build-winfsp-ethernet/savlink-windows.exe and matching savlink-node.exe.
- Latest Ethernet source build succeeded. Full CTest result is recorded below after the final LAN-pairing integration test.

Important current state:
- Older app and worker processes from previous builds may still be running. They were not force-terminated because that could interrupt a live WinFsp mount.
- Use only the window titled "SavLink - Device Manager (V1.3)" for the next test. Older windows are previous builds.
- The trusted registry contains two trusted device records. The new UI shows Device 1 and Device 2 until the user assigns friendly names.
- New workers launched by V1.3 create per-drive logs in build-winfsp-v1d.

Verified by user:
- Mount Device 1 and Device 2 independently with separate drive letters.
- Normal graceful unmount and Explorer drive release using the V1.3 manager.

Not yet verified:
- Deliberately trigger the 12-second forced-worker fallback under a stalled remote operation.
- Reconnect after a phone/network interruption.
- App-close behaviour; current mount tracking is in-memory, and closing the GUI does not automatically stop worker processes.
- Background/tray supervision, persistent session recovery, and remembered drive preferences.
- Installer packaging.

## Windows direct Ethernet software path — implemented, physical cable test pending

Implemented:
- Windows discovery refreshes active non-loopback IPv4 interfaces and multicast memberships every second, so a newly connected Ethernet adapter and later APIPA/link-local address can be detected without restarting the discovery process.
- Windows LAN pairing listener announces its actual TCP port. The new --pair-connect-auto <device-id> command discovers the exact device and connects to that port; both sides still explicitly approve pairing.
- Windows --share-listen-lan binds the authenticated filesystem listener to all IPv4 interfaces and runs a background multicast announcer.
- The share server announces its actual TCP service port rather than the discovery UDP port.
- DiscoveredPeer now retains the advertised TCP port. --auto-mount <device-id> auto <drive> uses that port, and the Windows device manager now requests automatic port selection.
- Existing pinned identity authentication, TLS 1.3, filesystem service, WinFsp mount callbacks, multi-device sessions, and V1.3 unmount control remain in place.

Build and test:
- Build directory: build-winfsp-ethernet (separate from prior/live builds).
- The initial post-change regression run passed 9/9, including authenticated filesystem loopback and WinFsp read-only mount.
- Added tests/windows_lan_discovery_e2e.ps1 and CTest target authenticated_lan_discovery. It exercises discovery-based LAN pairing, LAN share announcement, correct TCP-port advertisement, and an authenticated filesystem session over a non-loopback IPv4 address.
- The LAN integration test passed on the development PC's active network interface. This is a software LAN test, not a direct-cable Ethernet test.
- Final full CTest run after automatic LAN pairing: **10/10 passed**, including authenticated filesystem loopback, discovery-based LAN pairing/share session, and WinFsp read-only mount.

Still requiring physical verification:
- Direct cable between two separate Windows PCs with Wi-Fi disabled.
- Automatic Windows link-local/APIPA address assignment and peer discovery on Ethernet.
- One-time pairing and Explorer mounting across that direct cable.
- File browsing/copying and disconnect/reconnect recovery.

See docs/DIRECT_ETHERNET_READINESS.md for the exact procedure and firewall requirements.

## Android app — 0.2.6 development build

Implemented:
- Dedicated SavLinkShareService owns the Android share-server lifecycle and runs as a foreground service.
- Uses saved Storage Access Framework folder URIs and existing Android device identity.
- Folder changes are forwarded to the running share server.
- Service uses stopWithTask=false and sends multicast discovery announcements every two seconds while sharing.
- The foreground service is the single source of phone announcements; the Activity listens for other peers, avoiding duplicate endpoint announcements. UDP discovery remains on port 45821 and the announced TCP share endpoint is 45825.
- Stopping sharing closes the server and stops background announcements.

Build:
- Version 0.2.6 (versionCode 8).
- Command: cd apps/android && gradlew.bat assembleDebug
- Generated debug APK: apps/android/app/build/outputs/apk/debug/app-debug.apk.
- The latest APK was previously served by the existing LAN download server at http://192.168.8.100:8000/app-debug.apk.

Not yet verified:
- Update to corrected 0.2.6 APK on the OPPO A32 while preserving app data and device identity.
- Minimise/swipe away the Activity and verify PC discovery continues.
- Screen-off and Wi-Fi interruption/recovery behaviour.
- OEM battery-management and service restart behaviour.

## Safety and compatibility

- Preserve existing Explorer browsing, file opening, playback, and copying behaviour.
- Keep PC-to-PC direct Ethernet as a core supported path; Wi-Fi phone sharing is the current physical test path.
- Discovery is not authentication. Existing pinned device identity and TLS 1.3 authentication remain mandatory.
- Never silently trust a newly discovered device.
- Do not uninstall the Android app during update testing.
- Do not kill or replace a live mounted drive during development tests without approval.
- Do not enable Windows startup integration or alter existing drive mappings without approval.

## Progress checklist

- [x] Add Android foreground sharing service and background announcements.
- [x] Move share-server ownership out of the Activity lifecycle.
- [x] Compile Android foreground-service integration and discovery correction.
- [x] Create native Windows companion and trusted-device list.
- [x] Add dark standalone desktop layout.
- [x] Fix periodic list-reset behaviour and preserve selected device by identity.
- [x] Hide generated ID-based labels and add user-editable friendly names.
- [x] Suggest a distinct free drive letter for each selected device.
- [x] Auto-select another drive if the chosen letter is already occupied.
- [x] Add per-drive worker logs and unique WinFsp service identities.
- [x] Add event-driven WinFsp unmount control path in source.
- [x] Add asynchronous 12-second unmount deadline and isolated-worker termination fallback in source.
- [x] User live-tested normal graceful unmount and Explorer drive release with V1.3.
- [x] User validated Device 1 and Device 2 mounting independently.
- [x] User validated multiple simultaneous device mounts.
- [ ] Validate the 12-second fallback with a deliberately stalled remote operation, confirming Explorer recovers and the drive disappears.
- [x] Implement dynamic IPv4 interface refresh and multicast membership updates.
- [x] Implement LAN share-server announcements with the actual TCP service port.
- [x] Implement discovery-based LAN pairing with explicit approval.
- [x] Implement auto-mount using the discovered peer TCP port.
- [x] Add automated LAN discovery/pairing/share-session integration test.
- [ ] Physically verify direct Ethernet between two Windows PCs with Wi-Fi disabled.
- [ ] Verify cable disconnect/reconnect recovery and file operations.
- [ ] Add persistent mount supervision, tray/background operation, reconnect and remembered drive preferences.
- [ ] Add optional Windows sign-in startup setup.
- [ ] Package and validate Windows installer and Android release APK.

## Reverse direction: phone browsing PC files

Windows share-server and common filesystem protocol foundations remain available. Android remote browsing of PC files is a separate feature and should follow the current two-app connection manager so it can reuse device trust, connection lifecycle, and protocol code.
