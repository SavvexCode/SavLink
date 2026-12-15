# Windows desktop app — initial dashboard milestone

Date: 2026-12-04

## Delivered

- Reworked `apps/windows/main.cpp` into a dark, card-based Windows desktop dashboard.
- Added a left navigation/brand rail, a main "Your devices" workspace, paired-device list, selected-device details, device rename, drive-letter input, mount/unmount action, refresh action, and a persistent status area.
- Added owner-drawn device rows and buttons, with visual distinction for mounted sessions.
- Added resize-aware positioning for the main workspace.
- Preserved the existing trusted-device registry, automatic endpoint discovery, per-device drive assignment, separate mount workers, and V1.3 asynchronous unmount timeout handling.
- Kept the mount worker isolated from the GUI process.

## Build

Build directory: `build-winfsp-ethernet`

Command:
```powershell
cmake --build build-winfsp-ethernet --config Release
```

Result: successful; the Windows desktop target linked successfully.

Executable:
`build-winfsp-ethernet/savlink-windows.exe`

The matching `savlink-node.exe` and `winfsp-x64.dll` are in the same build directory.

## Current scope / honest limitations

This is the first dashboard UI layer, not the finished installer-ready app.

Not yet integrated:
- In-app discovery and first-time pairing approval UI.
- Shared-folder selection, per-folder permissions, and start/stop share lifecycle.
- System-tray mode and background supervisor.
- Persistent mount/session recovery across GUI restarts.
- Installer packaging, WinFsp prerequisite detection/installation, and narrowly scoped firewall rules.
- A complete settings and activity view.

Do not add fake navigation controls for unfinished features. Add each screen when its underlying lifecycle and security behavior are implemented.

## Safety notes

- Do not kill existing SavLink workers or unmount existing drives as part of UI development.
- The 12-second forced-unmount fallback is preserved; it can interrupt active transfers and should remain a last resort.
- No firewall, startup, or system-wide settings were changed by this UI milestone.
- No claim is made that direct Ethernet between two physical PCs has been tested.
