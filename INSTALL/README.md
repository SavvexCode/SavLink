# SavLink — Installation Guide

This folder contains the current SavLink release builds:

- **SavLink-Windows.exe** — Windows desktop installer (version 0.6.2).
- **SavLink.apk** — Android application build with the latest connection and interface fixes.

## Windows installation

1. Run SavLink-Windows.exe.
2. Follow the installer prompts.
3. Approve installation of the WinFsp prerequisite if prompted. SavLink uses WinFsp to mount shared storage as a drive in File Explorer.
4. Launch SavLink from the Start menu.

## Android installation

1. Transfer SavLink.apk to the Android device.
2. Open the APK and follow Android's installation prompts.
3. If Android asks, allow installation from the file source you used.

## Release notes

The current builds include the recent bidirectional sharing and connection fixes, improved handling of multiple mounted drives (including unmounting all drives for a trusted peer), clearer trusted-device names, and active-state indicators for sharing and pairing. The Android build also includes the increased concurrent connection capacity needed for multiple Windows drive mounts.

Use the same current release builds on the devices you intend to pair. Keep SavLink and its network access permitted by your firewall on trusted networks.
