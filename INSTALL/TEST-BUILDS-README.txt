SavLink Experimental Test Packages
==================================

Windows: SavLink-Windows-Setup-0.5.8-Ethernet-Test.exe
Android: SavLink-Android-0.5.2-Test.apk

IDENTITY AND SIGNING FIX
------------------------
Windows now initializes its per-installation device identity when the desktop app starts, before pairing actions are available. The desktop sets one absolute SAVLINK_HOME path and passes it to child node processes. The signing implementation now reads signing-key from the same state_directory() used by identity creation, rather than assuming the process working directory contains .savlink.
The private signing key is generated locally on each Windows installation and protected with Windows DPAPI. It is intentionally NOT bundled into the installer; each installation must have its own identity. Existing identity files are preserved and reused.

Windows also has separate actions for:
- Pair with a PC: discovers another Windows SavLink pairing listener and uses the device-ID pairing path.
- Pair with Android: asks for the phone's IPv4 address shown under Secure pairing and connects to port 45823.
- Listen for PC pairing: accepts an incoming Windows-to-Windows pairing request.

The Android app's Secure pairing action starts its incoming pairing listener for a Windows PC. The misleading per-device "Pair this device" action has been removed because it did not actually initiate pairing with the selected nearby device.

KNOWN LIMITATION
----------------
Android-to-Android secure pairing is NOT implemented in this test build. The Android code currently implements the incoming pairing server for a Windows PC, but not an Android-side pairing client. Nearby discovery alone does not mean two phones can pair.

IMPORTANT
---------
These are test builds, not a production release. Do not publish them as stable releases.
The Windows installer uses a separate installation folder and separate app-data identity from the regular SavLink installation. It does not replace the existing SavLink 0.5.6 installation. The test app and regular app use the same single-instance mutex, so close the regular SavLink app before launching the test app.
Install the Windows test build on BOTH PCs for direct-Ethernet testing. The installer requests administrator approval to install/verify WinFsp and configure SavLink firewall rules.
For a direct Ethernet link without a router, configure the physical Ethernet adapter on each PC. SavLink independently selects a random unused 192.168.100.1-254/24 address. Existing DHCP mode, addresses, gateway, DNS and routes are preserved. Use the Devices page recovery action to remove the temporary address when finished.
The Android APK is a debug-signed side-by-side test package (application ID mw.savlink.android.test). It does not replace the normal SavLink Android app.

TEST STATUS
-----------
Windows Qt Release build: successful.
Identity state-directory test: passed. It verifies initialization and signing from SAVLINK_HOME while the process runs in an unrelated working directory, and confirms identity/key persistence across restarts.
Other Windows tests: LAN discovery, WinFsp read-only mount, Ethernet fallback safety and protocol tests passed.
One existing authenticated_filesystem_loopback test currently fails after pairing and persistent authenticated LIST/STAT/READ checks pass; the later share-client connection is reset by the server (Winsock 10054). This remains under investigation and means the full Windows suite is NOT green.
Android debug build: previously successful; this identity fix did not change Android code. There are currently no Android unit tests (Gradle reports testDebugUnitTest NO-SOURCE).
No physical Windows-to-Windows, Windows-to-Android or Android-to-Android test has been completed. Automated tests do not prove real-device network pairing or storage browsing.

Do not uninstall the working SavLink installations to test these packages.

Checksums (SHA-256)
-------------------
Windows: 14E7A8C6BE1E16CDD26E7FE0DF2BF6AFD1ED44FA3586566CC9FDA7637A4099C5
Android: 3A2A6A10F4AF20556D48254FF29FB0E5A6C6BD1A10E8B4BA6CA1349094B2D35
