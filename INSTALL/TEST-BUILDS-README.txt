SavLink Experimental Test Packages
==================================

Windows: SavLink-Windows-Setup-0.5.13-Endpoint-Fix.exe
Gaming Mode: 4 MiB read/cache blocks and 512 MiB cache; Normal Mode remains 512 KiB blocks and 64 MiB cache. Gaming Mode preference is selected on the remote PC and applies to new mounts.
Android: SavLink-Android-0.5.3-Test.apk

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
Windows 0.5.13 endpoint correction: auto-mount now treats LAN discovery's advertised port as the pairing/discovery endpoint (45823) and connects the filesystem mount to the separate share service (45825 by default). This corrects the SSPI invalid-token failure caused by attempting a TLS filesystem handshake against the pairing listener.
Windows Ethernet Qt Release build: successful from the current source tree.
WinFsp startup diagnostics: logs each startup stage, exact NTSTATUS results for filesystem creation/mount-point/dispatcher operations, caught exceptions, and FspServiceRunEx exit code (decimal and hexadecimal) in savlink-S.log.
Bidirectional operation: Windows end-to-end test starts two share listeners simultaneously and transfers authenticated files in both directions concurrently; both transfers pass.
Gaming Mode read-size upgrade: protocol and filesystem read limits raised to 4 MiB for Gaming Mode; Normal Mode retains its previous 512 KiB cache block size. The updated Gaming Mode is not yet validated against a physical game workload.
Current Windows CTest suite: 13/13 passed, including authenticated filesystem loopback, LAN discovery, WinFsp read-only mount, Ethernet fallback safety and Windows identity-state tests.
Diagnostics: each PC stores connection.log and pairing.log under %LOCALAPPDATA%\SavLink\SavLink-Ethernet-Test\Logs. The mount worker log is %LOCALAPPDATA%\Programs\SavLink-Ethernet-Test\bin\savlink-S.log. It includes [WinFspStartup] stage markers, exact NTSTATUS results, caught exceptions and the FspServiceRunEx exit code. connection.log records TCP attempts, TLS 1.3 handshake rounds, authentication outcomes, session generations, resets and transport failures. pairing.log records pairing attempts, identity-proof results and approval decisions. The connection/pairing logs rotate at approximately 5 MB; collect all three logs from both PCs.
Android-to-Android secure pairing is not implemented. Android pairing and Windows/Android interoperability still need separate physical-device validation.
No physical Windows-to-Windows direct-Ethernet file transfer has yet been validated. Automated tests do not prove real-device network pairing or storage browsing.

Do not uninstall the working SavLink installations to test these packages.

Checksums (SHA-256)
-------------------
Windows: 99368AD16C4613F543116D73A595178F0895929F533EE50BEECCB7258F676710
Android: 3A2A6A10F4AF20556D48254FF29FB0E5A6C6BD1A10E8B4BA6CA1349094B2D35
