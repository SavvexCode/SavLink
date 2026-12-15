# WinDroidFS architecture review and SavLink adjustments
Date: 2026-12-03
Reference: https://github.com/Wilsoon7721/WinDroidFS (v1.1.0 source, main branch)

## Verified architecture

WinDroidFS is not simply an Android WebDAV server. Its core design is:
- Android app in Kotlin; Windows daemon/tray in Rust.
- Windows drive integration through WinFsp.
- Shared typed filesystem protocol generated from Protocol Buffers.
- Multiple transports: USB Android Open Accessory (AOA), ADB forwarding, USB tethering, and LAN Wi-Fi.
- LAN discovery through DNS-SD/mDNS (`_windroidfs._tcp.local.`).
- LAN data channel uses TLS 1.3 with mutual certificate authentication.
- Android creates a persistent EC P-256 identity key in Android Keystore and presents its certificate.
- Windows uses Rustls (ring provider), presents a persistent PC certificate, and pins the paired phone certificate. Android pins the paired PC certificate.
- Wi-Fi trust is provisioned by pairing over USB first; the Android Wi-Fi pairing handler explicitly rejects pairing requests on the Wi-Fi route with “Pair over USB”.
- Android hosts the Wi-Fi TLS listener only when a paired PC exists. Its foreground LinkService owns the route, uses a handshake timeout, and advertises the service over NSD.
- Windows keeps the phone's certificate, port and last-known addresses; discovery refreshes current addresses before connection.
- WinFsp is the primary drive. If WinFsp is unavailable, the installer/source documents a read-only WebDAV fallback.

Important: this source review corrects earlier shorthand that suggested the project was primarily a wireless-only app. Its primary path is USB AOA; Wi-Fi is a supported secondary transport and initial trust pairing requires USB.

## What is relevant to SavLink's failure

Our physical failure occurs before the SavLink application protocol. Windows Schannel sends its ClientHello and then sees TCP EOF; Android Conscrypt reports EOF during startHandshake. This is a TLS interoperability/connection-establishment failure, not an HTTP-vs-HTTPS mismatch.

WinDroidFS demonstrates a working Windows/Android combination using Rustls on Windows and Conscrypt on Android, with TLS 1.3 mutual authentication and pinned EC certificates. Our current Windows TLS implementation uses Schannel and our Android server currently uses an RSA TLS identity plus a separate application-level TLS-exporter identity proof. These are materially different designs.

The useful evidence is not simply “use TLS 1.3”; both projects already do. The key implementation differences worth adopting are:
1. Replace the Windows Schannel TLS client/server path with Rustls, using a small Rust static library/C ABI boundary so the existing C++ filesystem and WinFsp code can remain.
2. Use mutual TLS with persistent device certificates and exact certificate pinning on both sides. This makes the TLS handshake itself authenticate the paired device.
3. Use a persistent EC P-256 Android TLS identity rather than the current separate RSA TLS identity. Keep the signing identity consistent with the pinned certificate model.
4. Remove the TLS-exporter-bound custom identity proof only after mutual TLS identity validation is implemented and tested. Do not remove existing pairing/approval safeguards.
5. Keep the filesystem protocol and WinFsp layer initially. Do not rewrite them merely to copy Protobuf; protocol replacement is a separate decision.
6. Consider mDNS/DNS-SD service discovery as a later interoperability improvement. Our existing discovery is functional, so it is not the immediate blocker.
7. Keep IP-based transport abstract so Wi-Fi and Ethernet remain supported.

## SavLink-specific adaptation (not a blind copy)

WinDroidFS's USB-only first pairing is not acceptable as a hard requirement for SavLink's intended wireless-first workflow. Keep SavLink's explicit mutual user approval over the local network, but exchange and pin each device's TLS certificate during that pairing transaction. Once paired, require mutual TLS on the data channel. A one-time code/QR or signed pairing challenge can protect the initial certificate exchange; never accept arbitrary certificates silently.

## Implementation order

1. Add a Rust TLS transport library crate under the SavLink repository, exposing a narrow C ABI for client/server creation, handshake, read, write, shutdown and error retrieval. Use Rustls 0.23 (or current compatible stable version) and pin dependencies in Cargo.lock.
2. Integrate the static library into the existing MSVC/CMake build without changing the filesystem protocol or WinFsp code.
3. First prove a tiny loopback TLS 1.3 mutual-auth test between Rustls on Windows and Conscrypt on Android using pinned EC certificates.
4. Switch the SavLink secure transport implementation to the Rustls bridge only after the isolated test passes.
5. Migrate the Android TLS server identity and certificate pinning; then run existing CTest and physical OPPO A32 tests.
6. Only after TLS and physical transfer pass, evaluate mDNS and protocol refinements.

## Scope and verification status

This is a source-level architecture review and design decision, not an implementation claim. No WinDroidFS source was copied into SavLink. No SavLink source or existing PC settings were changed by this review. The SavLink TLS handshake, Android mount, and physical file transfer remain unverified. Ethernet remains supported by the IP transport design and must be retained in all changes.
