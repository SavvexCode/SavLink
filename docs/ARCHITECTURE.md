# Initial Architecture

## Keep the first version small

SavLink will be built in layers. We will not build a large framework before we have a working connection between two computers.

## Planned layers

- **User interface:** pairing, shared-folder selection, permissions, and connection status.
- **Core:** peer identity, connection state, permission decisions, and protocol coordination.
- **Discovery:** find SavLink peers on available network interfaces.
- **Transport:** move authenticated data over a selected connection.
- **Filesystem integration:** expose remote folders through the host operating system.
- **Platform adapters:** Windows- and Linux-specific APIs kept outside the shared core.

## Transport design

The application should present one consistent experience while choosing an appropriate available connection:

- Ethernet and Wi-Fi: IP-based transport, initially TCP.
- Bluetooth: a separate adapter using a Windows/Linux-supported Bluetooth socket or profile after a small compatibility prototype.

Do not assume Bluetooth is IP networking, and do not assume Bluetooth has Wi-Fi-like throughput. The application may prefer Ethernet or Wi-Fi when available and use Bluetooth when supported and selected by a safe connection policy.

## Current discovery prototype

- IPv4 multicast group: 239.255.42.99.
- UDP destination/listening port: 45821.
- Announcement interval: two seconds.
- Default discovery window: ten seconds; accepted range is 1–300 seconds.
- Announcement format: versioned, delimiter-separated text; no raw C++ structures are transmitted.
- Each installation has a persistent UUIDv4-style device ID and a P-256 ECDSA signing key. Development files live in `.savlink/` under the working directory; packaged builds will move them to the operating system's application-data directory.
- On Windows, the private signing-key blob is protected with DPAPI for the current user account. On Linux, the private-key file is restricted to owner read/write permissions and uses OpenSSL 3 for P-256 operations.
- The public key is exported as a 65-byte uncompressed X9.63 point. Its SHA-256 fingerprint is displayed locally for future out-of-band pairing verification.
- The socket joins the multicast group on each active, non-loopback IPv4 interface and selects each interface for outgoing announcements.

The discovery prototype has been built and tested on Windows. Two simultaneous local processes discovered each other, and a Windows laptop and Android phone running a Python protocol test discovered each other bidirectionally over the phone's hotspot. Linux build/test remains outstanding.

## TCP connection proof-of-concept

- TCP test port: 45822 by default.
- The development listener binds only to IPv4 loopback (127.0.0.1), not to Wi-Fi or Ethernet interfaces.
- The client sends the bounded text greeting `SAVLINK/1 CONNECT\n`; the listener replies `SAVLINK/1 ACCEPTED\n`.
- This validates socket creation, connection establishment, and a minimal request/response exchange.
- It is deliberately unauthenticated and grants no trust or file permissions.
- This is a local transport test only. The listener must later support explicit interface binding and authenticated sessions before a LAN connection is enabled.
- A manual Windows loopback test completed successfully. Linux compilation and cross-device TCP tests remain outstanding.

Discovery packets are unauthenticated announcements. They must never be treated as proof of identity or permission to access a peer. Pairing and TLS 1.3 identity-authenticated sessions are implemented as loopback prototypes. A first read-only LIST/READ/CLOSE filesystem service now runs inside that authenticated session on Windows; writable operations and production-grade filesystem authorization remain outstanding.

Multicast can be blocked by access points, guest Wi-Fi isolation, VLAN boundaries, or host/network firewall policy. SavLink must report discovery limitations clearly and later provide a safe alternative connection path. It must not silently change firewall or network settings.

## Secure-session transport prototype (Windows-tested; Linux pending)

The secure session layer now sits between pairing/trust and the binary filesystem protocol. It uses TLS 1.3 only: Schannel on Windows and OpenSSL 3 on Linux. The server creates an ephemeral self-signed transport certificate; certificate-chain validation is not used as device identity. Instead, both endpoints exchange fresh nonces and device IDs inside TLS, derive a TLS exporter value from that connection, sign the canonical transcript with their persistent P-256 identity keys, and verify the peer against the pinned public key saved during explicit pairing.

The Windows implementation has been exercised between two independent processes with separate working directories and paired identities. Mutual authentication succeeded, and an unpaired identity was rejected. The Linux implementation is present in platform/linux/secure_transport.cpp but has not yet been compiled or tested on a Linux host. The listener remains loopback-only. The standalone secure-session diagnostic does not enable file operations; the separate share mode enables the initial read-only operations.
## First milestone: discovery

The first executable inspects network interfaces and discovers other SavLink instances. It does not read, write, mount, or share user files.

The first discovery prototype focuses on Ethernet and Wi-Fi. Bluetooth discovery will be investigated as a parallel proof-of-concept, then integrated through the transport abstraction once the Windows/Linux APIs and pairing behavior are verified.

## Security direction

- Generate a unique, persistent device identity per installation.
- Require explicit approval when pairing a new device.
- Authenticate already paired devices on reconnect.
- Encrypt file-operation traffic using a vetted standard implementation.
- Check permissions on the computer that owns the shared folder.
- Never implement custom cryptography.

## Design constraints

- Prefer the C++ standard library and operating-system APIs before adding dependencies.
- Add a library only when it removes meaningful complexity or risk.
- Keep platform-specific code out of the shared core.
- Never serialize raw C++ structs directly over the network.
- Never change IP configuration or firewall rules automatically in early milestones.


## Multi-interface IPv4 discovery (current prototype)

The discovery prototype now enumerates active, non-loopback IPv4 interfaces and attempts to join the SavLink multicast group on each one. It sends each announcement after selecting the corresponding outgoing multicast interface. This avoids relying solely on the operating system's default multicast route when a device has multiple active adapters.

Current behavior and limitations:
- IPv4 multicast group: `239.255.42.99`, UDP port `45821`.
- Announcements are sent every two seconds for the requested discovery window.
- Each installation loads or creates a persistent 128-bit device ID using the operating system's cryptographic random generator (Windows CNG or Linux `getrandom`). It also loads or creates a P-256 ECDSA signing key using Windows CNG or OpenSSL 3. The private key is protected at rest by DPAPI on Windows and owner-only file permissions on Linux.
- The public signing-key fingerprint is SHA-256 over the 65-byte uncompressed X9.63 public-key representation. It is displayed locally but is not yet exchanged or verified over the network.
- Discovery packets are unauthenticated and must never be treated as proof of identity or permission.
- The current implementation reports discovered peers but does not establish a network TCP session.
- The development identity file is stored relative to the current working directory in `.savlink/device-id`; malformed existing identity files cause a clear error rather than being silently replaced.
- The Linux P-256/OpenSSL implementation is present but has not yet been compiled or tested on Linux. Linux builds now require OpenSSL 3 Crypto development files.
- Multicast may be blocked by guest Wi-Fi isolation, VLAN policy, access-point settings, host firewall rules, or network equipment.
- Direct Ethernet discovery still needs a physical two-device test. Link-local IPv4 addressing (when assigned by the operating system) may make a direct cable usable, but SavLink does not configure addresses or change network settings.
- The current TCP proof-of-connection remains loopback-only.

Validation performed on Windows:
- Build completed successfully after adding persistent identity support.
- Existing CTest suite passed (2/2).
- Two consecutive discovery runs printed the same persistent device ID and SHA-256 public-key fingerprint, confirming that both identity components survive process restarts.
- A five-second discovery run selected the active Wi-Fi interface (`192.168.32.45`).
- Two concurrent SavLink processes discovered each other through local multicast loopback.
- A physical cross-device multicast test succeeded between the Windows laptop (`192.168.32.45`) and OPPO Android phone (hotspot gateway `192.168.32.15`). The Android side used a Python test listener/announcer implementing the same discovery packet format; this is not yet a native SavLink Android application.

## Mutual pairing prototype (implemented on Windows)

The development pairing protocol is implemented in `src/pairing_transport.cpp` and exposed through `--pair-listen` / `--pair-connect`.

- Pairing TCP port: 45823 by default.
- The listener binds exclusively to IPv4 loopback (127.0.0.1). The client refuses non-loopback destination addresses.
- Each side sends its device ID, 65-byte uncompressed P-256 public key, and a fresh 32-byte cryptographically random nonce.
- Both sides build the same role-labelled transcript containing protocol version, both IDs, both public keys, and both nonces.
- Both devices sign the transcript with ECDSA P-256 / SHA-256 and verify the other side's signature.
- Each side displays the remote device ID and SHA-256 fingerprint and requires the user to type YES. A rejection on either side aborts pairing.
- After both approvals, each side saves the other's ID, fingerprint, and full 65-byte public signing key to its local trusted-peer registry. Existing pins cannot be silently replaced with a different fingerprint or public key.
- The registry remains backward-compatible with earlier fingerprint-only records. Such records are readable but cannot authenticate reconnects until the public key is supplied through a successful pairing operation.
- Pairing messages still use bounded line-oriented text in this prototype. The separate filesystem-session frame codec is implemented, but pairing has not yet been migrated to it.

Windows validation:
- Build completed successfully.
- Cryptographic self-test passed: signing, correct-key verification, and tampered-signature rejection.
- Two separate processes using separate working directories and separate identities completed the signed handshake and mutual approval. Each registry contained the opposite device ID and matching fingerprint.
- A rejection test (one side answered NO) failed pairing on both sides and neither side created a trusted-peer record.
- CTest passed 3/3 after the pairing implementation.

Pairing itself is an identity-authenticated bootstrap and does not encrypt its own line-oriented handshake. Subsequent reconnects are authenticated inside the TLS 1.3 session layer. Neither pairing nor share mode exposes a LAN listener. Linux has not yet been compiled or tested.

## Filesystem wire-protocol foundation (implemented; Windows-tested)

`include/savlink/protocol.hpp` and `src/protocol.cpp` define a versioned 24-byte binary frame envelope. Integers are encoded explicitly in big-endian order; no native C++ struct layout is sent over the network. The decoder requires exactly one complete frame and rejects malformed headers, unknown opcodes/flags, non-zero reserved fields, zero request IDs, oversized payloads, truncation, and trailing bytes. Payloads are currently capped at 4 MiB.

The initial opcode allocation covers HELLO, LIST, STAT, OPEN, READ, WRITE, CREATE, MKDIR, RENAME, REMOVE, FLUSH, CLOSE, LOCK, UNLOCK, RESPONSE, and ERROR. A first Windows-only LIST/READ/CLOSE payload schema and TLS-framed request loop are now implemented. Remaining work includes the full writable-operation schemas, opaque file handles, production-grade permission enforcement, race-resistant path handling, and filesystem mounting. See `docs/WIRE_PROTOCOL.md` for the current format and required security rules.

## First authenticated read-only filesystem milestone (Windows-tested)

src/filesystem_service.cpp implements an explicitly rooted read-only share. It lists directory entries and reads bounded byte ranges. Paths must be relative, parent traversal and absolute paths are rejected, and canonical targets must remain within the selected share root. Symlink entries resolving outside the root are omitted. The Windows filesystem engine has since moved to handle-relative access: it pins the selected share root with an open directory handle, resolves each path component relative to the already-open parent handle using NtCreateFile with OBJ_DONT_REPARSE, rejects reparse points, enumerates directories through the opened directory handle, and reads file bytes from the opened file handle. This removes the prior canonicalize-then-open path race for operations beneath the pinned Windows share root. The Linux read-only path has now been changed to pin the approved root with a directory descriptor, walk each component using openat with O_NOFOLLOW, enumerate through fdopendir/fstatat(AT_SYMLINK_NOFOLLOW), and read from the opened file descriptor with pread. This removes canonicalize-then-open for Linux LIST/READ, but the Linux branch has not yet been compiled or run on a Linux host. The Windows native API path passed an adversarial concurrent rename/junction swap stress test on the development machine; supported Windows-version testing remains outstanding.

src/secure_transport.cpp now carries the binary protocol frames inside the TLS 1.3 channel after mutual device authentication. The development commands are --share-listen <root> [port] and --share-connect <host> <root-level-file> [port]. The listener binds to 127.0.0.1 only, serves one client, and permits LIST, READ, and CLOSE. The client lists the remote root and reads the selected root-level file in 1 MiB chunks. The share is read-only.

Automated validation now includes a Windows PowerShell end-to-end test. It creates two isolated working directories and device identities, pairs both devices with explicit approval, establishes a TLS 1.3 session, lists the remote share, reads a known file, and verifies the received contents. This test does not use or modify the user's real .savlink identity/trust database. Linux transport integration, LAN binding, nested-file client browsing, writable operations, and filesystem mounting remain future work.


## Direct Ethernet readiness update — 2026-12-04

This update supersedes the earlier prototype notes above that described LAN pairing and filesystem sharing as loopback-only.

- Windows LAN pairing is available through `--pair-listen-lan` and `--pair-connect-lan`; `--pair-connect-auto` discovers a specific device ID and connects to its advertised pairing port. Both sides still require explicit approval.
- Windows LAN sharing is available through `--share-listen-lan`. It binds to all IPv4 interfaces and starts a background multicast announcer that publishes the actual share TCP port.
- Multicast discovery now refreshes active IPv4 interfaces and group memberships every second. This is important when a direct Ethernet cable is connected after SavLink starts and Windows later assigns a link-local/APIPA address.
- The announcement format continues to use `SAVLINK/1|device-id|host-name|tcp-port`; the normal share service defaults to TCP 45825, pairing defaults to TCP 45823, and multicast discovery uses UDP 45821.
- The discovered-peer structure now retains the announced TCP port. `--auto-mount <device-id> auto <drive>` and the Windows device manager use the discovered service port instead of assuming a fixed port.
- LAN discovery remains unauthenticated. Pairing requires explicit mutual approval; subsequent filesystem sessions require TLS 1.3 and pinned public-key identity verification.
- Direct Ethernet itself has not been physically verified between two PCs. The automated LAN integration test uses an available non-loopback IPv4 interface on one development PC and does not prove cable/APIPA behaviour.
- Windows Firewall rules are not modified by SavLink. The installer must later add narrowly scoped private-network rules for discovery and the selected service ports.

See `docs/DIRECT_ETHERNET_READINESS.md` for the physical verification procedure and remaining product work.
