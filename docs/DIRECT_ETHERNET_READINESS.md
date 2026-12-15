# SavLink direct Ethernet readiness — 2026-12-04

## Status

**Software path implemented; direct-cable, two-physical-PC verification remains outstanding.**

This milestone connects the existing discovery, pairing, authenticated share-server, and WinFsp mount paths. It does not claim that an actual Ethernet cable has been tested.

## Intended direct-cable flow

1. Connect two Windows PCs with Ethernet. No router or DHCP server is required for the intended direct-link test.
2. Windows should assign link-local IPv4 addresses (normally 169.254.0.0/16) if DHCP is unavailable. SavLink does not configure static addresses or change adapter settings.
3. The sharing PC starts an explicitly approved share. Its Windows TCP listener binds to all IPv4 interfaces in LAN mode and announces its actual TCP port over SavLink multicast.
4. The connecting PC discovers the exact device ID, verifies that the peer is already trusted (or performs an explicit one-time pairing), and connects to the advertised TCP endpoint.
5. TLS 1.3 session authentication verifies the pinned SavLink device public keys before filesystem requests are accepted.
6. The Windows client mounts the remote share through the existing WinFsp filesystem engine.

Wi-Fi and Ethernet use the same IP discovery, TCP/TLS, filesystem protocol, and WinFsp code paths.

## Implemented in this milestone

### Dynamic IPv4 discovery

- Multicast group: 239.255.42.99, UDP 45821, TTL 1.
- Discovery joins the multicast group on every active, non-loopback IPv4 interface and listens for service announcements; LAN share and pairing listeners send announcements on each interface.
- Both the bounded discovery command and the indefinite trusted-peer waiter refresh interface enumeration and multicast memberships every second.
- This allows an Ethernet interface and its later-assigned APIPA address to become usable after SavLink has already started.
- The discovery packet carries the remote TCP service port. The discovered-peer result now preserves that port instead of discarding it.
- Discovery clients are passive listeners; only active LAN share and pairing services announce endpoints, avoiding false advertisements for clients that are not listening for file requests.

### Windows sharing service announcement

- `--share-listen-lan <folder> [port]` binds the authenticated filesystem server to INADDR_ANY.
- In LAN mode, the share server starts its own background multicast announcer.
- The announcer publishes the exact TCP port that the listener is bound to, every two seconds.
- The announcer refreshes IPv4 interfaces while running. Loopback-only share mode does not advertise a LAN endpoint.
- Existing TLS 1.3 and pinned-device authentication remain mandatory; discovery alone never grants access.

### Automatic first pairing

- `--pair-listen-lan [port]` binds the one-time pairing listener to all IPv4 interfaces and announces its actual pairing port.
- `--pair-connect-auto <trusted-device-id>` discovers that exact device ID and connects to its announced pairing port. Both users must still explicitly approve the peer.
- Existing `--pair-connect-lan <host> [port]` remains available for diagnostics.
- Pairing is a one-time trust bootstrap; subsequent connections use the pinned identity authentication inside TLS 1.3.

### Automatic mounting

- `--auto-mount <trusted-device-id> auto <drive>` waits for the exact trusted device and uses its advertised TCP share port.
- The Windows device manager now asks the worker to use the discovered port rather than hard-coding 45825.
- The existing multi-device drive allocation, per-drive WinFsp service identity, and asynchronous unmount path are preserved.

## Development commands

On the computer that will share a folder:

```powershell
.\savlink-node.exe --share-listen-lan "C:\Path\To\ApprovedFolder"
```

For first-time pairing, start this on the sharing PC:

```powershell
.\savlink-node.exe --pair-listen-lan
```

On the connecting PC, discover the announced device ID:

```powershell
.\savlink-node.exe --discover 10
```

Then pair with the displayed device ID. Both PCs must explicitly approve the identity/fingerprint:

```powershell
.\savlink-node.exe --pair-connect-auto <sharing-device-id>
```

After both sides approve pairing, start the share service on the sharing PC. On the connecting PC, the Windows manager can mount the trusted device. The development CLI equivalent is:

```powershell
.\savlink-node.exe --auto-mount <sharing-device-id> auto S:
```

These commands are development controls, not the final user interface. The app phase will replace manual command launching with share-folder controls, pairing UI, and background lifecycle management.

## Firewall boundary

SavLink does not disable Windows Firewall or modify network settings.

For a physical test, Windows Firewall may need narrowly scoped inbound permission for:
- UDP 45821 for SavLink multicast discovery.
- TCP 45823 while first-time LAN pairing is active.
- TCP 45825 for the default LAN share service (or the chosen custom share port).

The installer phase must create least-privilege rules for the appropriate private-network profile and handle custom ports safely. Do not disable the firewall globally.

## Automated verification

The new `authenticated_lan_discovery` CTest:
- Creates two isolated temporary device identities and trust registries.
- Performs explicit mutual pairing through LAN multicast discovery.
- Starts a LAN-mode share server.
- Confirms that another SavLink process discovers the advertised live TCP port.
- Connects to the share through a non-loopback IPv4 address.
- Completes an authenticated TLS 1.3 filesystem session.

This test uses an available network interface on the development PC. It is not a substitute for a two-computer direct-Ethernet cable test.

The existing authenticated filesystem loopback and WinFsp mount tests remain part of the regression suite. All tests run in isolated temporary directories; the user's real identity/trust registry and active mounted drives are not used by the LAN integration test.

## Physical verification still required

- [ ] Connect two physical Windows PCs directly by Ethernet, with no router.
- [ ] Verify both Ethernet adapters report link-up.
- [ ] Verify Windows assigns usable 169.254.x.x addresses without manual configuration.
- [ ] Verify discovery works with Wi-Fi disabled on both PCs.
- [ ] Complete one-time pairing using device-ID discovery and explicit approval.
- [ ] Start a selected-folder share and confirm automatic peer discovery.
- [ ] Mount the remote share in Explorer without typing an IP address or TCP port.
- [ ] Browse nested directories and open/play/copy files.
- [ ] Disconnect and reconnect the cable; verify recovery and safe unmount behaviour.
- [ ] Repeat with both PCs sharing folders in both directions.

## Known product work after physical verification

- Windows GUI controls for selecting and managing shared folders are not yet part of the device-manager window.
- Background/tray supervision, persistent mount recovery, and remembered drive preferences remain app work.
- The installer must package WinFsp/runtime dependencies and configure narrowly scoped firewall rules.
- Android remote browsing of PC files remains a separate feature; the Android app currently acts as a share provider for the Windows client.
- Linux transport and filesystem paths still require native Linux build and runtime validation.
