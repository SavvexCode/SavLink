# SavLink Pairing Protocol — Development Version 1

## Implemented exchange

The current development pairing command is restricted to IPv4 loopback. The listener binds to 127.0.0.1 and the client rejects non-loopback destination addresses. This restriction is intentional: the prototype is not ready to accept pairing attempts from a LAN.

1. The server and client load their persistent device ID and P-256 public key.
2. Each side generates a fresh 32-byte cryptographically random nonce.
3. They exchange versioned HELLO messages containing device ID, public key, and nonce.
4. Both construct the same canonical transcript. It includes the protocol label/version, explicit SERVER and CLIENT roles, both device IDs, both public keys, and both nonces.
5. The client signs the transcript with its persistent private key and the server verifies the signature.
6. The server signs the same transcript and the client verifies it.
7. Both sides display the peer device ID and SHA-256 public-key fingerprint. Both users must type YES to approve.
8. Only after both approvals does each side save the other device in its local trusted-peer registry.

The fresh nonces prevent a previously captured signature exchange from being replayed as a new pairing. The transcript binds the proof to both identities, both public keys, both nonces, and each side's role.

## Commands

Run these in separate terminals on the same computer:

```powershell
.\build\savlink-node.exe --pair-listen
.\build\savlink-node.exe --pair-connect 127.0.0.1
```

Default pairing port: TCP 45823. A different port can be supplied to either command.

Both users must type the exact word YES. Any other answer rejects pairing. A peer whose device ID is already pinned to a different fingerprint is not silently re-keyed; the trust registry refuses the replacement.

## Current verification

- Windows build succeeds.
- P-256 signature self-test passes, including rejection of a tampered signature.
- A two-process loopback integration run using separate working directories and separate identities completed mutual signature verification and approval.
- Both test identities saved the other's ID and matching SHA-256 fingerprint in their independent trust registries.
- Existing CTest suite passes 3/3.

## Security boundaries / not yet production-ready

- Pairing is loopback-only. Do not expose this listener to Wi-Fi or Ethernet yet.
- This exchange authenticates identities for the pairing event; it does not establish an encrypted data channel.
- The approval prompt is a development CLI, not the final user interface.
- Fingerprints should be compared over an independent trusted channel when users need assurance they are approving the intended physical device.
- There is not yet a TLS 1.3 session, certificate/key pinning for reconnects, or authenticated reconnection protocol.
- No file operations are available through this pairing channel.
- Protocol framing is currently bounded line-oriented text for the prototype. It needs a formal, tested message framing and parser before production.
- Linux implementation has not yet been compiled or exercised. Linux nonce generation and OpenSSL signing paths need platform validation.
- The existing TCP test listener on port 45822 remains a separate unauthenticated loopback-only transport proof-of-concept.

Next security milestone: establish an encrypted authenticated session using a vetted TLS 1.3 implementation and bind its peer identity to the saved trusted fingerprint before any filesystem request is accepted.



## LAN pairing extension — 2026-12-04

The earlier loopback-only description above is retained as the original prototype history. The Windows implementation now also supports explicit LAN pairing:

- `--pair-listen-lan [port]` binds to all IPv4 interfaces instead of loopback.
- While the LAN listener is active, it announces its actual pairing TCP port over SavLink multicast (239.255.42.99:45821).
- `--pair-connect-auto <device-id>` discovers the exact requested device ID, reads the announced pairing port, and connects without requiring the user to type an IP address.
- Both devices still display the peer identity/fingerprint and require the exact YES approval. A discovered device is not trusted automatically.
- The listener is single-use and stops after the pairing exchange. The normal share server is started separately after pairing.
- The new automated Windows LAN integration test verifies discovery-based pairing with isolated temporary identities. Physical direct-Ethernet pairing still requires two-PC cable verification.

The pairing exchange remains a development CLI workflow. The final Windows and Android applications will provide a graphical pairing and fingerprint-confirmation experience.
