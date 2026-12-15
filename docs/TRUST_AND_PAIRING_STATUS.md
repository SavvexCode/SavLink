# Trust and pairing status

## Implemented prototype

SavLink currently has a local trusted-device registry stored at `.savlink/trusted-peers.txt` relative to the process working directory.

Each record contains:

- A 128-bit device ID represented as 32 lowercase hexadecimal characters.
- A SHA-256 public-key fingerprint represented as 64 lowercase hexadecimal characters.
- A short local device label.

The CLI supports listing, adding, and removing local fingerprint pins:

- `--trusted-peers`
- `--trust-peer <device-id> <fingerprint> <name>`
- `--untrust-peer <device-id>`

The registry validates record syntax and refuses to silently replace the fingerprint already pinned to a device ID. On Windows, updates use `MoveFileExW` with replacement and write-through flags. On Linux, updates use filesystem rename and restrict the resulting file to owner read/write permissions.

## Security boundary — not pairing yet

The current CLI pin command accepts a fingerprint supplied by the local operator. It does not exchange public keys with another device, prove possession of a private key, authenticate a network connection, or encrypt traffic.

Discovery remains unauthenticated. The TCP test listener remains bound to `127.0.0.1` and is an unauthenticated local proof-of-concept. Neither component may be exposed as a LAN file service.

## Next security milestone

Implement a mutually authenticated pairing handshake before enabling peer-to-peer TCP sessions:

1. Exchange protocol version, device IDs, and public signing keys.
2. Exchange fresh cryptographically random challenges/nonces.
3. Sign a canonical transcript that binds both device identities, both public keys, both challenges, and the protocol version.
4. Verify each signature against the exchanged public key and verify the expected fingerprint.
5. Require explicit user approval before saving either peer as trusted.
6. Reject replayed, malformed, oversized, or version-incompatible messages.
7. Authenticate subsequent connections using the pinned identity and establish an encrypted session using a vetted standard protocol/library.

Do not implement cryptographic primitives manually. The existing P-256 ECDSA and SHA-256 identity foundation should be used through platform cryptography APIs or a vetted TLS implementation.

## Validation status

- Windows build succeeds.
- Existing CTest suite passes 2/2; these tests currently cover version output and interface enumeration, not the trust registry's full behavior.
- CLI help displays the trust commands and an empty registry is reported correctly.
- Linux compilation and tests remain outstanding.
