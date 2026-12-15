# SavLink Wire Protocol v1

## Purpose

This is the binary message envelope for SavLink peer sessions. It is designed for
live remote-storage access: requests refer to files and directories on the peer;
they do not imply copying or synchronizing an entire device.

The frame codec is transport-independent and is designed to run inside an authenticated, encrypted TLS 1.3 connection. The frame codec itself does not encrypt or authenticate messages.

## Frame layout

All multi-byte integers use network byte order (big-endian). The header is exactly
24 bytes. Never send a native C++ struct.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | ASCII magic `SVLK` |
| 4 | 2 | Protocol version (1) |
| 6 | 2 | Opcode |
| 8 | 2 | Flags |
| 10 | 2 | Reserved; must be zero |
| 12 | 8 | Request ID; zero is reserved |
| 20 | 4 | Payload length |
| 24 | variable | Payload |

Maximum payload is 4 MiB. The decoder accepts exactly one complete frame and
rejects truncation, trailing bytes, unsupported versions, unknown opcodes,
unknown flags, non-zero reserved bits, zero request IDs, and oversized payloads.

TCP/TLS is a byte stream, not a message transport. The session layer must read
exactly 24 header bytes, validate the declared length before allocation, then read
exactly that many payload bytes. It must handle partial reads and writes, EOF,
timeouts, and TLS close-notify.

## Opcode allocation

| Opcode | Operation | Intended semantics |
|---:|---|---|
| 1 | HELLO | Negotiate session capabilities and limits |
| 10 | LIST | List entries in an authorized shared directory |
| 11 | STAT | Read metadata for a path or open handle |
| 12 | OPEN | Open a file with requested access mode |
| 13 | READ | Read a bounded byte range from a handle |
| 14 | WRITE | Write a bounded byte range to a handle |
| 15 | CREATE | Create a new file without overwriting unexpectedly |
| 16 | MKDIR | Create a directory |
| 17 | RENAME | Rename/move within permitted share boundaries |
| 18 | REMOVE | Delete a file or directory under explicit semantics |
| 19 | FLUSH | Request durable flush of pending writes |
| 20 | CLOSE | Release a remote handle |
| 21 | LOCK | Acquire a byte-range or file lock |
| 22 | UNLOCK | Release a lock |
| 100 | RESPONSE | Successful response correlated by request ID |
| 101 | ERROR | Structured failure correlated by request ID |

Flags: bit 0 marks a response; bit 1 marks an asynchronous event. All other bits
are invalid in version 1.

## Filesystem operation payload schemas

The typed payload codec is implemented in `filesystem_protocol.hpp/.cpp`. All
integers are big-endian. Strings are length-prefixed UTF-8; path fields are limited
to 4096 bytes and reject embedded NUL. Decoders reject truncated fields, invalid
enum/boolean values, and trailing bytes.

| Operation | Payload fields |
|---|---|
| LIST / STAT / CREATE / MKDIR | one 16-bit length-prefixed path; LIST may use an empty path for the share root |
| OPEN | path, access mode (read/write/read-write), create disposition (open-existing/create-new/create-always/open-or-create/truncate-existing) |
| READ | 64-bit opaque handle, 64-bit offset, 32-bit length (maximum 1 MiB) |
| WRITE | 64-bit opaque handle, 64-bit offset, 32-bit data length, data (maximum 1 MiB) |
| FLUSH / CLOSE | 64-bit opaque handle |
| RENAME | source path, destination path, one-byte replace-existing flag |
| REMOVE | path, one-byte recursive flag |
| LOCK / UNLOCK | 64-bit handle, 64-bit offset, 64-bit nonzero length, one-byte exclusive flag |
| LIST response | 32-bit count, then name and metadata for each entry |
| STAT / OPEN response metadata | entry type, 64-bit size, signed 64-bit modified time in Unix nanoseconds, 32-bit attributes |
| ERROR | 16-bit error code, 16-bit message length, UTF-8 diagnostic |

The codecs define and validate the wire representation only. The authenticated
server still exposes only the earlier read-only LIST/READ/CLOSE subset until the
writable handle engine and operation dispatch are implemented and tested.

## Secure-session transport prototype

The development secure-session commands are --secure-listen [port] and --secure-connect host [port] (default port 45824). The listener binds only to 127.0.0.1. Both endpoints require TLS 1.3; there is no plaintext or older-TLS fallback. The server creates a temporary self-signed transport certificate. The client deliberately does not rely on public certificate authorities: application identity is verified separately using the pinned P-256 public keys from explicit pairing.

After the TLS handshake, endpoints exchange device IDs and fresh 32-byte nonces inside the encrypted channel. Schannel/OpenSSL exports 32 bytes using the same SavLink-specific EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1 label. Both sides sign the canonical transcript and verify the peer signature against the full pinned public key in the local trusted-peer registry. The transcript therefore binds the peer identities and proof of possession to this particular TLS connection.

The Windows Schannel implementation uses an ephemeral RSA transport certificate, enforces TLS 1.3, uses bounded socket timeouts, handles partial handshake input and Schannel extra buffers, and bounds encrypted record buffers. The Linux OpenSSL 3 implementation uses an ephemeral RSA certificate, TLS 1.3 min/max protocol bounds, exporter material, and socket timeouts. The Linux implementation still needs compilation and live testing on Linux.

The standalone secure-session diagnostic does not perform file operations. The separate Windows share-mode prototype now enables read-only LIST/READ/CLOSE operations after successful authentication. Both listeners remain loopback-only. Do not expose the service to LAN interfaces until handle-based path safety, authorization, and the remaining filesystem request layers are implemented and tested.
## First read-only filesystem session milestone

The Windows development command pair `--share-listen <root> [port]` and
`--share-connect <host> <root-level-file> [port]` now exercises the first
end-to-end filesystem operations inside the authenticated TLS 1.3 session.
The listener binds only to 127.0.0.1 and serves one explicitly supplied root
directory as read-only. The client requests a root LIST, displays returned
entry names/types/sizes, then reads the selected root-level file in bounded
1 MiB chunks. The session ends with a CLOSE request/response.

Version 1 payloads used by this prototype:

- LIST request: UTF-8 relative directory path; empty means the approved root.
- LIST response: 32-bit entry count, then repeated 16-bit UTF-8 name length,
  name bytes, 8-bit type (1 directory, 0 file), and 64-bit file size.
- READ request: 16-bit UTF-8 relative path length, path bytes, 64-bit offset,
  and 32-bit byte count.
- READ response: raw file bytes.
- CLOSE request/response: empty payload.
- ERROR response: UTF-8 diagnostic message.

All multi-byte fields are big-endian. Requests use non-zero request IDs and
responses echo those IDs. READ is capped at 1 MiB per request. The Windows read-only share pins the approved root directory with an open
handle. Each path component is opened relative to its already-open parent using
NtCreateFile with OBJ_DONT_REPARSE and FILE_OPEN_REPARSE_POINT; reparse points
are rejected. Directory enumeration and file reads operate on the resulting
handles rather than reopening a previously checked pathname. This prevents a
local path/symlink swap from redirecting a request outside the pinned root.
The Windows filesystem unit test creates an external directory junction, verifies
that it is omitted from LIST, and verifies that neither traversing the junction
nor reading a file beneath it succeeds. The Linux source now uses descriptor-relative
path traversal, but still requires a Linux build and equivalent symlink/race tests
before it can be exposed to LAN clients.

This is a development milestone, not a production filesystem server. It is
Windows-only at the TLS integration layer, loopback-only, accepts one client,
and supports LIST/READ/CLOSE only. Windows path access is handle-relative;
Linux now has descriptor-relative read-only path access in source, pending a Linux
build and adversarial validation. The Windows implementation passed an adversarial concurrent directory/junction
rename stress test on the development machine; supported Windows-version testing
remains outstanding. The Linux read-only path has been converted to pinned-root
descriptor-relative traversal with openat/O_NOFOLLOW and pread, but it has not yet
been compiled or validated on a Linux host. No write, create, delete, rename, lock,
persistent mount, or Explorer integration is enabled yet. The separate Linux TLS
transport has not been compiled or validated in this environment.

## Filesystem protocol rules still required before general file operations

- A versioned payload schema for every opcode, using bounded length-prefixed
  fields rather than delimiter-separated paths.
- Server-side share-root authorization on every operation; never trust a client
  path to remain inside an approved root after normalization or symlink traversal.
- Stable opaque file handles; clients must not pass host-native file descriptors.
- Explicit access modes, create disposition, overwrite behavior, and delete rules.
- Bounded READ/WRITE sizes, offsets, request IDs, and in-flight request counts.
- Metadata mapping for Windows and POSIX, including unsupported features.
- Defined error codes, atomic rename behavior, flush/durability semantics,
  interruption recovery, concurrent access, and lock lifetime.
- Request replay and duplicate handling, cancellation, and peer disconnect cleanup.

## Security requirements

- TLS 1.3 only; no plaintext fallback.
- Authenticate the remote device against the public key saved during explicit pairing.
- Bind the authenticated device identity to the encrypted TLS session to prevent
  an intermediary from relaying identity proof between separate TLS connections.
- Reject unknown devices and changed public keys before accepting filesystem requests.
- Authorize each operation against the share owner's configured permissions.
- Discovery announcements never confer trust or filesystem access.

