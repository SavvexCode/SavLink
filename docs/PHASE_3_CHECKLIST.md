# SavLink Product Checklist

A feature is complete only when implemented and verified at the stated scope.

## Product destination

SavLink makes owner-approved storage on another device appear as an ordinary
accessible drive/folder. Users discover and pair devices, select a folder and
permissions, then work with remote storage without manually managing network
details.

## Current verified foundation

- [x] C++20 Windows node application and build structure.
- [x] Persistent device identity, P-256 signing identity and trusted-peer pins.
- [x] TLS 1.3 transport with application-level peer identity authentication.
- [x] Filesystem protocol schemas for LIST, OPEN, READ, WRITE, RENAME, REMOVE,
      LOCK and metadata.
- [x] Windows safe root-relative filesystem access, nested LIST, bounded READ,
      session handles and reparse-point protections for read/write/namespace operations.
- [x] Windows writable file handles with explicit create disposition:
      open-existing, create-new, create-always, open-or-create, truncate-existing.
- [x] Bounded WRITE (maximum 1 MiB per operation) and FLUSH/fsync support.
- [x] Per-handle read/write permission checks; read-only handles reject writes
      and write-only handles reject reads.
- [x] Owner opt-in read/write listener commands. Existing share-listen commands
      remain read-only by default; LAN read/write is a separate explicit command.
- [x] Authenticated TLS server dispatcher supports writable OPEN, WRITE and
      FLUSH when the owner explicitly enables write access.
- [x] Windows upload client sends files in bounded chunks and waits for each
      write acknowledgement, flush acknowledgement and handle/session close.
- [x] Windows build succeeds and CTest passes 8/8 after the latest filesystem operations.
- [x] Loopback end-to-end integration verifies mutual pairing, authenticated
      TLS, LIST/READ, two simultaneous authenticated clients, 2 MiB+ multi-
      chunk upload and byte-for-byte download, STAT, RENAME, REMOVE, MKDIR,
      and file/empty-directory operations. Still a loopback test, not physical LAN.

## Phase 1 — Complete filesystem engine

- [x] Safe read-only browse and read.
- [x] Safe writable file OPEN and create dispositions.
- [x] Bounded WRITE at explicit offsets.
- [x] FLUSH durable-write request.
- [x] File creation through OPEN create dispositions and safe MKDIR in the local filesystem engine.
- [x] Authenticated server dispatcher accepts MKDIR only when owner enables write access.
- [x] Handle-relative RENAME/MOVE for files and directories within the approved root; Windows uses native handle-relative rename and Linux uses descriptor-relative rename.
- [x] Safe non-recursive REMOVE for files and empty directories; recursive removal is deliberately rejected until safe recursive traversal is implemented.
- [x] STAT returns entry type, size, modification timestamp and platform attributes.
- [x] Byte-range shared/exclusive locks and unlocks on open handles; Windows LockFileEx/UnlockFileEx and Linux fcntl lock backend are implemented, with Windows unit coverage.
- [ ] Expand tests for interruption, large files, overwrite, sparse writes,
      permissions, concurrent clients and crash recovery.
- [ ] Final cross-platform filesystem abstraction and Linux validation.

## Phase 2 — Complete remote filesystem client/server

- [x] Authenticated remote LIST and READ client workflow.
- [x] Authenticated remote file upload using WRITE and FLUSH.
- [x] Explicit owner opt-in for remote writes; default remains read-only.
- [x] Authenticated remote MKDIR client command; server enforces owner write permission.
- [x] Remote file download-to-destination client command, including nested remote paths, 1 MiB chunks, progress, temporary-file cleanup and no-overwrite behavior.
- [ ] Interactive file-manager UX (deferred to Phase 5; WinFsp/Explorer will provide the primary filesystem browsing experience first).
- [x] Authenticated remote RENAME/MOVE, non-recursive REMOVE and STAT client commands; server enforces owner write permission for namespace changes.
- [x] Server dispatcher supports byte-range LOCK/UNLOCK operations on authenticated file handles.
- [ ] Transfer cancellation, retries and robust recovery after interrupted network sessions.
- [x] Persistent share listener accepts up to 16 concurrent authenticated client sessions; repeated client sessions verified against one listener.
- [x] Two simultaneous authenticated clients tested against one listener; service enforces a 16-session cap.
- [ ] Higher-load concurrency stress and reconnect/load testing.

## Phase 3 — Physical device and LAN validation

- [x] Added a native C++/OpenSSL Termux test-client implementation for TLS 1.3, TLS-exporter-bound P-256 peer authentication, pairing, LIST, GET and PUT; source and build/test instructions are in `tools/termux_client/`. Android compilation and physical execution are still pending.
- [ ] Validate discovery, pairing, authenticated LIST/READ/WRITE/MKDIR/GET between two physical devices over Wi-Fi/hotspot.
- [ ] Validate laptop-to-laptop Ethernet and document supported network modes.
- [ ] Automatic discovery-to-connect workflow; no manual IP entry in normal use.

## Phase 4 — WinFsp and Windows Explorer integration

- [ ] Integrate WinFsp as the Windows filesystem provider.
- [ ] Mount a paired remote share as a drive or mounted folder.
- [ ] Implement directory enumeration, file open/read/write, metadata,
      rename/delete, flush and filesystem error translation.
- [ ] Handle peer disconnects, reconnects, unavailable files and mount cleanup.
- [ ] Test normal File Explorer workflows and common applications.

## Phase 5 — User interface and product experience

- [ ] Device discovery and pairing screen.
- [ ] Folder selection and owner-controlled permissions.
- [ ] Connect/disconnect and mounted-drive status.
- [ ] Transfer activity, errors and reconnect state.
- [ ] Trusted-device management, settings and installer/first-run experience.

## Phase 6 — Other platforms and transports

- [ ] Android Storage Access Framework integration.
- [ ] Linux filesystem service validation and FUSE integration.
- [ ] Keep platform-specific filesystem code behind a shared interface.
- [ ] Investigate Bluetooth and direct USB transports after core IP networking
      and filesystem semantics are stable.

## Explicit current limitations

- The filesystem engine now supports file OPEN/create dispositions, WRITE,
  FLUSH, MKDIR, handle-relative RENAME/MOVE, non-recursive REMOVE and STAT.
  Authenticated CLI clients expose upload, download, mkdir, rename, remove and
  stat and byte-range locking. Recursive directory deletion remains unimplemented; REMOVE supports files and empty directories.
- Upload/download are CLI workflows, not yet an interactive file manager.
  Downloads use a temporary file and refuse to overwrite an existing destination.
- The end-to-end test simulates two devices with separate local processes on
  loopback. It verifies two simultaneous clients, multi-chunk upload, byte-for-
  byte download, STAT, RENAME, REMOVE and MKDIR. Physical LAN is not yet verified.
- No WinFsp mount, Explorer drive, GUI, installer, native Android app, or
  validated Linux build exists yet.
- Default share commands remain read-only. Writable access requires an explicit
  owner-selected write-enabled command.
- No firewall rules, drivers, Windows network settings or unrelated PC files
  have been changed by this project work.
