# SavLink Product Vision

## The problem

Moving files between computers is often more complicated than it should be. Users may need to locate network settings, configure sharing, enter addresses, and understand permissions before they can reach another computer's files.

## The intended experience

After installation and one-time user-approved pairing, a user should be able to open SavLink and access the folders the other computer has chosen to share. Both computers can share at the same time. Normal use should require as little interaction as safely possible.

## Supported connection types

1. Ethernet
2. Wi-Fi
3. Bluetooth

Ethernet and Wi-Fi normally carry IP traffic. Bluetooth has different APIs and connection models, so it will use a transport adapter behind the same simple user experience. We must test Windows-to-Windows and Windows-to-Linux behavior before promising a particular Bluetooth mode or speed.

## Core product rules

- Lightweight: avoid unnecessary background work, dependencies, and heavyweight services.
- Simple: users should not need to understand IP addresses, ports, protocols, or mount commands.
- Safe: unknown devices are not trusted; sharing is off until the owner selects folders and permissions.
- Local-first: direct local connections do not require cloud services or internet access.
- Honest: disconnected peers are unavailable; remote files are not local copies.
- Cross-platform: preserve a common core while isolating OS-specific behavior.

## Out of scope for the first milestone

- Graphical interface
- Virtual drive or filesystem mount
- Automatic IP reconfiguration
- Firewall modifications
- Installer or background service
- File transfer and synchronization

These come only after discovery, protocol, and security foundations are tested.
