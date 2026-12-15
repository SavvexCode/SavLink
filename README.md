# SavLink

SavLink is a secure, peer-to-peer remote filesystem that lets trusted devices access owner-approved folders across a local network. Its C++ core provides device discovery, pairing, authenticated sessions, and filesystem operations, while platform adapters connect those capabilities to familiar file-management interfaces.

SavLink is designed for local-first use over Wi-Fi and Ethernet, without requiring a cloud account or internet connection.
You can easily mount and connect devices easily while offline using wifi,ethernet and letter USB to USB cables.
SavLink eliminates the need for you to manually configure complex concepts to simply connect your devices.For instance when connected two windows PCs with ethernet cable you would need to manually configure IP Adresses,disable some feature and more.With SavLink you need only install it on both devices and hundles the rest for yah. 

## Architecture

```mermaid
flowchart TB
    A["Applications<br/>Windows desktop · Android · Linux"] --> B["Filesystem integration<br/>WinFsp · Android Storage Access Framework"]
    B --> C["SavLink C++ Core<br/>Discovery · pairing · permissions · filesystem protocol"]
    C --> D["Security<br/>P-256 device identity · TLS 1.3 sessions"]
    D --> E["LAN transports<br/>Wi-Fi · Ethernet"]
```

## Features and implementation status

- **Peer discovery:** Windows IPv4 LAN discovery is implemented; network multicast availability depends on the local network.
- **Device identity and trust:** P-256 signing identities, trusted-peer records, and explicit pairing/approval flows are implemented in the current code.
- **Secure sessions:** TLS 1.3 transport and application-level peer authentication are implemented; platform-specific validation is not complete on every OS.
- **Remote filesystem:** listing, metadata, read/write, directory creation, rename, removal, flush, and byte-range locking operations are implemented in the core.
- **Windows integration:** WinFsp read-only and writable loopback mount tests have been implemented. Physical-device interoperability remains to be verified.
- **Android integration:** an Android app and SAF-backed share adapter are present; complete physical-device pairing, mounting, and transfer validation remains outstanding.
- **Linux:** core and OpenSSL platform implementations are present, but Linux build and runtime validation remain outstanding.
- **Automated tests:** the latest recorded Windows CTest run passed 9/9 tests; rerun the suite on the current checkout before relying on that result.

SavLink is under active development. In particular, physical Windows-to-Android validation, direct PC-to-PC Ethernet verification, reconnect/recovery, and production-ready application workflows remain work in progress. See [the engineering log](docs/ENGINEERING_LOG.md) for historical diagnostic records and [the documentation index](docs/README.md) for technical references.

## Build

### Requirements

- CMake 3.20 or newer.
- A C++20 compiler and a supported build tool (for example, Ninja or a platform-native generator).
- **Windows:** WinFsp runtime and development files are required by the current Windows build configuration.
- **Linux:** OpenSSL 3.0 development libraries are required.

### Configure and compile

Run these commands from the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

On multi-configuration generators such as Visual Studio, select the configuration explicitly:

```sh
cmake --build build --config Debug --parallel
```

### Run tests

```sh
ctest --test-dir build --output-on-failure
```

Windows integration tests are registered when PowerShell is available. WinFsp-specific tests require a correctly installed WinFsp environment. Some end-to-end tests are Windows-only; the available test set therefore varies by platform.

### Android application

The Android project uses Gradle and requires an installed Android SDK. From the repository root, build the debug APK with the platform wrapper:

```powershell
.\\apps\\android\\gradlew.bat -p apps\\android :app:assembleDebug
```

On Linux or macOS, use the shell wrapper:

```sh
./apps/android/gradlew -p apps/android :app:assembleDebug
```

The generated APK is written under `apps/android/app/build/outputs/apk/`. Android instrumentation/device tests and physical-device interoperability should be run separately; they are not part of the root CTest suite.
### Optional Qt desktop dashboard

The Qt dashboard is an optional Windows target and is disabled by default. Enable it when Qt 6.8 Widgets is installed:

```sh
cmake -S . -B build-qt -DSAVLINK_BUILD_QT_DESKTOP=ON
cmake --build build-qt --config Release --parallel
```

## Repository layout

```text
SavLink/
├── apps/
│   ├── android/                 # Android application and SAF integration
│   ├── node/                    # SavLink node entry point
│   └── windows/                 # Windows desktop applications
├── docs/                        # Architecture, protocol, platform, and engineering docs
│   ├── ENGINEERING_LOG.md       # Dated diagnostics and historical engineering notes
│   └── README.md                # Documentation index
├── include/savlink/             # Public C++ interfaces
├── platform/
│   ├── linux/                   # Linux-specific implementations
│   └── windows/                 # Windows and WinFsp implementations
├── src/                         # Shared C++ implementation
├── tests/
│   ├── fixtures/                # Test data, including physical-test-share
│   └── ...                      # Unit and integration tests
├── tools/                       # Developer and packaging utilities
├── CMakeLists.txt
├── .gitignore
└── README.md
```

## Documentation

Start with [the documentation index](docs/README.md). Protocol and architecture details are maintained separately from this user-facing overview.

## Security note

SavLink is intended for trusted local peers, but it is still under development. Do not expose share services to untrusted networks or use it for sensitive data until the security model and platform implementations have been independently reviewed and validated.

## License

This project is licensed under the [MIT License](LICENSE).
