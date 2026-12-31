#include <cstdlib>
#include <filesystem>
#include <cstdint>
#include <array>
#include <cstdlib>
#include <algorithm>
#include <filesystem>
#include <string>
#include <exception>
#include <iostream>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <span>

#include "savlink/network_discovery.hpp"
#include "savlink/pairing_transport.hpp"
#include "savlink/device_identity.hpp"
#include "savlink/device_signing.hpp"
#include "savlink/network_interfaces.hpp"
#include "savlink/tcp_transport.hpp"
#include "savlink/secure_transport.hpp"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include "savlink/winfsp_remote.hpp"
#endif
#include "savlink/version.hpp"
#include "savlink/trusted_peers.hpp"

namespace
{
    constexpr std::uint16_t default_tcp_port = 45822;
    // LAN discovery is currently announced by the pairing listener (45823).
    // Mounts must connect to the separate authenticated filesystem listener.
    constexpr std::uint16_t default_share_port = 45825;

    const char* interface_kind_name(savlink::network::InterfaceKind kind)
    {
        using savlink::network::InterfaceKind;
        switch (kind)
        {
        case InterfaceKind::ethernet: return "ETHERNET";
        case InterfaceKind::wifi: return "WI-FI";
        case InterfaceKind::loopback: return "LOOPBACK";
        case InterfaceKind::other: return "OTHER";
        default: return "UNKNOWN";
        }
    }

    void print_network_interfaces(bool ethernet_only = false)
    {
        const auto interfaces = savlink::network::enumerate_network_interfaces();
        bool printed = false;
        std::cout << (ethernet_only
            ? "Direct Ethernet adapter diagnostics (read-only):\n"
            : "Local IPv4 network interfaces:\n");
        for (const auto& interface : interfaces)
        {
            if (ethernet_only &&
                (interface.kind != savlink::network::InterfaceKind::ethernet || interface.is_loopback))
                continue;
            printed = true;
            std::cout << "  " << interface.name
                      << " | " << interface.ipv4_address
                      << " | " << (interface.is_up ? "UP" : "DOWN")
                      << " | " << interface_kind_name(interface.kind);
            if (interface.subnet_prefix_length != 0)
                std::cout << " | /" << static_cast<unsigned int>(interface.subnet_prefix_length);
            if (!interface.gateway_address.empty())
                std::cout << " | gateway " << interface.gateway_address;
            if (!interface.adapter_id.empty())
                std::cout << " | adapter " << interface.adapter_id;
            if (ethernet_only)
                std::cout << " | " << (interface.is_physical ? "PHYSICAL" : "VIRTUAL/UNCONFIRMED");
            std::cout << " | " << (interface.dhcp_enabled ? "DHCP" : "STATIC/UNKNOWN");
            std::cout << '\n';
        }
        if (!printed)
            std::cout << (ethernet_only
                ? "No IPv4 Ethernet adapters were found.\n"
                : "No IPv4 network interfaces were found.\n");
        if (ethernet_only)
            std::cout << "No adapter settings were changed.\n";
    }

    unsigned int parse_unsigned(const char* value, unsigned int maximum,
                                const char* description)
    {
        const std::string_view text{value};
        if (text.empty()) throw std::invalid_argument(description);
        unsigned int result = 0;
        for (const char character : text)
        {
            if (character < '0' || character > '9')
                throw std::invalid_argument(description);
            result = result * 10 + static_cast<unsigned int>(character - '0');
            if (result > maximum) throw std::invalid_argument(description);
        }
        return result;
    }

    unsigned int parse_duration(const char* value)
    {
        const auto duration = parse_unsigned(value, 300,
            "Discovery duration must be between 1 and 300 seconds");
        if (duration == 0)
            throw std::invalid_argument("Discovery duration must be between 1 and 300 seconds");
        return duration;
    }

    std::uint16_t parse_port(const char* value)
    {
        const auto port = parse_unsigned(value, 65535, "TCP port must be between 1 and 65535");
        if (port == 0) throw std::invalid_argument("TCP port must be between 1 and 65535");
        return static_cast<std::uint16_t>(port);
    }

#ifdef _WIN32
    int run_ethernet_fallback_helper(const wchar_t* action, std::uint32_t interface_index = 0,
                                     const wchar_t* role = nullptr)
    {
        std::array<wchar_t, 32768> executable{};
        const DWORD length = GetModuleFileNameW(nullptr, executable.data(),
                                                static_cast<DWORD>(executable.size()));
        if (length == 0 || length >= executable.size())
            throw std::runtime_error("Could not locate the SavLink executable.");

        const std::filesystem::path helper =
            std::filesystem::path(executable.data()).parent_path() / L"SavLink-EthernetFallback.ps1";
        if (!std::filesystem::exists(helper))
            throw std::runtime_error("SavLink-EthernetFallback.ps1 is missing beside savlink-node.exe.");

        const std::filesystem::path powershell =
            std::filesystem::path(std::getenv("SystemRoot") ? std::getenv("SystemRoot") : "C:\\Windows") /
            L"System32" / L"WindowsPowerShell" / L"v1.0" / L"powershell.exe";
        std::wstring parameters = L"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +
            helper.wstring() + L"\" -Action " + action;
        if (interface_index != 0)
            parameters += L" -InterfaceIndex " + std::to_wstring(interface_index);
        if (role != nullptr) parameters += L" -Role " + std::wstring(role);

        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = L"runas";
        info.lpFile = powershell.c_str();
        info.lpParameters = parameters.c_str();
        info.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&info)) {
            const DWORD error = GetLastError();
            if (error == ERROR_CANCELLED)
                throw std::runtime_error("Administrator approval was cancelled; no network settings were changed.");
            throw std::runtime_error("Could not start the elevated Ethernet helper (Windows error " +
                                     std::to_string(error) + ").");
        }

        WaitForSingleObject(info.hProcess, INFINITE);
        DWORD exit_code = 1;
        GetExitCodeProcess(info.hProcess, &exit_code);
        CloseHandle(info.hProcess);
        return static_cast<int>(exit_code);
    }
#endif

    void print_usage()
    {
        std::cout << "SavLink " << savlink::version << '\n';
        std::cout << "  --interfaces                 Inspect local IPv4 interfaces\n";
#ifdef _WIN32
        std::cout << "  --ethernet-diagnose          Inspect Ethernet adapters without changing settings\n";
        std::cout << "  --ethernet-fallback-apply index  Assign a random unused 192.168.100.1-254 address (UAC)\n";
        std::cout << "  --ethernet-fallback-restore index                  Remove SavLink temporary IP (UAC)\n";
        std::cout << "  --ethernet-fallback-restore-all                    Recover all SavLink temporary IPs (UAC)\n";
#endif
        std::cout << "  --discover [seconds]         Discover peers (1-300 seconds)\n";
#ifdef _WIN32
        std::cout << "  --auto-mount id [port|auto] [drive] Wait for one trusted peer and mount it automatically (default R:)\n";
#endif
        std::cout << "  --listen [port]              Run loopback-only TCP test listener\n";
        std::cout << "  --connect host [port]        Connect to a TCP test listener\n";
        std::cout << "  --secure-listen [port]       TLS 1.3 + mutual identity test (loopback only)\n";
        std::cout << "  --secure-connect host [port] Connect to a trusted peer using TLS 1.3\n";
        std::cout << "  --share-listen root [port]   Serve a read-only folder over authenticated TLS (loopback)\n";
        std::cout << "  --share-listen-lan root [port] Explicitly expose read-only share on LAN (trusted peers only)\n";
        std::cout << "  --share-listen-write root [port] Enable owner-approved read/write share (loopback)\n";
        std::cout << "  --share-listen-write-lan root [port] Enable owner-approved read/write share on LAN\n";
        std::cout << "  --share-connect host file [port] List remote root and read one root-level file\n";
        std::cout << "  --share-session-check host path [port] Exercise LIST/STAT/OPEN/READ/CLOSE over one persistent TLS session\n";
#ifdef _WIN32
        std::cout << "  --mount-readonly host [port] [drive] Mount a trusted remote share in Explorer (read-only; default R:)\n";
        std::cout << "  --mount-writable host [port] [drive] Mount an owner-approved writable share in Explorer (default R:)\n";
#endif
        std::cout << "  --share-put host local-file remote-path [port] Upload a local file to an owner-approved writable share\n";
        std::cout << "  --share-mkdir host remote-path [port] Create a directory on an owner-approved writable share\n";
        std::cout << "  --share-get host remote-path local-file [port] Download a remote file without overwriting an existing local file\n";
        std::cout << "  --share-rename host source destination [port] Rename or move an item inside the remote share\n";
        std::cout << "  --share-rm host remote-path [port] Remove a remote file or empty directory\n";
        std::cout << "  --share-stat host remote-path [port] Read remote file/directory metadata\n";
        std::cout << "  --crypto-self-test            Test local P-256 signing and verification\n";
        std::cout << "  --pair-listen [port]          Accept one loopback pairing request\n";
        std::cout << "  --pair-connect host [port]    Pair with a loopback listener\n";
        std::cout << "  --pair-listen-lan [port]      Accept one explicitly approved LAN pairing request\n";
        std::cout << "  --pair-connect-lan host [port] Pair with a LAN listener (explicit approval)\n";
        std::cout << "  --pair-connect-auto id       Discover and pair with a LAN peer by device ID (explicit approval)\n";
        std::cout << "  --trusted-peers              List locally pinned device fingerprints\n";
        std::cout << "  --trust-peer id fingerprint name  Add a local fingerprint pin (manual/dev only)\n";
        std::cout << "  --untrust-peer id            Remove a local fingerprint pin\n";
        std::cout << "Default TCP test port: " << default_tcp_port << '\n';
        std::cout << "Default secure-session test port: 45824\n";
    }
}

// Without a local .savlink folder, use the desktop app's identity.
static void use_app_identity()
{
#ifdef _WIN32
    if (_wgetenv(L"SAVLINK_HOME") || std::filesystem::exists(".savlink")) return;
    if (const wchar_t* local = _wgetenv(L"LOCALAPPDATA"))
    {
        const auto shared = std::filesystem::path(local) / L"SavLink" / L"SavLink" / L".savlink";
        if (std::filesystem::exists(shared)) _wputenv_s(L"SAVLINK_HOME", shared.c_str());
    }
#endif
}

int main(int argc, char* argv[])
{
    use_app_identity();
    try
    {
        if (argc > 1 && std::string_view{argv[1]} == "--version")
        {
            std::cout << "SavLink " << savlink::version << '\n';
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--trusted-peers")
        {
            const auto peers = savlink::trust::list_trusted_peers();
            if (peers.empty()) std::cout << "No trusted devices are saved.\n";
            for (const auto& peer : peers)
                std::cout << peer.name << " | " << peer.device_id
                          << " | SHA-256 " << peer.fingerprint << "\n";
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--trust-peer")
        {
            if (argc != 5)
                throw std::invalid_argument("Usage: savlink-node --trust-peer id fingerprint name");
            savlink::trust::trust_peer(argv[2], argv[3], argv[4]);
            std::cout << "Pinned public-key fingerprint for " << argv[4] << ".\n";
            std::cout << "This local pin is not yet a network-authenticated pairing.\n";
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--untrust-peer")
        {
            if (argc != 3)
                throw std::invalid_argument("Usage: savlink-node --untrust-peer id");
            savlink::trust::untrust_peer(argv[2]);
            std::cout << "Trusted-device record removed.\n";
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--crypto-self-test")
        {
            const auto identity = savlink::identity::load_or_create_identity();
            const std::string message = "SavLink pairing signature self-test v1";
            const auto bytes = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(message.data()), message.size());
            auto signature = savlink::identity::sign_challenge(bytes);
            if (!savlink::identity::verify_signature(identity.signing_public_key_hex, bytes, signature))
                throw std::runtime_error("Signature verification failed");
            signature[0] ^= 0x01;
            if (savlink::identity::verify_signature(identity.signing_public_key_hex, bytes, signature))
                throw std::runtime_error("Tampered signature was incorrectly accepted");
            std::cout << "P-256 ECDSA signing: PASS\n";
            std::cout << "Public-key signature verification: PASS\n";
            std::cout << "Tampered-signature rejection: PASS\n";
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--pair-listen")
        {
            if (argc > 3) throw std::invalid_argument("Usage: savlink-node --pair-listen [port]");
            const auto port = argc == 3 ? parse_port(argv[2]) : 45823;
            savlink::pairing::run_pair_listener(port);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--pair-listen-lan")
        {
            if (argc > 3) throw std::invalid_argument("Usage: savlink-node --pair-listen-lan [port]");
            const auto port = argc == 3 ? parse_port(argv[2]) : 45823;
            savlink::pairing::run_pair_listener(port, true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--pair-connect-auto")
        {
            if (argc != 3)
                throw std::invalid_argument("Usage: savlink-node --pair-connect-auto trusted-device-id");
            const auto discovered = savlink::network::wait_for_peer(argv[2]);
            const auto pair_host = !discovered.ipv4_address.empty()
                ? discovered.ipv4_address
                : discovered.ipv6_address + "%" + std::to_string(discovered.ipv6_scope_id);
            std::cout << "Pairing with discovered device " << discovered.name << " at "
                      << pair_host << ':' << discovered.tcp_port << "\n";
            try {
                if (!discovered.ipv4_address.empty()) {
                    savlink::pairing::run_pair_client(discovered.ipv4_address, discovered.tcp_port, true);
                } else {
                    savlink::pairing::run_pair_client(pair_host, discovered.tcp_port, true);
                }
            } catch (const std::exception& ipv4_error) {
                if (discovered.ipv6_address.empty() || discovered.ipv4_address.empty()) throw;
                const auto ipv6_host = discovered.ipv6_address + "%" + std::to_string(discovered.ipv6_scope_id);
                std::cerr << "IPv4 pairing failed (" << ipv4_error.what() << "), trying IPv6 " << ipv6_host << "\n";
                savlink::pairing::run_pair_client(ipv6_host, discovered.tcp_port, true);
            }
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--pair-connect-lan")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --pair-connect-lan host [port]");
            const auto port = argc == 4 ? parse_port(argv[3]) : 45823;
            savlink::pairing::run_pair_client(argv[2], port, true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--pair-connect")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --pair-connect host [port]");
            const auto port = argc == 4 ? parse_port(argv[3]) : 45823;
            savlink::pairing::run_pair_client(argv[2], port);
            return 0;
        }

#ifdef _WIN32
        if (argc > 1 && std::string_view{argv[1]} == "--ethernet-diagnose")
        {
            print_network_interfaces(true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--ethernet-fallback-apply")
        {
            if (argc != 3)
                throw std::invalid_argument("Usage: savlink-node --ethernet-fallback-apply interface-index");
            const auto index = parse_unsigned(argv[2], 4294967295U, "Interface index must be a valid positive integer");
            if (index == 0) throw std::invalid_argument("Interface index must be a valid positive integer");
            return run_ethernet_fallback_helper(L"Apply", index);
        }

        if (argc > 1 && std::string_view{argv[1]} == "--ethernet-fallback-restore")
        {
            if (argc != 3)
                throw std::invalid_argument("Usage: savlink-node --ethernet-fallback-restore interface-index");
            const auto index = parse_unsigned(argv[2], 4294967295U, "Interface index must be a valid positive integer");
            if (index == 0) throw std::invalid_argument("Interface index must be a valid positive integer");
            return run_ethernet_fallback_helper(L"Restore", index);
        }

        if (argc > 1 && std::string_view{argv[1]} == "--ethernet-fallback-restore-all")
        {
            if (argc != 2)
                throw std::invalid_argument("Usage: savlink-node --ethernet-fallback-restore-all");
            return run_ethernet_fallback_helper(L"Recover");
        }
#endif

        if (argc > 1 && std::string_view{argv[1]} == "--interfaces")
        {
            print_network_interfaces();
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--discover")
        {
            if (argc > 3) throw std::invalid_argument("Usage: savlink-node --discover [seconds]");
            const unsigned int duration = argc == 3 ? parse_duration(argv[2]) : 10;
            savlink::network::run_discovery(duration);
            return 0;
        }

#ifdef _WIN32
        if (argc > 1 && std::string_view{argv[1]} == "--auto-mount")
        {
            if (argc < 3 || argc > 6)
                throw std::invalid_argument("Usage: savlink-node --auto-mount trusted-device-id [port] [drive] [stop-event]");
            const std::string target_id = argv[2];
            const auto trusted = savlink::trust::list_trusted_peers();
            const auto peer = std::find_if(trusted.begin(), trusted.end(), [&](const auto& item) {
                return item.device_id == target_id && !item.public_key_hex.empty();
            });
            if (peer == trusted.end())
                throw std::runtime_error("That device is not paired with a full pinned public key. Pair it first.");
            const auto requested_share_port = argc >= 4 && std::string_view{argv[3]} != "auto"
                ? parse_port(argv[3]) : default_share_port;
            const std::string drive = argc >= 5 ? argv[4] : "R:";
            const std::wstring mount_point(drive.begin(), drive.end());
            const auto discovered = savlink::network::wait_for_peer(target_id);
            // wait_for_peer currently receives the pairing listener's discovery
            // announcement (normally 45823), not the filesystem share endpoint.
            // Never reuse discovered.tcp_port for a mount: the TLS filesystem
            // service is a separate listener, currently 45825 by default.
            const auto share_port = requested_share_port;
            const std::string host = !discovered.ipv4_address.empty()
                ? discovered.ipv4_address
                : discovered.ipv6_address + "%" + std::to_string(discovered.ipv6_scope_id);
            std::cout << "Discovered " << peer->name << " at " << host
                      << ":" << discovered.tcp_port << " (pairing/discovery); "
                      << "connecting to filesystem share at " << host
                      << ":" << share_port << " and mounting " << drive << "\n";
            const std::wstring stop_event = argc == 6 ? std::wstring(argv[5], argv[5] + std::strlen(argv[5])) : std::wstring{};
            savlink::winfsp::run_remote_mount(host.c_str(), share_port, mount_point, false, stop_event);
            return 0;
        }
#endif

        if (argc > 1 && std::string_view{argv[1]} == "--listen")
        {
            if (argc > 3) throw std::invalid_argument("Usage: savlink-node --listen [port]");
            const auto port = argc == 3 ? parse_port(argv[2]) : default_tcp_port;
            savlink::transport::run_tcp_listener(port);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--secure-listen")
        {
            if (argc > 3) throw std::invalid_argument("Usage: savlink-node --secure-listen [port]");
            const auto port = argc == 3 ? parse_port(argv[2]) : 45824;
            savlink::secure::run_secure_listener(port);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--secure-connect")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --secure-connect host [port]");
            const auto port = argc == 4 ? parse_port(argv[3]) : 45824;
            savlink::secure::run_secure_client(argv[2], port);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-listen")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --share-listen root [port]");
            const auto share_port = argc == 4 ? parse_port(argv[3]) : 45825;
            savlink::secure::run_share_listener(share_port, std::filesystem::path(argv[2]));
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-listen-lan")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --share-listen-lan root [port]");
            const auto share_port = argc == 4 ? parse_port(argv[3]) : 45825;
            savlink::secure::run_share_listener(share_port, std::filesystem::path(argv[2]), true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-listen-write")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --share-listen-write root [port]");
            const auto share_port = argc == 4 ? parse_port(argv[3]) : 45825;
            savlink::secure::run_share_listener(share_port, std::filesystem::path(argv[2]), false, true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-listen-write-lan")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --share-listen-write-lan root [port]");
            const auto share_port = argc == 4 ? parse_port(argv[3]) : 45825;
            savlink::secure::run_share_listener(share_port, std::filesystem::path(argv[2]), true, true);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-connect")
        {
            if (argc < 4 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --share-connect host file [port]");
            const auto share_port = argc == 5 ? parse_port(argv[4]) : 45825;
            savlink::secure::run_share_client(argv[2], share_port, argv[3]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-session-check")
        {
            if (argc < 4 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --share-session-check host remote-path [port]");
            const auto share_port = argc == 5 ? parse_port(argv[4]) : 45825;
            savlink::secure::RemoteFilesystemClient client(argv[2], share_port);
            const auto entries = client.list("");
            const auto metadata = client.stat(argv[3]);
            std::cout << "Persistent session LIST: " << entries.size() << " entries\n";
            std::cout << "Persistent session STAT: "
                      << (metadata.type == savlink::fsproto::EntryType::directory ? "directory" : "file")
                      << ", " << metadata.size << " bytes\n";
            if (metadata.type == savlink::fsproto::EntryType::file)
            {
                const auto handle = client.open({argv[3], savlink::fsproto::AccessMode::read,
                    savlink::fsproto::CreateMode::open_existing});
                const auto wanted = static_cast<std::uint32_t>(
                    std::min<std::uint64_t>(metadata.size, 64U * 1024U));
                const auto bytes = client.read(handle, 0, wanted);
                client.close(handle);
                if (bytes.size() != wanted)
                    throw std::runtime_error("Persistent session READ returned an incomplete first chunk");
                std::cout << "Persistent session OPEN/READ/CLOSE: PASS (" << bytes.size() << " bytes)\n";
            }
            std::cout << "Persistent authenticated filesystem session: PASS\n";
            return 0;
        }

#ifdef _WIN32
        if (argc > 1 && std::string_view{argv[1]} == "--mount-readonly")
        {
            if (argc < 3 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --mount-readonly host [port] [drive]");
            const auto share_port = argc >= 4 ? parse_port(argv[3]) : 45825;
            const std::string drive = argc == 5 ? argv[4] : "R:";
            if (drive.size() != 2 || drive[1] != ':' ||
                !((drive[0] >= 'A' && drive[0] <= 'Z') || (drive[0] >= 'a' && drive[0] <= 'z')))
                throw std::invalid_argument("Drive must be a letter followed by a colon, e.g. R:");
            const std::wstring mount_point(drive.begin(), drive.end());
            savlink::winfsp::run_remote_mount(argv[2], share_port, mount_point, false);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--mount-writable")
        {
            if (argc < 3 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --mount-writable host [port] [drive]");
            const auto share_port = argc >= 4 ? parse_port(argv[3]) : 45825;
            const std::string drive = argc == 5 ? argv[4] : "R:";
            if (drive.size() != 2 || drive[1] != ':' ||
                !((drive[0] >= 'A' && drive[0] <= 'Z') || (drive[0] >= 'a' && drive[0] <= 'z')))
                throw std::invalid_argument("Drive must be a letter followed by a colon, e.g. R:");
            const std::wstring mount_point(drive.begin(), drive.end());
            savlink::winfsp::run_remote_mount(argv[2], share_port, mount_point, true);
            return 0;
        }
#endif

        if (argc > 1 && std::string_view{argv[1]} == "--share-put")
        {
            if (argc < 5 || argc > 6)
                throw std::invalid_argument("Usage: savlink-node --share-put host local-file remote-path [port]");
            const auto share_port = argc == 6 ? parse_port(argv[5]) : 45825;
            savlink::secure::run_share_put_client(argv[2], share_port,
                std::filesystem::path(argv[3]), argv[4]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-mkdir")
        {
            if (argc < 4 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --share-mkdir host remote-path [port]");
            const auto share_port = argc == 5 ? parse_port(argv[4]) : 45825;
            savlink::secure::run_share_mkdir_client(argv[2], share_port, argv[3]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-get")
        {
            if (argc < 5 || argc > 6)
                throw std::invalid_argument("Usage: savlink-node --share-get host remote-path local-file [port]");
            const auto share_port = argc == 6 ? parse_port(argv[5]) : 45825;
            savlink::secure::run_share_get_client(argv[2], share_port, argv[3],
                std::filesystem::path(argv[4]));
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-rename")
        {
            if (argc < 5 || argc > 6)
                throw std::invalid_argument("Usage: savlink-node --share-rename host source destination [port]");
            const auto share_port = argc == 6 ? parse_port(argv[5]) : 45825;
            savlink::secure::run_share_rename_client(argv[2], share_port, argv[3], argv[4]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-rm")
        {
            if (argc < 4 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --share-rm host remote-path [port]");
            const auto share_port = argc == 5 ? parse_port(argv[4]) : 45825;
            savlink::secure::run_share_remove_client(argv[2], share_port, argv[3]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--share-stat")
        {
            if (argc < 4 || argc > 5)
                throw std::invalid_argument("Usage: savlink-node --share-stat host remote-path [port]");
            const auto share_port = argc == 5 ? parse_port(argv[4]) : 45825;
            savlink::secure::run_share_stat_client(argv[2], share_port, argv[3]);
            return 0;
        }

        if (argc > 1 && std::string_view{argv[1]} == "--connect")
        {
            if (argc < 3 || argc > 4)
                throw std::invalid_argument("Usage: savlink-node --connect host [port]");
            const auto port = argc == 4 ? parse_port(argv[3]) : default_tcp_port;
            savlink::transport::run_tcp_client(argv[2], port);
            return 0;
        }

        print_usage();
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "SavLink error: " << error.what() << '\n';
        return 1;
    }
}
