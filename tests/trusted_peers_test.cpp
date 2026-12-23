#include "savlink/trusted_peers.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace
{
    void require(bool condition, const char* message)
    {
        if (!condition) throw std::runtime_error(message);
    }

    template <typename Function>
    void require_throws(Function&& function, const char* message)
    {
        try { function(); }
        catch (const std::exception&) { return; }
        throw std::runtime_error(message);
    }
}

int main()
{
    const std::filesystem::path data_dir = ".savlink";
    try
    {
        std::filesystem::remove_all(data_dir);
        require(savlink::trust::list_trusted_peers().empty(), "new registry should be empty");

        const std::string id(32, 'a');
        const std::string fingerprint(64, 'b');
        const std::string public_key = "04" + std::string(128, 'c');

        // Legacy/manual fingerprint-only pin remains supported.
        savlink::trust::trust_peer(id, fingerprint, "Phone");
        auto peers = savlink::trust::list_trusted_peers();
        require(peers.size() == 1, "add/list should return one peer");
        require(peers[0].device_id == id && peers[0].fingerprint == fingerprint &&
                peers[0].name == "Phone" && peers[0].public_key_hex.empty(),
                "legacy peer fields should match");

        // A completed pairing upgrades the same fingerprint pin with its public key.
        savlink::trust::trust_peer(id, fingerprint, public_key, "Phone");
        peers = savlink::trust::list_trusted_peers();
        require(peers.size() == 1 && peers[0].public_key_hex == public_key,
                "paired public key should be persisted");

        savlink::trust::trust_peer(id, fingerprint, public_key, "My Phone - Laptop");
        peers = savlink::trust::list_trusted_peers();
        require(peers.size() == 1 && peers[0].name == "My Phone - Laptop",
                "same key should allow persistent names containing spaces");

        require_throws([&] {
            savlink::trust::trust_peer(id, std::string(64, 'd'), public_key, "Phone");
        }, "fingerprint replacement must be rejected");
        require_throws([&] {
            savlink::trust::trust_peer(id, fingerprint, "04" + std::string(128, 'd'), "Phone");
        }, "public-key replacement must be rejected");
        require_throws([&] { savlink::trust::trust_peer("bad-id", fingerprint, "Phone"); },
                       "malformed device ID must be rejected");
        require_throws([&] { savlink::trust::trust_peer(id, fingerprint, "two\twords"); },
                       "tabs in label must be rejected");
        require_throws([&] {
            savlink::trust::trust_peer(std::string(32, 'e'), fingerprint, "not-a-public-key", "Phone");
        }, "malformed public key must be rejected");

        savlink::trust::untrust_peer(id);
        require(savlink::trust::list_trusted_peers().empty(), "untrust should remove peer");
        require_throws([&] { savlink::trust::untrust_peer(id); },
                       "removing an unknown peer should fail");

        // Original three-field records remain readable and are upgraded on the next write.
        std::filesystem::create_directories(data_dir);
        {
            std::ofstream legacy(data_dir / "trusted-peers.txt");
            legacy << std::string(32, '1') << ' ' << std::string(64, '2') << " OldPhone\n";
        }
        peers = savlink::trust::list_trusted_peers();
        require(peers.size() == 1 && peers[0].public_key_hex.empty(),
                "legacy registry record should remain readable");

        // Malformed records must never be overwritten.
        {
            std::ofstream malformed(data_dir / "trusted-peers.txt", std::ios::trunc);
            malformed << "not-a-valid-record\n";
        }
        require_throws([] { (void)savlink::trust::list_trusted_peers(); },
                       "malformed registry must be rejected");
        std::filesystem::remove_all(data_dir);

        std::cout << "Trusted-peer registry tests passed.\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::filesystem::remove_all(data_dir);
        std::cerr << "Trusted-peer registry test failed: " << error.what() << '\n';
        return 1;
    }
}
