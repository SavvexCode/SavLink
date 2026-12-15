#pragma once

#include <string>
#include <vector>

namespace savlink::trust
{
    struct TrustedPeer
    {
        std::string device_id;
        std::string fingerprint;
        std::string public_key_hex;
        std::string name;
    };

    [[nodiscard]] std::vector<TrustedPeer> list_trusted_peers();

    // A fingerprint-only pin is retained for manual development pins.
    // Network-paired devices must store the public key as well.
    void trust_peer(const std::string& device_id,
                    const std::string& fingerprint,
                    const std::string& name);
    void trust_peer(const std::string& device_id,
                    const std::string& fingerprint,
                    const std::string& public_key_hex,
                    const std::string& name);
    void untrust_peer(const std::string& device_id);
}
