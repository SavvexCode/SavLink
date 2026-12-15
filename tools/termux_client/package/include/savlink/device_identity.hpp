#pragma once

#include <string>

namespace savlink::identity
{
    struct DeviceIdentity
    {
        std::string device_id;
        std::string signing_public_key_hex;
        std::string signing_key_fingerprint;
    };

    // Loads or creates a persistent installation ID and P-256 signing key.
    // The private key is protected by the operating system/user account.
    [[nodiscard]] DeviceIdentity load_or_create_identity();

    // Compatibility helper for discovery code that only needs the public ID.
    [[nodiscard]] std::string load_or_create_device_id();
}
