#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace savlink::identity
{
    // ECDSA P-256 / SHA-256. Signatures are normalized to fixed-width r||s (64 bytes).
    [[nodiscard]] std::vector<std::uint8_t> sign_challenge(
        std::span<const std::uint8_t> challenge);

    [[nodiscard]] bool verify_signature(
        const std::string& public_key_hex,
        std::span<const std::uint8_t> challenge,
        std::span<const std::uint8_t> signature);
}
