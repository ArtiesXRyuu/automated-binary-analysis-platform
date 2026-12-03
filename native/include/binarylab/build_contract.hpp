#pragma once

#include <climits>
#include <cstdint>

namespace binarylab::build_contract {

inline constexpr int bits_per_byte = CHAR_BIT;
inline constexpr int bits_per_address = sizeof(std::uint64_t) * bits_per_byte;

static_assert(bits_per_byte == 8, "The binary format contracts require eight-bit bytes");
static_assert(bits_per_address == 64, "The address contract requires an exact 64-bit type");

}  // namespace binarylab::build_contract
