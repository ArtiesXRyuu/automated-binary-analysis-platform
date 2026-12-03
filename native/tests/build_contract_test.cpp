#include "binarylab/build_contract.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <type_traits>

using AddressBytes =
    std::array<unsigned char, binarylab::build_contract::bits_per_address /
                                  binarylab::build_contract::bits_per_byte>;

static_assert(sizeof(AddressBytes) == sizeof(std::uint64_t));
static_assert(std::is_unsigned_v<std::uint64_t>);
static_assert(std::numeric_limits<std::uint64_t>::digits == 64);
