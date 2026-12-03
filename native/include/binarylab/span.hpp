#pragma once

#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace binarylab {

inline void checked_span(std::uint64_t offset, std::uint64_t length, std::uint64_t size) {
    if (offset > size || length > size - offset) {
        throw std::out_of_range("SPAN_OUT_OF_RANGE");
    }
}

template <typename Integer>
Integer checked_narrow(std::uint64_t value) {
    static_assert(std::is_integral_v<Integer> && !std::is_same_v<Integer, bool>);
    if constexpr (std::numeric_limits<Integer>::digits <
                  std::numeric_limits<std::uint64_t>::digits) {
        if (value > static_cast<std::uint64_t>(std::numeric_limits<Integer>::max())) {
            throw std::out_of_range("INTEGER_OUT_OF_RANGE");
        }
    }
    return static_cast<Integer>(value);
}

}  // namespace binarylab
