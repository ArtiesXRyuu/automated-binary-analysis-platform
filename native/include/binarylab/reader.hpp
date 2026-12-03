#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <stdexcept>

namespace binarylab {

enum class Signature { mz, elf };

class ReaderError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class CheckedReader {
public:
    // The caller owns and verifies the seekable, read-only snapshot stream.
    CheckedReader(std::istream& input, std::uint64_t declared_size, std::uint64_t max_size);

    // The caller owns the output buffer. A failed read may have written a prefix.
    void read(std::uint64_t offset, std::uint64_t length, std::byte* output,
              std::size_t capacity);
    Signature signature();

private:
    std::istream& input_;
    std::uint64_t size_;
};

}  // namespace binarylab
