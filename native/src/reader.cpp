#include "binarylab/reader.hpp"
#include "binarylab/span.hpp"

#include <algorithm>
#include <array>
#include <istream>

namespace binarylab {

CheckedReader::CheckedReader(std::istream& input, std::uint64_t declared_size,
                             std::uint64_t max_size)
    : input_(input), size_(declared_size) {
    if (size_ > max_size) {
        throw ReaderError("FILE_LIMIT_EXCEEDED");
    }
    checked_narrow<std::streamoff>(size_);
}

void CheckedReader::read(std::uint64_t offset, std::uint64_t length, std::byte* output,
                         std::size_t capacity) {
    checked_span(offset, length, size_);
    const auto bytes = checked_narrow<std::size_t>(length);
    const auto position = checked_narrow<std::streamoff>(offset);
    const auto count = checked_narrow<std::streamsize>(length);
    if (bytes > capacity || (bytes != 0 && output == nullptr)) {
        throw ReaderError("BUFFER_TOO_SMALL");
    }
    if (!input_.good()) {
        throw ReaderError("INVALID_STREAM");
    }
    if (bytes == 0) {
        return;
    }
    try {
        input_.seekg(position, std::ios::beg);
    } catch (const std::ios_base::failure&) {
        throw ReaderError("INVALID_STREAM");
    }
    if (!input_.good()) {
        throw ReaderError("INVALID_STREAM");
    }
    try {
        input_.read(reinterpret_cast<char*>(output), count);
    } catch (const std::ios_base::failure&) {
        if (input_.bad() || !input_.eof()) {
            throw ReaderError("INVALID_STREAM");
        }
    }
    if (input_.bad()) {
        throw ReaderError("INVALID_STREAM");
    }
    if (input_.gcount() != count) {
        throw ReaderError("SHORT_READ");
    }
    if (!input_.good()) {
        throw ReaderError("INVALID_STREAM");
    }
}

Signature CheckedReader::signature() {
    constexpr std::array elf = {std::byte{0x7f}, std::byte{'E'}, std::byte{'L'}, std::byte{'F'}};
    constexpr std::array mz = {std::byte{'M'}, std::byte{'Z'}};
    std::array<std::byte, elf.size()> header{};
    const auto available = checked_narrow<std::size_t>(std::min<std::uint64_t>(size_, elf.size()));
    read(0, available, header.data(), header.size());
    if (available >= mz.size() && std::equal(mz.begin(), mz.end(), header.begin())) {
        return Signature::mz;
    }
    if (std::equal(header.begin(), header.begin() + available, elf.begin())) {
        if (available == elf.size()) {
            return Signature::elf;
        }
        throw ReaderError("INCOMPLETE_SIGNATURE");
    }
    if (available == 1 && header[0] == mz[0]) {
        throw ReaderError("INCOMPLETE_SIGNATURE");
    }
    throw ReaderError("UNSUPPORTED_SIGNATURE");
}

}  // namespace binarylab
