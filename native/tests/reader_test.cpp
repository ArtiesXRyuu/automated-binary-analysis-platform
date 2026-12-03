#include "binarylab/reader.hpp"
#include "binarylab/span.hpp"

#include <array>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>

namespace {

using binarylab::CheckedReader;
using binarylab::ReaderError;
using binarylab::Signature;
using binarylab::checked_narrow;
using binarylab::checked_span;

constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
int failures = 0;

void check(bool result, std::string_view label) {
    if (!result) {
        std::cerr << "Failed: " << label << '\n';
        ++failures;
    }
}

template <typename Error, typename Action>
void rejects(Action action, std::string_view code) {
    try {
        action();
        check(false, code);
    } catch (const Error& error) {
        check(error.what() == code, code);
    } catch (...) {
        check(false, code);
    }
}

void span_boundaries() {
    checked_span(0, 10, 10);
    checked_span(10, 0, 10);
    checked_span(maximum, 0, maximum);
    checked_span(maximum - 1, 1, maximum);
    rejects<std::out_of_range>([] { checked_span(11, 0, 10); }, "SPAN_OUT_OF_RANGE");
    rejects<std::out_of_range>([] { checked_span(9, 2, 10); }, "SPAN_OUT_OF_RANGE");
    rejects<std::out_of_range>([] { checked_span(maximum, 2, maximum); }, "SPAN_OUT_OF_RANGE");
    rejects<std::out_of_range>([] { checked_narrow<std::streamoff>(maximum); },
                               "INTEGER_OUT_OF_RANGE");
    rejects<std::out_of_range>([] { checked_narrow<std::uint8_t>(256); },
                               "INTEGER_OUT_OF_RANGE");
    check(checked_narrow<std::size_t>(2) == 2, "safe size_t conversion");
}

void bounded_reads() {
    std::istringstream input("abc");
    CheckedReader reader(input, 3, 3);
    std::array<std::byte, 3> bytes{};
    reader.read(0, 3, bytes.data(), bytes.size());
    check(bytes == std::array{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}}, "full read");
    reader.read(2, 1, bytes.data(), bytes.size());
    check(bytes[0] == std::byte{'c'}, "exact-end subrange");
    reader.read(3, 0, nullptr, 0);
    rejects<std::out_of_range>([&] { reader.read(4, 0, nullptr, 0); }, "SPAN_OUT_OF_RANGE");
    rejects<ReaderError>([&] { reader.read(0, 2, bytes.data(), 1); }, "BUFFER_TOO_SMALL");
    rejects<ReaderError>([&] { reader.read(0, 1, nullptr, 1); }, "BUFFER_TOO_SMALL");
    rejects<ReaderError>([&] { CheckedReader oversized(input, 3, 2); }, "FILE_LIMIT_EXCEEDED");
    input.setstate(std::ios::badbit);
    rejects<ReaderError>([&] { reader.read(0, 1, bytes.data(), 1); }, "INVALID_STREAM");

    std::istringstream empty;
    CheckedReader zero(empty, 0, 0);
    zero.read(0, 0, nullptr, 0);
    rejects<std::out_of_range>([&] { zero.read(0, 1, bytes.data(), 1); }, "SPAN_OUT_OF_RANGE");

    for (const bool use_exceptions : {false, true}) {
        std::istringstream truncated("a");
        if (use_exceptions) {
            truncated.exceptions(std::ios::failbit | std::ios::badbit);
        }
        CheckedReader claimed(truncated, 3, 3);
        rejects<ReaderError>([&] { claimed.read(0, 3, bytes.data(), bytes.size()); }, "SHORT_READ");
    }
}

void signatures() {
    const auto probe = [](const std::string& bytes) {
        std::istringstream stream(bytes);
        CheckedReader reader(stream, bytes.size(), 4);
        return reader.signature();
    };
    check(probe("MZ") == Signature::mz, "MZ signature only");
    check(probe("\x7f" "ELF") == Signature::elf, "ELF signature only");
    rejects<ReaderError>([&] { probe(""); }, "INCOMPLETE_SIGNATURE");
    rejects<ReaderError>([&] { probe("M"); }, "INCOMPLETE_SIGNATURE");
    rejects<ReaderError>([&] { probe("\x7f" "EL"); }, "INCOMPLETE_SIGNATURE");
    rejects<ReaderError>([&] { probe("\x7f" "XYZ"); }, "UNSUPPORTED_SIGNATURE");
    rejects<ReaderError>([&] { probe("text"); }, "UNSUPPORTED_SIGNATURE");
}

}  // namespace

int main() {
    span_boundaries();
    bounded_reads();
    signatures();
    return failures == 0 ? 0 : 1;
}
