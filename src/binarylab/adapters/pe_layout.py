"""Bounded structural preflight and file-backed address mapping for PE32+."""

import struct
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise

UINT64_MAX = (1 << 64) - 1
HEADER_FIELDS = (
    "machine", "characteristics", "section_count", "magic", "image_base", "entry_rva",
    "file_alignment", "section_alignment", "size_of_headers", "size_of_image",
)
SECURITY = 4
CLR = 14


class PeCode(StrEnum):
    INVALID_DOS_HEADER = "PE_INVALID_DOS_HEADER"
    INVALID_SIGNATURE = "PE_INVALID_SIGNATURE"
    TRUNCATED_COFF_HEADER = "PE_TRUNCATED_COFF_HEADER"
    INVALID_OPTIONAL_HEADER = "PE_INVALID_OPTIONAL_HEADER"
    UNSUPPORTED_MACHINE = "PE_UNSUPPORTED_MACHINE"
    UNSUPPORTED_MAGIC = "PE_UNSUPPORTED_MAGIC"
    UNSUPPORTED_IMAGE = "PE_UNSUPPORTED_IMAGE"
    FILE_LIMIT = "PE_FILE_LIMIT_EXCEEDED"
    SECTION_LIMIT = "PE_SECTION_LIMIT_EXCEEDED"
    INVALID_SECTION_TABLE = "PE_INVALID_SECTION_TABLE"
    RAW_SPAN_OUTSIDE_FILE = "PE_RAW_SPAN_OUTSIDE_FILE"
    AMBIGUOUS_MAPPING = "PE_AMBIGUOUS_MAPPING"
    UNMAPPED_ADDRESS = "PE_UNMAPPED_ADDRESS"
    PARSER_FAILURE = "PE_PARSER_FAILURE"
    LIEF_INCOMPATIBLE = "PE_LIEF_INCOMPATIBLE"
    WORKER_TIMEOUT = "PE_WORKER_TIMEOUT"
    WORKER_CRASH = "PE_WORKER_CRASH"
    WORKER_RESOURCE_UNAVAILABLE = "PE_WORKER_RESOURCE_UNAVAILABLE"
    OUTPUT_LIMIT = "PE_WORKER_OUTPUT_LIMIT"
    INVALID_RESPONSE = "PE_INVALID_WORKER_RESPONSE"
    SNAPSHOT_INTEGRITY = "PE_SNAPSHOT_INTEGRITY_MISMATCH"


class PeError(ValueError):
    def __init__(self, code: PeCode):
        self.code = code
        super().__init__(code.value)


def _fits(offset: int, length: int, size: int) -> bool:
    return (
        type(offset) is int and type(length) is int and type(size) is int
        and 0 <= offset <= size <= UINT64_MAX and 0 <= length <= size - offset
    )


def _unpack(data: bytes, offset: int, layout: str, limit: int, code: PeCode) -> tuple:
    fields = struct.Struct("<" + layout)
    if not _fits(offset, fields.size, min(len(data), limit)):
        raise PeError(code)
    return fields.unpack_from(data, offset)


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    raw_offset: int
    raw_size: int
    virtual_size: int
    characteristics: int

    @property
    def extent(self) -> int:
        return self.virtual_size or self.raw_size

    @property
    def mapped_size(self) -> int:
        return min(self.extent, self.raw_size)

    def observation(self) -> list:
        return [self.name, self.rva, self.raw_offset, self.raw_size,
                self.virtual_size, self.characteristics]


def _nonoverlapping(spans: list[tuple[int, int]]) -> None:
    ordered = sorted((start, start + size) for start, size in spans if size)
    if any(right[0] < left[1] for left, right in pairwise(ordered)):
        raise PeError(PeCode.AMBIGUOUS_MAPPING)


@dataclass(frozen=True)
class AddressMap:
    sections: tuple[Section, ...]
    file_size: int
    headers_size: int
    image_size: int

    def __post_init__(self) -> None:
        if not _fits(0, self.headers_size, self.file_size):
            raise PeError(PeCode.INVALID_OPTIONAL_HEADER)
        if not _fits(0, self.headers_size, self.image_size):
            raise PeError(PeCode.INVALID_OPTIONAL_HEADER)
        for section in self.sections:
            if (not _fits(section.raw_offset, section.raw_size, self.file_size)
                    or (section.raw_size and section.raw_offset < self.headers_size)):
                raise PeError(PeCode.RAW_SPAN_OUTSIDE_FILE)
            if (not _fits(section.rva, section.extent, self.image_size)
                    or (section.extent and section.rva < self.headers_size)):
                raise PeError(PeCode.INVALID_SECTION_TABLE)
        _nonoverlapping([(s.raw_offset, s.raw_size) for s in self.sections])
        _nonoverlapping([(s.rva, s.extent) for s in self.sections])

    def file_offset(self, rva: int, length: int) -> int:
        """Map a complete span or a zero-length point at a file-backed boundary."""
        if not _fits(rva, length, self.image_size) or rva < self.headers_size:
            raise PeError(PeCode.UNMAPPED_ADDRESS)
        matches = []
        for section in self.sections:
            delta = rva - section.rva
            if section.mapped_size and _fits(delta, length, section.mapped_size):
                matches.append(section.raw_offset + delta)
        if len(matches) > 1:
            raise PeError(PeCode.AMBIGUOUS_MAPPING)
        if not matches or not _fits(matches[0], length, self.file_size):
            raise PeError(PeCode.UNMAPPED_ADDRESS)
        return matches[0]


@dataclass(frozen=True)
class Layout:
    header: dict[str, int]
    address_map: AddressMap
    directories: tuple[tuple[int, int], ...]

    def observation(self) -> dict:
        return {
            "header": self.header,
            "sections": [section.observation() for section in self.address_map.sections],
            "directories": [list(item) for item in self.directories],
        }


def _read_header(data: bytes, section_limit: int) -> tuple[dict[str, int], int, int]:
    size = len(data)
    if size < 64 or data[:2] != b"MZ":
        raise PeError(PeCode.INVALID_DOS_HEADER)
    (pe_offset,) = _unpack(data, 60, "I", 64, PeCode.INVALID_DOS_HEADER)
    if pe_offset < 64:
        raise PeError(PeCode.INVALID_DOS_HEADER)
    (signature,) = _unpack(data, pe_offset, "4s", size, PeCode.INVALID_SIGNATURE)
    if signature != b"PE\0\0":
        raise PeError(PeCode.INVALID_SIGNATURE)
    machine, count, _, symbols_at, symbols, optional_size, flags = _unpack(
        data, pe_offset + 4, "HHIIIHH", size, PeCode.TRUNCATED_COFF_HEADER,
    )
    if machine != 0x8664:
        raise PeError(PeCode.UNSUPPORTED_MACHINE)
    if count == 0:
        raise PeError(PeCode.INVALID_SECTION_TABLE)
    if count > min(section_limit, 96):
        raise PeError(PeCode.SECTION_LIMIT)
    optional = pe_offset + 24
    end = optional + optional_size
    error = PeCode.INVALID_OPTIONAL_HEADER
    if not _fits(optional, optional_size, size):
        raise PeError(error)
    (magic,) = _unpack(data, optional, "H", end, error)
    if magic != 0x20B:
        raise PeError(PeCode.UNSUPPORTED_MAGIC)
    if optional_size < 112:
        raise PeError(error)
    (entry,) = _unpack(data, optional + 16, "I", end, error)
    base, section_align, file_align = _unpack(data, optional + 24, "QII", end, error)
    image_size, headers = _unpack(data, optional + 56, "II", end, error)
    subsystem, dll_flags = _unpack(data, optional + 68, "HH", end, error)
    if not flags & 2 or flags & 0x3000 or subsystem not in (2, 3) or dll_flags & 0x2000:
        raise PeError(PeCode.UNSUPPORTED_IMAGE)
    for alignment in (section_align, file_align):
        if not alignment or (alignment & (alignment - 1)):
            raise PeError(error)
    if (file_align > section_align or (section_align < 4096 and file_align != section_align)
            or (section_align >= 4096 and not 512 <= file_align <= 65536)
            or not headers or headers % file_align or not image_size
            or image_size % section_align or not entry or entry >= image_size
            or base % 65536 or not _fits(base, image_size, UINT64_MAX)):
        raise PeError(error)
    if not _fits(end, count * 40, min(headers, size)):
        raise PeError(PeCode.INVALID_SECTION_TABLE)
    if headers > size or headers > image_size:
        raise PeError(error)
    if symbols_at or symbols:
        symbol_error = PeCode.INVALID_SECTION_TABLE
        if symbols_at < headers or not _fits(symbols_at, symbols * 18, size):
            raise PeError(symbol_error)
        strings_at = symbols_at + symbols * 18
        (strings_size,) = _unpack(data, strings_at, "I", size, symbol_error)
        if strings_size < 4 or not _fits(strings_at, strings_size, size):
            raise PeError(symbol_error)
    values = (machine, flags, count, magic, base, entry, file_align, section_align, headers, image_size)
    return dict(zip(HEADER_FIELDS, values, strict=True)), optional, end


def preflight(data: bytes, *, file_limit: int, section_limit: int) -> Layout:
    if len(data) > file_limit:
        raise PeError(PeCode.FILE_LIMIT)
    header, optional, sections_at = _read_header(data, section_limit)
    sections = []
    for index in range(header["section_count"]):
        name, virtual_size, rva, raw_size, raw_offset, flags = _unpack(
            data, sections_at + 40 * index, "8sIIII12xI", header["size_of_headers"],
            PeCode.INVALID_SECTION_TABLE,
        )
        try:
            name = name.split(b"\0", 1)[0].decode("ascii")
        except UnicodeDecodeError:
            raise PeError(PeCode.INVALID_SECTION_TABLE) from None
        if name and (not name.isprintable() or name.startswith("/")):
            raise PeError(PeCode.INVALID_SECTION_TABLE)
        if name.lower() in {"upx0", "upx1", ".upx", ".aspack", ".packed"}:
            raise PeError(PeCode.UNSUPPORTED_IMAGE)
        sections.append(Section(name, rva, raw_offset, raw_size, virtual_size, flags))
    mapping = AddressMap(tuple(sections), len(data), header["size_of_headers"],
                         header["size_of_image"])
    for section in sections:
        if (section.extent and section.rva % header["section_alignment"]
                or section.raw_size and (section.raw_offset % header["file_alignment"]
                                         or section.raw_size % header["file_alignment"]
                                         or (header["section_alignment"] < 4096
                                             and section.raw_offset != section.rva))):
            raise PeError(PeCode.INVALID_SECTION_TABLE)
    entry = header["entry_rva"]
    mapping.file_offset(entry, 1)
    if not any(section.characteristics & 0x20000000
               and _fits(entry - section.rva, 1, section.mapped_size) for section in sections):
        raise PeError(PeCode.UNSUPPORTED_IMAGE)
    directories = _read_directories(data, optional, sections_at, mapping)
    return Layout(header, mapping, directories)


def _read_directories(data: bytes, optional: int, end: int, mapping: AddressMap):
    error = PeCode.INVALID_OPTIONAL_HEADER
    (count,) = _unpack(data, optional + 108, "I", end, error)
    if count > 16 or not _fits(optional + 112, count * 8, end):
        raise PeError(error)
    entries = []
    for index in range(count):
        location, size = _unpack(data, optional + 112 + index * 8, "II", end, error)
        if index == CLR and (location or size):
            raise PeError(PeCode.UNSUPPORTED_IMAGE)
        if bool(location) != bool(size):
            raise PeError(error)
        if size and index == SECURITY:
            if (location % 8 or size % 8 or size < 8 or location < mapping.headers_size
                    or not _fits(location, size, mapping.file_size)):
                raise PeError(PeCode.RAW_SPAN_OUTSIDE_FILE)
            _nonoverlapping([(s.raw_offset, s.raw_size) for s in mapping.sections]
                            + [(location, size)])
        elif size:
            mapping.file_offset(location, size)
        entries.append((location, size))
    return tuple(entries)
