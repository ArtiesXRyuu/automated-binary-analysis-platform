"""Bounded ELF64 structural preflight and PT_LOAD mapping."""

import struct
from dataclasses import dataclass
from enum import StrEnum

from ._span import UINT64_MAX, fits

PT_NULL, PT_LOAD, PT_DYNAMIC, PT_INTERP = 0, 1, 2, 3
SHT_NULL, SHT_STRTAB, SHT_NOBITS = 0, 3, 8
SHF_ALLOC, SHF_INFO_LINK = 2, 0x40
MAX_PROGRAM_HEADERS = 256
MAX_SECTION_NAME = 1024
MAX_DYNAMIC_ENTRIES = 4096
DT_STRTAB, DT_STRSZ, DT_SONAME, DT_FLAGS_1 = 5, 10, 14, 0x6FFFFFFB
DF_1_PIE = 0x08000000

HEADER_FIELDS = (
    "object_type", "machine", "version", "entry", "program_offset", "section_offset",
    "flags", "header_size", "program_entry_size", "program_count",
    "section_entry_size", "section_count", "section_name_index",
)
SEGMENT_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE",
    5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
}
SECTION_TYPES = {
    0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB", 3: "SHT_STRTAB",
    4: "SHT_RELA", 5: "SHT_HASH", 6: "SHT_DYNAMIC", 7: "SHT_NOTE", 8: "SHT_NOBITS",
    9: "SHT_REL", 10: "SHT_SHLIB", 11: "SHT_DYNSYM", 14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY", 16: "SHT_PREINIT_ARRAY", 17: "SHT_GROUP", 18: "SHT_SYMTAB_SHNDX",
    19: "SHT_RELR", 0x6FFFFFF6: "SHT_GNU_HASH", 0x6FFFFFFD: "SHT_GNU_VERDEF",
    0x6FFFFFFE: "SHT_GNU_VERNEED", 0x6FFFFFFF: "SHT_GNU_VERSYM",
}


class ElfCode(StrEnum):
    INVALID_IDENT = "ELF_INVALID_IDENT"
    INVALID_HEADER = "ELF_INVALID_HEADER"
    UNSUPPORTED_CLASS = "ELF_UNSUPPORTED_CLASS"
    UNSUPPORTED_ENDIAN = "ELF_UNSUPPORTED_ENDIAN"
    UNSUPPORTED_MACHINE = "ELF_UNSUPPORTED_MACHINE"
    UNSUPPORTED_TYPE = "ELF_UNSUPPORTED_TYPE"
    UNSUPPORTED_VARIANT = "ELF_UNSUPPORTED_VARIANT"
    FILE_LIMIT = "ELF_FILE_LIMIT_EXCEEDED"
    PROGRAM_LIMIT = "ELF_PROGRAM_HEADER_LIMIT_EXCEEDED"
    SECTION_LIMIT = "ELF_SECTION_LIMIT_EXCEEDED"
    INVALID_PROGRAM_TABLE = "ELF_INVALID_PROGRAM_TABLE"
    INVALID_SECTION_TABLE = "ELF_INVALID_SECTION_TABLE"
    INVALID_SEGMENT = "ELF_INVALID_SEGMENT"
    INVALID_SECTION = "ELF_INVALID_SECTION"
    INVALID_SECTION_NAME = "ELF_INVALID_SECTION_NAME"
    UNMAPPED_ADDRESS = "ELF_UNMAPPED_ADDRESS"
    AMBIGUOUS_MAPPING = "ELF_AMBIGUOUS_MAPPING"
    PARSER_FAILURE = "ELF_PARSER_FAILURE"
    LIEF_INCOMPATIBLE = "ELF_LIEF_INCOMPATIBLE"
    WORKER_RESOURCE_UNAVAILABLE = "ELF_WORKER_RESOURCE_UNAVAILABLE"
    WORKER_TIMEOUT = "ELF_WORKER_TIMEOUT"
    WORKER_CRASH = "ELF_WORKER_CRASH"
    OUTPUT_LIMIT = "ELF_WORKER_OUTPUT_LIMIT"
    INVALID_RESPONSE = "ELF_INVALID_WORKER_RESPONSE"
    SNAPSHOT_INTEGRITY = "ELF_SNAPSHOT_INTEGRITY_MISMATCH"


class ElfError(ValueError):
    def __init__(self, code: ElfCode):
        self.code = code
        super().__init__(code.value)


def _unpack(data: bytes, offset: int, fields: str, code: ElfCode) -> tuple:
    layout = struct.Struct("<" + fields)
    if not fits(offset, layout.size, len(data)):
        raise ElfError(code)
    return layout.unpack_from(data, offset)


def _alignment(value: int) -> bool:
    return value == 0 or not (value & (value - 1))


@dataclass(frozen=True)
class Segment:
    type: int
    flags: int
    offset: int
    va: int
    pa: int
    file_size: int
    memory_size: int
    alignment: int

    def observation(self) -> list[int]:
        return [self.type, self.flags, self.offset, self.va, self.pa, self.file_size,
                self.memory_size, self.alignment]

    def validate(self, file_size: int) -> None:
        if self.type == PT_NULL:
            return
        if (not fits(self.offset, self.file_size, file_size)
                or not fits(self.va, self.memory_size, UINT64_MAX)
                or not fits(self.pa, self.memory_size, UINT64_MAX)
                or not _alignment(self.alignment)):
            raise ElfError(ElfCode.INVALID_SEGMENT)
        if self.type == PT_LOAD and (
            self.file_size > self.memory_size
            or (self.alignment > 1 and self.offset % self.alignment != self.va % self.alignment)
        ):
            raise ElfError(ElfCode.INVALID_SEGMENT)


@dataclass(frozen=True)
class LoadMap:
    segments: tuple[Segment, ...]
    file_size: int

    def __post_init__(self) -> None:
        for segment in self.segments:
            segment.validate(self.file_size)

    def file_offset(self, address: int, length: int) -> int:
        """Map a range backed by one load and untouched by other live load ranges."""
        if not fits(address, length, UINT64_MAX):
            raise ElfError(ElfCode.UNMAPPED_ADDRESS)
        loads = [s for s in self.segments if s.type == PT_LOAD and s.memory_size]
        candidates = [
            index for index, s in enumerate(loads)
            if s.file_size and fits(address - s.va, length, s.file_size)
        ]
        if not candidates:
            raise ElfError(ElfCode.UNMAPPED_ADDRESS)
        if len(candidates) != 1:
            raise ElfError(ElfCode.AMBIGUOUS_MAPPING)
        index = candidates[0]
        end = address + length
        for other, s in enumerate(loads):
            if other == index:
                continue
            # A zero-length boundary is ambiguous if another load contains that point.
            intersects = (s.va < end if length else s.va <= address) and address < s.va + s.memory_size
            if intersects:
                raise ElfError(ElfCode.AMBIGUOUS_MAPPING)
        section = loads[index]
        return section.offset + (address - section.va)


@dataclass(frozen=True)
class Section:
    name: str
    type: int
    flags: int
    va: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int

    def observation(self) -> list:
        return [self.name, self.type, self.flags, self.va, self.offset, self.size,
                self.link, self.info, self.alignment, self.entry_size]


@dataclass(frozen=True)
class Layout:
    header: dict[str, int]
    mapping: LoadMap
    sections: tuple[Section, ...]
    pie: bool
    soname: str | None

    def observation(self) -> dict:
        return {
            "header": self.header,
            "segments": [item.observation() for item in self.mapping.segments],
            "sections": [item.observation() for item in self.sections],
            "pie": self.pie, "soname": self.soname,
        }


def _read_header(data: bytes, section_limit: int) -> dict[str, int]:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ElfError(ElfCode.INVALID_IDENT)
    elf_class, encoding, identity_version = data[4:7]
    if elf_class != 2:
        raise ElfError(ElfCode.UNSUPPORTED_CLASS)
    if encoding != 1:
        raise ElfError(ElfCode.UNSUPPORTED_ENDIAN)
    if identity_version != 1:
        raise ElfError(ElfCode.INVALID_IDENT)
    fields = _unpack(data, 16, "HHIQQQIHHHHHH", ElfCode.INVALID_HEADER)
    header = dict(zip(HEADER_FIELDS, fields, strict=True))
    header.update(elf_class=elf_class, encoding=encoding, identity_version=identity_version)
    if header["header_size"] != 64 or header["version"] != 1:
        raise ElfError(ElfCode.INVALID_HEADER)
    if header["machine"] != 62:
        raise ElfError(ElfCode.UNSUPPORTED_MACHINE)
    if header["object_type"] not in {2, 3}:
        raise ElfError(ElfCode.UNSUPPORTED_TYPE)
    pc, sc, names = (header[k] for k in ("program_count", "section_count", "section_name_index"))
    ph, sh = header["program_offset"], header["section_offset"]
    if pc == 0xFFFF or sc >= 0xFF00 or names >= 0xFF00 or (sh and sc == 0):
        raise ElfError(ElfCode.UNSUPPORTED_VARIANT)
    if pc > MAX_PROGRAM_HEADERS:
        raise ElfError(ElfCode.PROGRAM_LIMIT)
    if sc > section_limit:
        raise ElfError(ElfCode.SECTION_LIMIT)
    if (not pc or ph < 64 or ph % 8 or header["program_entry_size"] != 56
            or not fits(ph, pc * 56, len(data))):
        raise ElfError(ElfCode.INVALID_PROGRAM_TABLE)
    if sc:
        if (sh < 64 or sh % 8 or header["section_entry_size"] != 64
                or names >= sc or not fits(sh, sc * 64, len(data))
                or (ph < sh + sc * 64 and sh < ph + pc * 56)):
            raise ElfError(ElfCode.INVALID_SECTION_TABLE)
    elif names or header["section_entry_size"] not in (0, 64):
        raise ElfError(ElfCode.INVALID_SECTION_TABLE)
    return header


def _section_name(data: bytes, table: tuple[int, int] | None, relative: int) -> str:
    if table is None:
        if relative:
            raise ElfError(ElfCode.INVALID_SECTION_NAME)
        return ""
    start, size = table
    if relative >= size:
        raise ElfError(ElfCode.INVALID_SECTION_NAME)
    position = start + relative
    end = data.find(b"\0", position, min(start + size, position + MAX_SECTION_NAME + 1))
    if end < 0:
        raise ElfError(ElfCode.INVALID_SECTION_NAME)
    try:
        name = data[position:end].decode("utf-8")
    except UnicodeDecodeError:
        raise ElfError(ElfCode.INVALID_SECTION_NAME) from None
    if name and not name.isprintable():
        raise ElfError(ElfCode.INVALID_SECTION_NAME)
    return name


def _read_sections(data: bytes, header: dict[str, int]) -> tuple[Section, ...]:
    offset, count, index = (header[k] for k in ("section_offset", "section_count", "section_name_index"))
    error = ElfCode.INVALID_SECTION
    raw = [
        _unpack(data, offset + 64 * i, "IIQQQQIIQQ", ElfCode.INVALID_SECTION_TABLE)
        for i in range(count)
    ]
    if raw and any(raw[0]):
        raise ElfError(ElfCode.UNSUPPORTED_VARIANT)
    for _, kind, flags, va, start, size, link, info, align, entsize in raw:
        if (not _alignment(align) or link >= count
                or (flags & SHF_INFO_LINK or kind in {4, 9}) and info >= count
                or (entsize and size % entsize)
                or (flags & SHF_ALLOC and (
                    not fits(va, size, UINT64_MAX) or (align and va % align)
                ))):
            raise ElfError(error)
        if kind not in {SHT_NULL, SHT_NOBITS} and not fits(start, size, len(data)):
            raise ElfError(error)
    table = None
    if index:
        _, kind, _, _, start, size, *_ = raw[index]
        if kind != SHT_STRTAB or not size or data[start] or data[start + size - 1]:
            raise ElfError(ElfCode.INVALID_SECTION_NAME)
        table = (start, size)
    return tuple(Section(_section_name(data, table, name), *fields) for name, *fields in raw)


def _soname(data: bytes, mapping: LoadMap, tags: dict[int, int]) -> str | None:
    if DT_SONAME not in tags:
        return None
    va, size = tags.get(DT_STRTAB), tags.get(DT_STRSZ)
    name_offset = tags[DT_SONAME]
    if va is None or size is None or not fits(name_offset, 1, size):
        raise ElfError(ElfCode.INVALID_SEGMENT)
    try:
        offset = mapping.file_offset(va, size)
        name = _section_name(data, (offset, size), name_offset)
    except ElfError:
        raise ElfError(ElfCode.INVALID_SEGMENT) from None
    if not name:
        raise ElfError(ElfCode.INVALID_SEGMENT)
    return name


def _dynamic_indicators(data: bytes, mapping: LoadMap) -> tuple[bool, str | None]:
    dynamic = [s for s in mapping.segments if s.type == PT_DYNAMIC and s.file_size]
    if not dynamic:
        return False, None
    segment = dynamic[0]
    if (len(dynamic) != 1 or segment.file_size % 16
            or segment.file_size // 16 > MAX_DYNAMIC_ENTRIES):
        raise ElfError(ElfCode.INVALID_SEGMENT)
    if mapping.file_offset(segment.va, segment.file_size) != segment.offset:
        raise ElfError(ElfCode.INVALID_SEGMENT)
    tags = {}
    for offset in range(segment.offset, segment.offset + segment.file_size, 16):
        tag, value = _unpack(data, offset, "qQ", ElfCode.INVALID_SEGMENT)
        if tag == 0:
            return bool(tags.get(DT_FLAGS_1, 0) & DF_1_PIE), _soname(data, mapping, tags)
        if tag in {DT_STRTAB, DT_STRSZ, DT_SONAME, DT_FLAGS_1}:
            if tag in tags:
                raise ElfError(ElfCode.INVALID_SEGMENT)
            tags[tag] = value
    raise ElfError(ElfCode.INVALID_SEGMENT)


def preflight(data: bytes, *, file_limit: int, section_limit: int) -> Layout:
    if len(data) > file_limit:
        raise ElfError(ElfCode.FILE_LIMIT)
    header = _read_header(data, section_limit)
    segments = tuple(
        Segment(*_unpack(data, header["program_offset"] + 56 * i, "IIQQQQQQ",
                         ElfCode.INVALID_PROGRAM_TABLE))
        for i in range(header["program_count"])
    )
    if not any(s.type == PT_LOAD and s.memory_size for s in segments):
        raise ElfError(ElfCode.INVALID_SEGMENT)
    mapping = LoadMap(segments, len(data))
    sections = _read_sections(data, header)
    pie, soname = _dynamic_indicators(data, mapping)
    return Layout(header, mapping, sections, pie, soname)
