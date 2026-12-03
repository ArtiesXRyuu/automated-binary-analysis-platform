"""Private ELF metadata worker. Verified snapshot bytes arrive on stdin."""

import hashlib
import hmac
import json
import resource
import sys
from importlib.metadata import PackageNotFoundError, version


def _limit(kind: int, ceiling: int) -> None:
    _, hard = resource.getrlimit(kind)
    cap = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (cap, cap))


def _observe(data: bytes, sections: int, segments: int) -> dict:
    import lief

    lief.logging.disable()
    config = lief.ELF.ParserConfig()
    for option in (
        "parse_dyn_symbols", "parse_notes", "parse_overlay", "parse_relocations",
        "parse_symbol_versions", "parse_symtab_symbols",
    ):
        setattr(config, option, False)
    binary = lief.ELF.parse(data, config)
    if binary is None or len(binary.sections) != sections or len(binary.segments) != segments:
        raise ValueError
    header = binary.header
    tags = lief.ELF.DynamicEntry.TAG
    pie, soname = False, None
    for item in binary.dynamic_entries:
        if item.tag == tags.FLAGS_1 and item.value & 0x08000000:
            pie = True
        if item.tag == tags.SONAME:
            soname = item.name
    return {
        "header": {
            "elf_class": int(header.identity_class),
            "encoding": int(header.identity_data),
            "identity_version": int(header.identity_version),
            "object_type": int(header.file_type),
            "machine": int(header.machine_type),
            "version": int(header.object_file_version),
            "entry": header.entrypoint,
            "program_offset": header.program_header_offset,
            "section_offset": header.section_header_offset,
            "flags": header.processor_flag,
            "header_size": header.header_size,
            "program_entry_size": header.program_header_size,
            "program_count": header.numberof_segments,
            "section_entry_size": header.section_header_size,
            "section_count": header.numberof_sections,
            "section_name_index": header.section_name_table_idx,
        },
        "sections": [
            [s.name, int(s.type), s.flags, s.virtual_address, s.file_offset, s.size,
             s.link, s.information, s.alignment, s.entry_size]
            for s in binary.sections
        ],
        "segments": [
            [s.type.value, s.raw_flags, s.file_offset, s.virtual_address, s.physical_address,
             s.physical_size, s.virtual_size, s.alignment]
            for s in binary.segments
        ],
        "pie": pie, "soname": soname,
    }


def main() -> int:
    try:
        size, sections, segments, seconds = map(int, sys.argv[1:5])
        digest = sys.argv[5]
        if not (0 < size <= 32 * 1024 * 1024 and 0 <= sections < 0xFF00
                and 0 < segments <= 256 and 0 < seconds <= 30):
            return 2
    except (ValueError, IndexError):
        return 2
    try:
        _limit(resource.RLIMIT_CORE, 0)
        _limit(resource.RLIMIT_FSIZE, 0)
        _limit(resource.RLIMIT_AS, 512 * 1024 * 1024)
        _limit(resource.RLIMIT_CPU, seconds)
    except (OSError, ValueError, AttributeError):
        return 5
    try:
        if version("lief") != "0.17.6":
            return 3
        data = sys.stdin.buffer.read(size + 1)
        if len(data) != size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            return 4
        print(json.dumps(_observe(data, sections, segments), separators=(",", ":")))
    except PackageNotFoundError:
        return 3
    except (OSError, ValueError, ImportError, RuntimeError, AttributeError, TypeError, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
