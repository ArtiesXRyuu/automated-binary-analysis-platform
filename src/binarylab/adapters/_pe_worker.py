"""Private PE metadata subprocess. Snapshot bytes arrive on stdin without a path."""

import hashlib
import hmac
import json
import resource
import sys
from importlib.metadata import PackageNotFoundError, version
from itertools import islice


def _limit(kind: int, ceiling: int) -> None:
    _, hard = resource.getrlimit(kind)
    cap = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (cap, cap))


def _observe(data: bytes, sections: int, directories: int) -> dict:
    import lief

    lief.logging.disable()
    config = lief.PE.ParserConfig()
    for option in (
        "parse_arm64x_binary", "parse_exceptions", "parse_exports", "parse_imports",
        "parse_reloc", "parse_rsrc", "parse_signature",
    ):
        setattr(config, option, False)
    binary = lief.PE.parse(data, config)
    if binary is None or len(binary.sections) != sections:
        raise ValueError
    header = binary.header
    optional = binary.optional_header
    if (header.machine != lief.PE.Header.MACHINE_TYPES.AMD64
            or optional.magic != lief.PE.PE_TYPE.PE32_PLUS
            or optional.numberof_rva_and_size != directories):
        raise ValueError
    return {
        "header": {
            "machine": int(header.machine),
            "characteristics": int(header.characteristics),
            "section_count": header.numberof_sections,
            "magic": int(optional.magic),
            "image_base": optional.imagebase,
            "entry_rva": optional.addressof_entrypoint,
            "file_alignment": optional.file_alignment,
            "section_alignment": optional.section_alignment,
            "size_of_headers": optional.sizeof_headers,
            "size_of_image": optional.sizeof_image,
        },
        "sections": [
            [item.name, item.virtual_address, item.pointerto_raw_data,
             item.sizeof_raw_data, item.virtual_size, int(item.characteristics)]
            for item in binary.sections
        ],
        "directories": [
            [item.rva, item.size] for item in islice(binary.data_directories, directories)
        ],
    }


def main() -> int:
    try:
        size, sections, directories, seconds = map(int, sys.argv[1:5])
        digest = sys.argv[5]
        if not (0 < size <= 32 * 1024 * 1024 and 0 < sections <= 96
                and 0 <= directories <= 16 and 0 < seconds <= 30):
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
        print(json.dumps(_observe(data, sections, directories), separators=(",", ":")))
    except PackageNotFoundError:
        return 3
    except (OSError, ValueError, ImportError, RuntimeError, AttributeError, TypeError, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
