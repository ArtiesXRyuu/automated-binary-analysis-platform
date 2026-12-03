"""Isolated Capstone decoder for bounded ranges of one verified snapshot."""

import hashlib
import hmac
import json
import resource
import sys
from importlib.metadata import PackageNotFoundError, version

CAPSTONE_VERSION = "5.0.9"
MAX_RANGE_BYTES = 4096
MAX_RANGE_INSTRUCTIONS = 256
MAX_RANGES = 64
UINT64_MAX = (1 << 64) - 1


def _fits(start: int, size: int, extent: int) -> bool:
    return type(start) is int and type(size) is int and 0 <= start <= extent and 0 < size <= extent - start


def _decoder():
    import capstone

    if version("capstone") != CAPSTONE_VERSION or capstone.cs_version()[:2] != (5, 0):
        raise PackageNotFoundError("compatible Capstone required")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.syntax = capstone.CS_OPT_SYNTAX_INTEL
    decoder.skipdata = False
    return decoder


def decode_span(data: bytes, start: int, limit: int = MAX_RANGE_INSTRUCTIONS) -> list[tuple]:
    """Decode an already verified byte span or a controlled synthetic test vector."""
    if (not 0 < len(data) <= MAX_RANGE_BYTES or not _fits(start, len(data), UINT64_MAX)
            or type(limit) is not int or not 0 < limit <= MAX_RANGE_INSTRUCTIONS):
        raise ValueError("DISASSEMBLY_INVALID_DECODE_SPAN")
    return list(_decoder().disasm_lite(data, start, count=limit))


def _resource_limit(kind: int, ceiling: int) -> None:
    _, hard = resource.getrlimit(kind)
    cap = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (cap, cap))


def main() -> int:
    try:
        size, range_count, instruction_limit, seconds = map(int, sys.argv[1:5])
        digest = sys.argv[5]
        if not (0 < size <= 32 * 1024 * 1024 and 0 < range_count <= MAX_RANGES
                and 0 < instruction_limit <= range_count * MAX_RANGE_INSTRUCTIONS and 0 < seconds <= 30):
            return 2
        ranges = json.loads(sys.argv[6])
        if not isinstance(ranges, list) or len(ranges) != range_count:
            return 2
        for offset, start, length in ranges:
            if length > MAX_RANGE_BYTES or not _fits(offset, length, size) or not _fits(start, length, UINT64_MAX):
                return 2
    except (IndexError, ValueError, TypeError, RecursionError):
        return 2
    try:
        _resource_limit(resource.RLIMIT_AS, 512 * 1024 * 1024)
        _resource_limit(resource.RLIMIT_CPU, seconds)
        _resource_limit(resource.RLIMIT_CORE, 0)
        _resource_limit(resource.RLIMIT_FSIZE, 0)
    except (OSError, ValueError, AttributeError):
        return 5
    try:
        data = sys.stdin.buffer.read(size + 1)
        if len(data) != size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            return 4
        decoder = _decoder()
        rows = []
        remaining = instruction_limit
        for offset, start, length in ranges:
            limit = min(MAX_RANGE_INSTRUCTIONS, remaining)
            observations = [
                (ins.address, ins.size, ins.mnemonic, ins.op_str, ins.bytes.hex())
                for ins in decoder.disasm(data[offset:offset + length], start, count=limit)
            ] if limit else []
            rows.append(observations)
            remaining -= len(observations)
        print(json.dumps(rows, separators=(",", ":")))
    except (PackageNotFoundError, ImportError):
        return 3
    except (OSError, ValueError, RuntimeError, AttributeError, TypeError, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
