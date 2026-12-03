"""Disassemble independently established code ranges from approved snapshots."""

import io
import json
import os
import re
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable

from . import _posix, features
from .adapters import elf_layout, pe_layout
from .adapters._disassembly_worker import (
    CAPSTONE_VERSION,
    MAX_RANGE_BYTES,
    MAX_RANGE_INSTRUCTIONS,
    MAX_RANGES,
)
from .adapters._span import UINT64_MAX, address, fits
from .adapters._transport import (
    MAX_OUTPUT_BYTES,
    MAX_SNAPSHOT_BYTES,
    WorkerCode,
    WorkerError,
    run_reference,
    run_worker,
)
from .config import ConfigError, config_sha256
from .errors import IngestError
from .evidence import IngestionEvidence
from .ingest import open_verified_snapshot, require_snapshot_approval
from .manifest import _read_json

_WORKER = Path(__file__).with_name("adapters") / "_disassembly_worker.py"
_SYMBOL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SPACES = {"ELF64": "elf_link_va", "PE64": "pe_rva"}
EXECUTE_PE = 0x20000000
ALLOC_EXECUTE_ELF = 6


class DisassemblyError(ValueError):
    """A controlled rejection or worker failure."""


@dataclass(frozen=True)
class _Symbol:
    name: str
    start: int
    size: int
    section_index: int | None


@dataclass(frozen=True)
class _Range:
    symbol: _Symbol
    offset: int
    space: str
    origin: str

    @property
    def identity(self) -> str:
        return f"symbol-{self.symbol.name}"


def _read_symbols(output: str, allowed: set[str]) -> dict[str, _Symbol]:
    candidates = {}
    for line in output.splitlines():
        fields = line.split()
        if (len(fields) != 8 or fields[3] != "FUNC" or fields[7] not in allowed
                or not fields[0].endswith(":") or not fields[6].isdecimal()):
            continue
        try:
            symbol = _Symbol(fields[7], int(fields[1], 16), int(fields[2], 10), int(fields[6], 10))
        except ValueError:
            raise DisassemblyError("DISASSEMBLY_INVALID_SYMBOL_REFERENCE") from None
        # A zero-sized observation cannot establish an independent boundary.
        candidates.setdefault(symbol.name, set()).add(symbol)
    return {name: symbol for name, rows in candidates.items()
            if len(rows) == 1 and (symbol := next(iter(rows))).size > 0}


def _selected_names(allowed: tuple[str, ...], range_ids: tuple[str, ...] | None) -> tuple[str, ...]:
    if range_ids is None:
        names = tuple(name for name in allowed if _SYMBOL_NAME.fullmatch(name))
        if len(names) > MAX_RANGES:
            raise DisassemblyError("DISASSEMBLY_RANGE_COUNT_LIMIT")
        return names
    if not isinstance(range_ids, (tuple, list)) or len(range_ids) > MAX_RANGES:
        raise DisassemblyError("DISASSEMBLY_INVALID_RANGE_ID")
    names = []
    for identity in range_ids:
        if not isinstance(identity, str) or not identity.startswith("symbol-"):
            raise DisassemblyError("DISASSEMBLY_INVALID_RANGE_ID")
        name = identity.removeprefix("symbol-")
        if not _SYMBOL_NAME.fullmatch(name) or name not in allowed or name in names:
            raise DisassemblyError("DISASSEMBLY_INVALID_RANGE_ID")
        names.append(name)
    return tuple(names)


def _elf_offset(layout: elf_layout.Layout, symbol: _Symbol) -> int:
    start, size = symbol.start, symbol.size
    offset = layout.mapping.file_offset(start, size)
    load = next(seg for seg in layout.mapping.segments
                if seg.type == elf_layout.PT_LOAD and fits(start - seg.va, size, seg.file_size))
    if not load.flags & 1:
        raise DisassemblyError("DISASSEMBLY_NON_EXECUTABLE")
    if layout.sections:
        covering = [i for i, section in enumerate(layout.sections)
                    if (section.flags & elf_layout.SHF_ALLOC and section.size
                        and section.va < start + size and start < section.va + section.size)]
        if len(covering) != 1 or covering[0] != symbol.section_index:
            raise DisassemblyError("DISASSEMBLY_UNVERIFIED_SECTION")
        section = layout.sections[covering[0]]
        if (section.type == elf_layout.SHT_NOBITS
                or section.flags & ALLOC_EXECUTE_ELF != ALLOC_EXECUTE_ELF):
            raise DisassemblyError("DISASSEMBLY_NON_EXECUTABLE")
        if not fits(start - section.va, size, section.size) or section.offset + start - section.va != offset:
            raise DisassemblyError("DISASSEMBLY_UNVERIFIED_SECTION")
    return offset


def _pe_offset(layout: pe_layout.Layout, symbol: _Symbol) -> int:
    start, size = symbol.start, symbol.size
    offset = layout.address_map.file_offset(start, size)
    section = next(s for s in layout.address_map.sections if fits(start - s.rva, size, s.mapped_size))
    if not section.characteristics & EXECUTE_PE or section.characteristics & 0x80:
        raise DisassemblyError("DISASSEMBLY_NON_EXECUTABLE")
    if not fits(start - section.rva, size, min(section.raw_size, section.virtual_size)):
        raise DisassemblyError("DISASSEMBLY_UNMAPPED_RANGE")
    return offset


def _validated_ranges(layout, format_name: str, symbols: list[_Symbol]) -> list[_Range]:
    result = []
    for symbol in sorted(symbols, key=lambda item: (item.start, item.name)):
        if not fits(symbol.start, symbol.size, UINT64_MAX) or not symbol.size:
            raise DisassemblyError("DISASSEMBLY_INVALID_RANGE")
        if symbol.size > MAX_RANGE_BYTES:
            raise DisassemblyError("DISASSEMBLY_RANGE_BYTE_LIMIT")
        try:
            offset = _elf_offset(layout, symbol) if format_name == "ELF64" else _pe_offset(layout, symbol)
        except (elf_layout.ElfError, pe_layout.PeError):
            raise DisassemblyError("DISASSEMBLY_UNMAPPED_RANGE") from None
        origin = "readelf-symbol" if format_name == "ELF64" else "verified-pe-boundary"
        result.append(_Range(symbol, offset, _SPACES[format_name], origin))
    for ordered, start in ((result, lambda r: r.symbol.start), (sorted(result, key=lambda r: r.offset),
                                                                lambda r: r.offset)):
        if any(start(left) + left.symbol.size > start(right) for left, right in pairwise(ordered)):
            raise DisassemblyError("DISASSEMBLY_OVERLAPPING_RANGES")
    return result


def _collect_ranges(fd: int, data: bytes, format_name: str, names: tuple[str, ...], limits: dict):
    if not names:
        return [], "NO_AUTHORIZED_SYMBOLS"
    if format_name != "ELF64":
        return [], "PE_INDEPENDENT_SYMBOL_BOUNDARIES_UNAVAILABLE"
    try:
        output, stderr, _ = run_reference(
            ("readelf", "-s", "-W"), fd, min(MAX_OUTPUT_BYTES, limits["report_bytes"]), seconds=limits["job_seconds"],
        )
    except (OSError, ValueError):
        raise DisassemblyError("DISASSEMBLY_SYMBOL_REFERENCE_FAILURE") from None
    if stderr:
        raise DisassemblyError("DISASSEMBLY_SYMBOL_REFERENCE_FAILURE")
    references = _read_symbols(output, set(names))
    layout = elf_layout.preflight(data, file_limit=len(data), section_limit=limits["sections"])
    ranges = _validated_ranges(layout, format_name, list(references.values()))
    return ranges, None if ranges else "NO_OBSERVED_SYMBOL_BOUNDARIES"


def _valid_text(value, maximum: int, *, allow_empty: bool = False) -> bool:
    return (isinstance(value, str) and len(value) <= maximum
            and (allow_empty and not value or value.isascii() and value.isprintable()))


def _render_ranges(raw: bytes, ranges: list[_Range], budget: int, authorization: str,
                   source: list[bytes]) -> list[dict]:
    try:
        decoded = json.loads(raw)
        if not isinstance(decoded, list) or len(decoded) != len(ranges):
            raise ValueError
        result = []
        for requested, rows, verified in zip(ranges, decoded, source, strict=True):
            symbol = requested.symbol
            limit = min(budget, MAX_RANGE_INSTRUCTIONS)
            if len(verified) != symbol.size or not isinstance(rows, list) or len(rows) > limit:
                raise ValueError
            used = 0
            instructions = []
            for row in rows:
                if not isinstance(row, list) or len(row) != 5:
                    raise ValueError
                start, size, mnemonic, operands, encoded = row
                if (type(start) is not int or start != symbol.start + used
                        or not fits(used, size, symbol.size) or not 1 <= size <= 15
                        or not _valid_text(mnemonic, 48) or not _valid_text(operands, 256, allow_empty=True)
                        or encoded != verified[used:used + size].hex()):
                    raise ValueError
                instructions.append({"address": address(requested.space, start), "size_bytes": size,
                                     "mnemonic": mnemonic, "operands": operands, "bytes_hex": encoded,
                                     "range_id": requested.identity,
                                     "source_engine": "capstone", "source_version": CAPSTONE_VERSION})
                used += size
            complete = used == symbol.size
            reason = None
            if not complete:
                if len(rows) == limit:
                    reason = "GLOBAL_INSTRUCTION_LIMIT" if budget <= MAX_RANGE_INSTRUCTIONS else "RANGE_INSTRUCTION_LIMIT"
                else:
                    reason = "UNDECODABLE_OR_TRUNCATED"
            budget -= len(rows)
            result.append({
                "id": requested.identity, "origin": requested.origin, "confidence": "observed",
                "authorization": authorization, "symbol": symbol.name,
                "requested_start": address(requested.space, symbol.start),
                "requested_end": address(requested.space, symbol.start + symbol.size),
                "file_offset": address("file_offset", requested.offset), "requested_bytes": symbol.size,
                "decoded_end": address(requested.space, symbol.start + used), "decoded_bytes": used,
                "first_undecoded": None if complete else address(requested.space, symbol.start + used),
                "instruction_count": len(rows), "instructions": instructions, "partial": not complete,
                "status": "COMPLETE" if complete else "PARTIAL", "reason": reason,
            })
        return result
    except (ValueError, TypeError, RecursionError):
        raise DisassemblyError("DISASSEMBLY_INVALID_WORKER_RESPONSE") from None


def _decode(fd: int, evidence: IngestionEvidence, ranges: list[_Range], limits: dict, authorization: str):
    if not ranges:
        return []
    budget = min(limits["instructions"], len(ranges) * MAX_RANGE_INSTRUCTIONS)
    payload = json.dumps([(r.offset, r.symbol.start, r.symbol.size) for r in ranges], separators=(",", ":"))
    raw = run_worker(_WORKER, fd, evidence.binary_id[7:], evidence.size_bytes, len(ranges), budget, limits,
                     extra_args=(payload,)) if budget else b"[" + b",".join(b"[]" for _ in ranges) + b"]"
    source = [os.pread(fd, r.symbol.size, r.offset) for r in ranges]
    return _render_ranges(raw, ranges, limits["instructions"], authorization, source)


def analyze_snapshot(evidence: IngestionEvidence, range_ids: tuple[str, ...] | None = None, *,
                     repository: Path, config: dict) -> dict:
    """Analyze approved symbol range identities, selecting all eligible names by default."""
    if evidence.declared_format not in _SPACES or evidence.declared_architecture != "x86_64":
        raise DisassemblyError("DISASSEMBLY_UNSUPPORTED_FORMAT")
    try:
        if config_sha256(config) != evidence.config_sha256:
            raise DisassemblyError("DISASSEMBLY_SNAPSHOT_INTEGRITY_MISMATCH")
        limits = config["limits"]
        if type(evidence.size_bytes) is int and evidence.size_bytes > min(limits["file_bytes"], MAX_SNAPSHOT_BYTES):
            raise DisassemblyError("DISASSEMBLY_FILE_LIMIT")
        approval = require_snapshot_approval(evidence, repository)
        names = _selected_names(approval.expected_source_functions, range_ids)
        with (
            io.BytesIO() as output,
            open_verified_snapshot(evidence, repository=repository, config=config, output=output) as fd,
        ):
            original = os.fstat(fd)
            try:
                document = features.analyze_snapshot(evidence, repository=repository, config=config)
                ranges, reason = _collect_ranges(fd, output.getvalue(), evidence.declared_format, names, limits)
                decoded = _decode(fd, evidence, ranges, limits, approval.authorization_kind)
            finally:
                with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                    if not os.path.samestat(original, os.fstat(checked)):
                        raise DisassemblyError("DISASSEMBLY_SNAPSHOT_INTEGRITY_MISMATCH")
    except WorkerError as error:
        code = "CAPSTONE_INCOMPATIBLE" if error.code == WorkerCode.LIEF_INCOMPATIBLE else error.code
        raise DisassemblyError("DISASSEMBLY_" + code) from None
    except (ConfigError, IngestError, OSError):
        raise DisassemblyError("DISASSEMBLY_SNAPSHOT_INTEGRITY_MISMATCH") from None
    observed = {record["symbol"] for record in decoded}
    if decoded and limits["instructions"]:
        document["engines"].append({"name": "capstone", "version": CAPSTONE_VERSION})
    document["extensions"]["binarylab.disassembly"] = {
        "version": 1, "capstone_version": CAPSTONE_VERSION, "ranges": decoded, "reason": reason,
        "status": "UNKNOWN" if not decoded else (
            "PARTIAL" if observed != set(names) or any(r["partial"] for r in decoded) else "COMPLETE"
        ),
        "unavailable_ranges": [f"symbol-{name}" for name in names if name not in observed],
        "observed_instruction_count": sum(r["instruction_count"] for r in decoded),
        "max_range_bytes": MAX_RANGE_BYTES, "max_range_instructions": MAX_RANGE_INSTRUCTIONS,
        "global_instruction_limit": limits["instructions"],
    }
    if decoded:
        document["limitations"] = [item for item in document["limitations"] if item["code"] != "STATIC_FEATURES_ONLY"]
    code = "BOUNDED_DISASSEMBLY" if decoded else "DISASSEMBLY_UNAVAILABLE"
    document["limitations"].append({"code": code, "stage": "disassembly", "scope": "run"})
    try:
        with _posix.repository(repository) as root:
            schema = _read_json(root, ("schemas", "analysis-v1.json"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, registry=Registry()).validate(document)
        size = len(json.dumps(document, separators=(",", ":"), allow_nan=False).encode())
    except (IngestError, OSError, ValueError, SchemaError, ValidationError, Unresolvable, RecursionError):
        raise DisassemblyError("DISASSEMBLY_INVALID_EVIDENCE") from None
    if size > limits["report_bytes"]:
        raise DisassemblyError("DISASSEMBLY_REPORT_LIMIT")
    return document
