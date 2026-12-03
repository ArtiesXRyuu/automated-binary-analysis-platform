"""Static ELF metadata for approved and integrity-verified snapshots."""

import io
import json
import os
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable

from .. import _posix
from ..config import ConfigError, validate_config
from ..errors import IngestError
from ..evidence import IngestionEvidence
from ..ingest import ingest_fixture, open_verified_snapshot, require_snapshot_approval
from ..manifest import _read_json, _unique_keys
from ._span import address, span
from ._transport import MAX_SNAPSHOT_BYTES, WorkerError, run_worker
from .elf_layout import (
    PT_INTERP,
    PT_NULL,
    SECTION_TYPES,
    SEGMENT_TYPES,
    SHF_ALLOC,
    SHT_NOBITS,
    SHT_NULL,
    ElfCode,
    ElfError,
    Layout,
    preflight,
)

_WORKER = Path(__file__).with_name("_elf_worker.py")
_PROVENANCE = {"engine": "lief", "stage": "elf-metadata", "confidence": "observed"}


def _run_worker(snapshot: int, digest: str, layout: Layout, limits: dict) -> bytes:
    try:
        return run_worker(_WORKER, snapshot, digest, layout.mapping.file_size,
                          len(layout.sections), len(layout.mapping.segments), limits)
    except WorkerError as error:
        raise ElfError(ElfCode("ELF_" + error.code)) from None


def _check_observation(raw: bytes, layout: Layout) -> None:
    try:
        observed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        if json.dumps(observed, sort_keys=True) != json.dumps(layout.observation(), sort_keys=True):
            raise ValueError
    except (ValueError, RecursionError):
        raise ElfError(ElfCode.INVALID_RESPONSE) from None


def _entry(layout: Layout) -> tuple[dict | None, dict | None, str]:
    entry = layout.header["entry"]
    if not entry:
        return None, None, "absent"
    va = address("elf_link_va", entry)
    try:
        offset = layout.mapping.file_offset(entry, 1)
    except ElfError as error:
        return va, None, "ambiguous" if error.code == ElfCode.AMBIGUOUS_MAPPING else "unmapped"
    return va, address("file_offset", offset), "mapped"


def _sections(layout: Layout) -> tuple[list[dict], list[dict]]:
    core, details = [], []
    for index, section in enumerate(layout.sections):
        identity = f"elf-section-{index}"
        core.append({
            "id": identity, "name": section.name or None,
            "file_span": (None if section.type in {SHT_NULL, SHT_NOBITS}
                          else span("file_offset", section.offset, section.size)),
            "virtual_span": (span("elf_link_va", section.va, section.size)
                             if section.flags & SHF_ALLOC else None),
            "provenance": _PROVENANCE.copy(),
        })
        details.append({
            "id": identity, "index": index, "type_value": section.type,
            "kind": SECTION_TYPES.get(section.type, f"SHT_UNKNOWN_{section.type:#x}"),
            "flags": section.flags, "file_offset": address("file_offset", section.offset),
            "declared_va": address("elf_link_va", section.va) if section.flags & SHF_ALLOC else None,
            "size_bytes": section.size, "alignment": section.alignment,
            "link": section.link, "info": section.info, "entry_size": section.entry_size,
        })
    return core, details


def _segments(layout: Layout) -> tuple[list[dict], list[dict]]:
    core, details = [], []
    for index, segment in enumerate(layout.mapping.segments):
        identity = f"elf-segment-{index}"
        kind = SEGMENT_TYPES.get(segment.type, f"PT_UNKNOWN_{segment.type:#x}")
        active = segment.type != PT_NULL
        core.append({
            "id": identity, "kind": kind,
            "file_span": span("file_offset", segment.offset, segment.file_size) if active else None,
            "virtual_span": span("elf_link_va", segment.va, segment.memory_size) if active else None,
            "provenance": _PROVENANCE.copy(),
        })
        details.append({
            "id": identity, "index": index, "type_value": segment.type,
            "flags": segment.flags, "permissions": [
                name for bit, name in ((4, "read"), (2, "write"), (1, "execute")) if segment.flags & bit
            ],
            "file_offset": address("file_offset", segment.offset),
            "link_va": address("elf_link_va", segment.va),
            "declared_physical_address": hex(segment.pa), "file_size": segment.file_size,
            "memory_size": segment.memory_size, "alignment": segment.alignment,
        })
    return core, details


def _image_kind(layout: Layout) -> str | None:
    if layout.header["object_type"] == 2:
        return "executable"
    if layout.pie:
        return "pie" if layout.header["entry"] else None
    if layout.soname and all(s.type != PT_INTERP for s in layout.mapping.segments):
        return "shared_library"
    return None


def _normalize(layout: Layout, evidence: IngestionEvidence) -> dict:
    header = layout.header
    entry, offset, mapping = _entry(layout)
    sections, section_details = _sections(layout)
    segments, segment_details = _segments(layout)
    limitations = [{"code": "METADATA_ONLY", "stage": "elf-metadata", "scope": "run"}]
    if not sections:
        limitations.append({"code": "ELF_SECTIONLESS", "stage": "elf-metadata", "scope": "sections"})
    if mapping != "mapped":
        limitations.append({"code": "ELF_ENTRY_" + mapping.upper(), "stage": "elf-metadata"})
    return {
        "schema_version": "1.0.0", "run_id": evidence.run_id, "binary_id": evidence.binary_id,
        "config_sha256": evidence.config_sha256, "status": "PARTIAL",
        "input": {"fixture_id": evidence.fixture_id, "size_bytes": evidence.size_bytes},
        "engines": [{"name": "lief", "version": "0.17.6"}],
        "format": "ELF64", "architecture": "x86_64",
        "address_spaces": ["file_offset", "elf_link_va"],
        "sections": sections, "segments": segments, "limitations": limitations,
        "extensions": {"binarylab.elf": {
            "elf_class": "ELF64", "endianness": "little", "machine": header["machine"],
            "object_type": "ET_EXEC" if header["object_type"] == 2 else "ET_DYN",
            "image_kind": _image_kind(layout), "version": header["version"],
            "identity_version": header["identity_version"], "header_size": header["header_size"],
            "header_flags": header["flags"],
            "entry_point": entry, "entry_file_offset": offset, "entry_mapping": mapping,
            "runtime_load_address": None, "sectionless": not sections,
            "program_headers": {
                "offset": address("file_offset", header["program_offset"]),
                "count": header["program_count"], "entry_size": header["program_entry_size"],
            },
            "section_headers": {
                "offset": address("file_offset", header["section_offset"]) if sections else None,
                "count": header["section_count"], "entry_size": header["section_entry_size"],
                "name_index": header["section_name_index"] or None,
            },
            "segments": segment_details, "sections": section_details,
        }},
    }


def analyze_fixture(fixture_id: str, *, repository: Path, config: dict) -> dict:
    """Ingest and analyze a fixture approved by the operator's manifest."""
    evidence = ingest_fixture(fixture_id, repository=repository, config=config)
    return analyze_snapshot(evidence, repository=repository, config=config)


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict) -> dict:
    """Extract ELF metadata from previously verified ingestion evidence."""
    if evidence.declared_format != "ELF64" or evidence.declared_architecture != "x86_64":
        raise ElfError(ElfCode.UNSUPPORTED_TYPE)
    try:
        validate_config(config)
    except ConfigError:
        raise ElfError(ElfCode.SNAPSHOT_INTEGRITY) from None
    limits = config["limits"]
    policy = config["analysis"]
    if "ELF64" not in policy["allowed_formats"] or "x86_64" not in policy["allowed_arch"]:
        raise ElfError(ElfCode.UNSUPPORTED_TYPE)
    file_limit = min(limits["file_bytes"], MAX_SNAPSHOT_BYTES)
    if type(evidence.size_bytes) is int and evidence.size_bytes > file_limit:
        raise ElfError(ElfCode.FILE_LIMIT)
    try:
        require_snapshot_approval(evidence, repository)
        with (
            io.BytesIO() as output,
            open_verified_snapshot(evidence, repository=repository, config=config, output=output) as fd,
        ):
            layout = preflight(output.getvalue(), file_limit=file_limit, section_limit=limits["sections"])
            output.close()
            original = os.fstat(fd)
            try:
                _check_observation(_run_worker(fd, evidence.binary_id[7:], layout, limits), layout)
            except OSError:
                raise ElfError(ElfCode.WORKER_CRASH) from None
            finally:
                with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                    if not os.path.samestat(original, os.fstat(checked)):
                        raise ElfError(ElfCode.SNAPSHOT_INTEGRITY)
    except (IngestError, OSError):
        raise ElfError(ElfCode.SNAPSHOT_INTEGRITY) from None
    document = _normalize(layout, evidence)
    try:
        with _posix.repository(repository) as root:
            schema = _read_json(root, ("schemas", "analysis-v1.json"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, registry=Registry()).validate(document)
    except (IngestError, OSError, SchemaError, ValidationError, Unresolvable, RecursionError):
        raise ElfError(ElfCode.INVALID_RESPONSE) from None
    if len(json.dumps(document, separators=(",", ":")).encode()) > limits["report_bytes"]:
        raise ElfError(ElfCode.OUTPUT_LIMIT)
    return document
