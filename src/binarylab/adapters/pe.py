"""PE32+ metadata adapter for manifest-approved snapshot bytes."""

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
from ._span import address as _address
from ._span import span as _span
from ._transport import MAX_SNAPSHOT_BYTES, WorkerError, run_worker
from .pe_layout import SECURITY, Layout, PeCode, PeError, preflight

_WORKER = Path(__file__).with_name("_pe_worker.py")


def _run_worker(snapshot: int, digest: str, layout: Layout, limits: dict) -> bytes:
    try:
        return run_worker(_WORKER, snapshot, digest, layout.address_map.file_size,
                          len(layout.address_map.sections), len(layout.directories), limits)
    except WorkerError as error:
        raise PeError(PeCode("PE_" + error.code)) from None


def _check_observation(raw: bytes, layout: Layout) -> None:
    try:
        observed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        # Serializing both sides also distinguishes JSON Booleans from integers.
        if json.dumps(observed, sort_keys=True) != json.dumps(layout.observation(), sort_keys=True):
            raise ValueError
    except (ValueError, RecursionError):
        raise PeError(PeCode.INVALID_RESPONSE) from None


def _normalize(layout: Layout, evidence: IngestionEvidence) -> dict:
    header = layout.header
    sections = []
    details = []
    for index, section in enumerate(layout.address_map.sections, 1):
        identity = f"pe-section-{index}"
        sections.append({
            "id": identity, "name": section.name or None,
            "file_span": _span("file_offset", section.raw_offset, section.raw_size),
            "virtual_span": _span("pe_rva", section.rva, section.extent),
            "provenance": {"engine": "lief", "stage": "pe-metadata", "confidence": "observed"},
        })
        details.append({
            "id": identity, "characteristics": section.characteristics,
            "rva": _address("pe_rva", section.rva),
            "raw_offset": _address("file_offset", section.raw_offset),
            "raw_size": section.raw_size, "virtual_size": section.virtual_size,
            "file_backed_bytes": section.mapped_size,
        })
    directories = [
        {
            "index": index,
            "address": _address("file_offset" if index == SECURITY else "pe_rva", location),
            "size_bytes": size,
        }
        for index, (location, size) in enumerate(layout.directories) if size
    ]
    if len(layout.directories) <= SECURITY:
        signature = "unknown"
    elif layout.directories[SECURITY][1]:
        signature = "present"
    else:
        signature = "not_observed"
    return {
        "schema_version": "1.0.0",
        "run_id": evidence.run_id,
        "binary_id": evidence.binary_id,
        "config_sha256": evidence.config_sha256,
        "status": "PARTIAL",
        "input": {"fixture_id": evidence.fixture_id, "size_bytes": evidence.size_bytes},
        "engines": [{"name": "lief", "version": "0.17.6"}],
        "format": "PE64",
        "architecture": "x86_64",
        "address_spaces": ["file_offset", "pe_rva"],
        "sections": sections,
        "limitations": [
            {"code": "METADATA_ONLY", "stage": "pe-metadata", "scope": "run"},
        ],
        "extensions": {"binarylab.pe": {
            "machine": header["machine"], "characteristics": header["characteristics"],
            "section_count": header["section_count"], "magic": header["magic"],
            "preferred_image_base": hex(header["image_base"]), "runtime_image_base": None,
            "preferred_entry_va": hex(header["image_base"] + header["entry_rva"]),
            "entry_point": _address("pe_rva", header["entry_rva"]),
            "entry_file_offset": _address("file_offset", layout.address_map.file_offset(header["entry_rva"], 1)),
            "file_alignment": header["file_alignment"], "section_alignment": header["section_alignment"],
            "size_of_headers": header["size_of_headers"], "size_of_image": header["size_of_image"],
            "image_kind": "exe", "sections": details, "directories": directories,
            "authenticode_presence": signature,
        }},
    }


def analyze_fixture(fixture_id: str, *, repository: Path, config: dict) -> dict:
    """Read static PE metadata from a newly ingested, manifest-approved fixture."""
    evidence = ingest_fixture(fixture_id, repository=repository, config=config)
    return analyze_snapshot(evidence, repository=repository, config=config)


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict) -> dict:
    """Analyze trusted ingestion evidence without accepting a file path."""
    if evidence.declared_format != "PE64" or evidence.declared_architecture != "x86_64":
        raise PeError(PeCode.UNSUPPORTED_IMAGE)
    try:
        validate_config(config)
    except ConfigError:
        raise PeError(PeCode.SNAPSHOT_INTEGRITY) from None
    limits = config["limits"]
    policy = config["analysis"]
    if "PE64" not in policy["allowed_formats"] or "x86_64" not in policy["allowed_arch"]:
        raise PeError(PeCode.UNSUPPORTED_IMAGE)
    file_limit = min(limits["file_bytes"], MAX_SNAPSHOT_BYTES)
    if type(evidence.size_bytes) is int and evidence.size_bytes > file_limit:
        raise PeError(PeCode.FILE_LIMIT)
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
                raise PeError(PeCode.WORKER_CRASH) from None
            finally:
                with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                    if not os.path.samestat(original, os.fstat(checked)):
                        raise PeError(PeCode.SNAPSHOT_INTEGRITY)
    except (IngestError, OSError):
        raise PeError(PeCode.SNAPSHOT_INTEGRITY) from None
    document = _normalize(layout, evidence)
    try:
        with _posix.repository(repository) as root:
            schema = _read_json(root, ("schemas", "analysis-v1.json"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, registry=Registry()).validate(document)
    except (IngestError, OSError, SchemaError, ValidationError, Unresolvable, RecursionError):
        raise PeError(PeCode.INVALID_RESPONSE) from None
    if len(json.dumps(document, separators=(",", ":")).encode()) > limits["report_bytes"]:
        raise PeError(PeCode.OUTPUT_LIMIT)
    return document
