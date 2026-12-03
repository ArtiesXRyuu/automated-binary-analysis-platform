"""Bounded static features for manifest-approved PE and ELF snapshots."""

import io
import json
import os
import re
from collections import Counter
from math import log2
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable

from . import _posix
from .adapters import elf, pe
from .adapters._feature_worker import (
    ELF_BINDINGS,
    ELF_FORMAT,
    ELF_TYPES,
    ELF_VISIBILITY,
    LIEF_VERSION,
    MAX_NAME_BYTES,
    MAX_RECORDS,
    PE_FORMAT,
    safe_name,
)
from .adapters._span import fits
from .adapters._transport import MAX_SNAPSHOT_BYTES, WorkerError, run_worker
from .config import ConfigError, config_sha256
from .errors import IngestError
from .evidence import IngestionEvidence
from .ingest import ingest_fixture, open_verified_snapshot, require_snapshot_approval
from .manifest import _read_json, _unique_keys

MARKERS = (b"BINARYLAB_DEMO_V1", b"SCORE_FIXTURE")
_KIND = ("library", "import", "export")
_UNAVAILABLE = {"missing", "overlong", "invalid_encoding", "unavailable"}
_WORKER = Path(__file__).with_name("adapters") / "_feature_worker.py"
_PROVENANCE = {"stage": "static-features", "confidence": "observed"}
_ADAPTERS = {"PE64": (pe, PE_FORMAT), "ELF64": (elf, ELF_FORMAT)}
_RECORD_FIELDS = {"kind", "library", "symbol", "ordinal", "version", "elf_symbol", "forward", "source_index"}
_ESCAPED_NAME = re.compile(r"(?:[^\\]|\\(?:[\\tnr]|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}))+")


class FeatureError(ValueError):
    """A controlled static feature error."""


def entropy(data: bytes | memoryview) -> float | None:
    """Measure Shannon entropy in bits per byte."""
    if not data:
        return None
    counts = Counter(data)
    return min(8.0, max(0.0, -sum(p * log2(p) for p in (n / len(data) for n in counts.values()))))


def marker_counts(data: bytes) -> dict[str, int]:
    """Count the two fixed ASCII markers in the whole verified snapshot."""
    return {marker.decode("ascii"): data.count(marker) for marker in MARKERS}


def _name_pair(pair) -> bool:
    if pair is None:
        return True
    if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[1], str):
        return False
    name, status = pair
    if status in _UNAVAILABLE:
        return name is None
    if not (isinstance(name, str) and 0 < len(name) <= 4 * MAX_NAME_BYTES
            and name.isascii() and name.isprintable()):
        return False
    if status == "named":
        return len(name) <= MAX_NAME_BYTES and "\\" not in name
    if status == "escaped" and _ESCAPED_NAME.fullmatch(name):
        return safe_name(name.encode("ascii").decode("unicode_escape")) == pair
    return False


def _valid_record(row, fmt) -> bool:
    if (not isinstance(row, dict) or set(row) != _RECORD_FIELDS or row["kind"] not in _KIND
            or not all(_name_pair(row[key]) for key in ("library", "symbol", "version"))):
        return False
    library, symbol, ordinal, version_name, traits, forward, source_index = (
        row[k] for k in ("library", "symbol", "ordinal", "version", "elf_symbol", "forward", "source_index")
    )
    kind = row["kind"]
    if kind == "library":
        return library is not None and all(v is None for v in
                                           (symbol, ordinal, version_name, traits, forward, source_index))
    if fmt == ELF_FORMAT:
        return (
            library is ordinal is forward is None and symbol is not None
            and fits(source_index, 0, MAX_RECORDS - 1) and source_index > 0
            and isinstance(traits, dict)
            and set(traits) == {"binding", "visibility", "type", "section_index", "version_index"}
            and traits["binding"] in ELF_BINDINGS and traits["visibility"] in ELF_VISIBILITY
            and traits["type"] in ELF_TYPES and fits(traits["section_index"], 0, 65535)
            and (traits["version_index"] is None or fits(traits["version_index"], 0, 65535))
            and (traits["section_index"] == 0) == (kind == "import")
        )
    if traits is not None or version_name is not None:
        return False
    if kind == "import":
        return (
            library is not None and (symbol is None) != (ordinal is None) and forward is None
            and fits(source_index, 0, MAX_RECORDS - 1)
            and (ordinal is None or fits(ordinal, 0, 65535))
        )
    return (
        library is source_index is None and fits(ordinal, 0, 0xFFFFFFFF)
        and (forward is None or (
            isinstance(forward, dict) and set(forward) == {"library", "symbol"}
            and all(pair is not None and _name_pair(pair) for pair in forward.values())
        ))
    )


def _observation(raw: bytes, fmt: int) -> dict:
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        if (set(result) != {"examined", "limited", "elf_symbol_count", "rows"}
                or type(result["limited"]) is not bool
                or not fits(result["examined"], 0, MAX_RECORDS)
                or (result["limited"] and result["examined"] != MAX_RECORDS)
                or (fmt == ELF_FORMAT and not fits(result["elf_symbol_count"], 0, MAX_SNAPSHOT_BYTES // 24))
                or (fmt == PE_FORMAT and result["elf_symbol_count"] is not None)
                or not isinstance(result["rows"], list) or len(result["rows"]) > result["examined"]
                or not all(_valid_record(row, fmt) for row in result["rows"])):
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError):
        raise FeatureError("FEATURE_INVALID_WORKER_RESPONSE") from None
    return result


def _display(pair):
    return pair[0] if pair is not None else None


def _incomplete_name(row):
    pairs = [row[key] for key in ("library", "symbol", "version")]
    if row["forward"] is not None:
        pairs.extend(row["forward"].values())
    return any(pair and pair[0] is None for pair in pairs)


def _dependencies(rows):
    """Sort exact observations and retain every otherwise unidentifiable record."""
    ordered = sorted((json.dumps(row, sort_keys=True, separators=(",", ":")), i, row)
                     for i, row in enumerate(rows))
    seen = set()
    dependencies, details = [], []
    for identity, _, row in ordered:
        if identity in seen and not _incomplete_name(row):
            continue
        seen.add(identity)
        dependencies.append({
            "kind": row["kind"], "library": _display(row["library"]), "symbol": _display(row["symbol"]),
            "provenance": _PROVENANCE | {"engine": "lief"},
        })
        details.append(row | {"dependency_index": len(dependencies) - 1})
    return dependencies, details


def _stat(name, subject, value, status, engine, scope):
    version = LIEF_VERSION if engine == "lief" else "1"
    return (
        {"name": name, "subject_id": subject, "value": value, "status": status,
         "provenance": _PROVENANCE | {"engine": engine,
                                      "confidence": "unknown" if status == "UNKNOWN" else "observed"}},
        {"name": name, "subject_id": subject, "source_engine": engine,
         "source_version": version, "scope": scope},
    )


def _section_features(data, document):
    is_pe = document["format"] == "PE64"
    extension = document["extensions"]["binarylab.pe" if is_pe else "binarylab.elf"]
    budget = len(data)
    for section, declared in zip(document["sections"], extension["sections"], strict=True):
        sid = section["id"]
        if sid != declared["id"]:
            raise FeatureError("FEATURE_INVALID_SUBJECT")
        size = declared["raw_size" if is_pe else "size_bytes"]
        flags = declared["characteristics" if is_pe else "flags"]
        if is_pe:
            permission_bits = (0x40000000, 0x80000000, 0x20000000)
        else:
            permission_bits = (2, 1, 4) if flags & 2 else (0, 0, 0)
        permissions = [name for bit, name in zip(permission_bits, ("read", "write", "execute"), strict=True)
                       if flags & bit]
        sample = 0
        value = None
        reason = "no_file_span"
        span = section["file_span"]
        if span and not (is_pe and flags & 0x80):
            start = int(span["start"]["value"], 16)
            sample_size = span["size_bytes"]
            if span["start"]["space"] != "file_offset" or not fits(start, sample_size, len(data)):
                raise FeatureError("FEATURE_INVALID_FILE_SPAN")
            if sample_size <= budget:
                sample = sample_size
                budget -= sample
                value = entropy(memoryview(data)[start:start + sample])
                reason = None
            else:
                reason = "sample_budget"
        elif is_pe and flags & 0x80:
            reason = "uninitialized_section"
        core, details = _stat("section-entropy", sid, value, "COMPLETE" if sample else "UNKNOWN",
                              "binarylab", "validated-file-section")
        yield core, details | {"section_size": size, "sample_bytes": sample, "reason": reason}
        yield _stat("section-permissions", sid, permissions, "COMPLETE", "lief", "section-header")
    if not is_pe:
        for segment, declared in zip(document["segments"], extension["segments"], strict=True):
            if segment["id"] != declared["id"]:
                raise FeatureError("FEATURE_INVALID_SUBJECT")
            if segment["kind"] == "PT_NULL":
                yield _stat("segment-permissions", segment["id"], None, "UNKNOWN", "lief", "program-header")
            else:
                yield _stat("segment-permissions", segment["id"], declared["permissions"],
                            "COMPLETE", "lief", "program-header")


def _coverage(document, observed, limited, symbol_count):
    scope = dict.fromkeys(_KIND, "PARTIAL" if limited else "COMPLETE")
    if document["format"] == "PE64":
        directories = {entry["index"] for entry in document["extensions"]["binarylab.pe"]["directories"]}
        if not limited:
            for index, kinds in ((1, ("library", "import")), (0, ("export",))):
                if index in directories:
                    # LIEF can omit entries whose names it cannot decode.
                    for kind in kinds:
                        scope[kind] = "PARTIAL" if observed[kind] else "UNKNOWN"
        scope["delay_imports"] = "UNSUPPORTED" if 13 in directories else "NOT_OBSERVED"
    elif not limited:
        metadata = document["extensions"]["binarylab.elf"]
        tables = [s for s in metadata["sections"] if s["kind"] == "SHT_DYNSYM"]
        if (metadata["sectionless"] or any(s["entry_size"] != 24 for s in tables)
                or symbol_count != sum(s["size_bytes"] // 24 for s in tables)):
            for kind in ("import", "export"):
                scope[kind] = "PARTIAL" if observed[kind] else "UNKNOWN"
    return scope


def _enrich(document, data, observation):
    rows = observation["rows"]
    dependencies, details = _dependencies(rows)
    observed = Counter(row["kind"] for row in rows)
    normalized = Counter(row["kind"] for row in dependencies)
    coverage = _coverage(document, observed, observation["limited"], observation["elf_symbol_count"])
    for row in rows:
        if _incomplete_name(row) and coverage[row["kind"]] == "COMPLETE":
            coverage[row["kind"]] = "PARTIAL"
    stats = list(_section_features(data, document))
    for kind in _KIND:
        status = coverage[kind]
        value = None if status == "UNKNOWN" else observed[kind]
        stats.append(_stat(f"observed-{kind}-count", None, value, status, "lief", "static-linkage"))
    markers = marker_counts(data)
    for marker, count in markers.items():
        stats.append(_stat(f"marker-{marker.lower()}", None, count, "COMPLETE", "binarylab", "verified-snapshot"))
    document["features"] = [core for core, _ in stats]
    document["dependencies"] = dependencies if any(coverage[k] != "UNKNOWN" for k in _KIND) else None
    document["engines"].append({"name": "binarylab", "version": "1"})
    document["limitations"] = [item for item in document["limitations"] if item["code"] != "METADATA_ONLY"]
    document["limitations"].append({"code": "STATIC_FEATURES_ONLY", "stage": "static-features", "scope": "run"})
    if rows or any(coverage[k] != "COMPLETE" for k in _KIND):
        document["limitations"].append({"code": "LIEF_ORIGINAL_NAME_BYTES_UNAVAILABLE",
                                        "stage": "static-features", "scope": "dependencies"})
    if coverage.get("delay_imports") == "UNSUPPORTED":
        document["limitations"].append({"code": "PE_DELAY_IMPORTS_UNSUPPORTED", "stage": "static-features"})
    document["extensions"]["binarylab.static_features"] = {
        "version": 1, "coverage": coverage, "records": details,
        "examined_records": observation["examined"], "record_limit_reached": observation["limited"],
        "elf_symbol_count": observation["elf_symbol_count"],
        "observed_counts": {k: None if coverage[k] == "UNKNOWN" else observed[k] for k in _KIND},
        "normalized_counts": {k: None if coverage[k] == "UNKNOWN" else normalized[k] for k in _KIND},
        "features": [detail for _, detail in stats], "marker_counts": markers,
    }


def analyze_fixture(fixture_id: str, *, repository: Path, config: dict) -> dict:
    """Ingest a manifest-approved fixture and extract Part 06 evidence."""
    evidence = ingest_fixture(fixture_id, repository=repository, config=config)
    return analyze_snapshot(evidence, repository=repository, config=config)


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict) -> dict:
    """Add static features while retaining the standalone metadata adapter contract."""
    if evidence.declared_format not in _ADAPTERS:
        raise FeatureError("FEATURE_UNSUPPORTED_FORMAT")
    adapter, fmt = _ADAPTERS[evidence.declared_format]
    try:
        if config_sha256(config) != evidence.config_sha256:
            raise FeatureError("FEATURE_SNAPSHOT_INTEGRITY_MISMATCH")
        limits = config["limits"]
        if type(evidence.size_bytes) is int and evidence.size_bytes > min(limits["file_bytes"], MAX_SNAPSHOT_BYTES):
            raise FeatureError("FEATURE_FILE_LIMIT_EXCEEDED")
        require_snapshot_approval(evidence, repository)
        with (
            io.BytesIO() as output,
            open_verified_snapshot(evidence, repository=repository, config=config, output=output) as fd,
        ):
            identity = os.fstat(fd)
            document = adapter.analyze_snapshot(evidence, repository=repository, config=config)
            with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                if not os.path.samestat(identity, os.fstat(checked)):
                    raise FeatureError("FEATURE_SNAPSHOT_INTEGRITY_MISMATCH")
            try:
                raw = run_worker(_WORKER, fd, evidence.binary_id[7:], evidence.size_bytes, fmt, MAX_RECORDS, limits)
                _enrich(document, output.getvalue(), _observation(raw, fmt))
            finally:
                with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                    if not os.path.samestat(identity, os.fstat(checked)):
                        raise FeatureError("FEATURE_SNAPSHOT_INTEGRITY_MISMATCH")
    except WorkerError as error:
        raise FeatureError("FEATURE_" + error.code) from None
    except (ConfigError, IngestError, OSError):
        raise FeatureError("FEATURE_SNAPSHOT_INTEGRITY_MISMATCH") from None
    try:
        with _posix.repository(repository) as root:
            schema = _read_json(root, ("schemas", "analysis-v1.json"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, registry=Registry()).validate(document)
        encoded = json.dumps(document, separators=(",", ":"), allow_nan=False).encode()
    except (IngestError, OSError, ValueError, SchemaError, ValidationError, Unresolvable, RecursionError):
        raise FeatureError("FEATURE_INVALID_EVIDENCE") from None
    if len(encoded) > limits["report_bytes"]:
        raise FeatureError("FEATURE_OUTPUT_LIMIT")
    return document
