"""Run reviewed Ghidra analysis on a manifest-approved snapshot."""

import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable

from . import _posix, disassembly
from ._job_workspace import analysis_temp_root
from .adapters._transport import MAX_SNAPSHOT_BYTES
from .adapters.ghidra_evidence import normalize
from .adapters.ghidra_process import (
    GHIDRA_VERSION,
    GhidraError,
    GhidraToolchain,
    run_export,
)
from .config import ConfigError, config_sha256
from .errors import IngestError
from .evidence import IngestionEvidence
from .ingest import open_verified_snapshot, require_snapshot_approval
from .manifest import _read_json


def analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict,
                     toolchain: GhidraToolchain) -> dict:
    """Extend the verified static report with bounded headless observations."""
    return _analyze_snapshot(evidence, repository=repository, config=config, toolchain=toolchain)


def _analyze_snapshot(evidence: IngestionEvidence, *, repository: Path, config: dict,
                      toolchain: GhidraToolchain, cfg: bool = False, xrefs: bool = False) -> dict:
    if evidence.declared_format not in {"ELF64", "PE64"} or evidence.declared_architecture != "x86_64":
        raise GhidraError("GHIDRA_UNSUPPORTED_FORMAT")
    try:
        if config_sha256(config) != evidence.config_sha256:
            raise GhidraError("GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH")
        limits = config["limits"]
        if type(evidence.size_bytes) is int and evidence.size_bytes > min(limits["file_bytes"], MAX_SNAPSHOT_BYTES):
            raise GhidraError("GHIDRA_INPUT_LIMIT")
        require_snapshot_approval(evidence, repository)
        toolchain.validate()
        with (
            io.BytesIO() as buffer,
            open_verified_snapshot(evidence, repository=repository, config=config, output=buffer) as fd,
        ):
            original = os.fstat(fd)
            try:
                document = disassembly.analyze_snapshot(evidence, repository=repository, config=config)
                ranges = [(int(r["file_offset"]["value"], 16), r["requested_bytes"])
                          for r in document["extensions"]["binarylab.disassembly"]["ranges"]]
                data = buffer.getvalue()
                with TemporaryDirectory(prefix="binarylab-ghidra-", dir=analysis_temp_root.get()) as job:
                    args = (toolchain, Path(job), data, evidence.binary_id[7:], evidence.declared_format, ranges, limits)
                    if xrefs:
                        from .call_graph import _normalize

                        export, execution = run_export(*args, xrefs=True)
                        functions, extension = _normalize(export, data, evidence, document, limits)
                    elif cfg:
                        from .cfg import _normalize

                        export, execution = run_export(*args, cfg=True)
                        functions, extension, core, details = _normalize(export, data, evidence, document, limits)
                        document["cfgs"] = core
                        document["extensions"]["binarylab.cfg"] = details
                        document["limitations"].append({"code": "CFG_STATIC_OBSERVATIONS", "stage": "cfg", "scope": "run"})
                    else:
                        export, execution = run_export(*args)
                        functions, extension = normalize(export, data, evidence, document, limits)
            finally:
                with open_verified_snapshot(evidence, repository=repository, config=config) as checked:
                    if not os.path.samestat(original, os.fstat(checked)):
                        raise GhidraError("GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH")
    except (ConfigError, IngestError):
        raise GhidraError("GHIDRA_SNAPSHOT_INTEGRITY_MISMATCH") from None
    except OSError:
        raise GhidraError("GHIDRA_WORKSPACE_FAILURE") from None
    document["functions"] = functions
    document["engines"].append({"name": "ghidra", "version": GHIDRA_VERSION})
    document["extensions"]["binarylab.ghidra"] = extension | {"execution": execution}
    document["limitations"].append({"code": "GHIDRA_FUNCTION_CANDIDATES", "stage": "function-export", "scope": "run"})
    try:
        with _posix.repository(repository) as root:
            schema = _read_json(root, ("schemas", "analysis-v1.json"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, registry=Registry()).validate(document)
        size = len(json.dumps(document, separators=(",", ":"), allow_nan=False).encode())
    except (IngestError, OSError, ValueError, SchemaError, ValidationError, Unresolvable, RecursionError):
        raise GhidraError("GHIDRA_INVALID_EVIDENCE") from None
    if size > limits["report_bytes"]:
        raise GhidraError("GHIDRA_REPORT_LIMIT")
    return document
