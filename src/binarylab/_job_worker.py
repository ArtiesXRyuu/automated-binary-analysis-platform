"""Fixed analysis child. It receives an input descriptor and cannot publish results."""

import json
import os
import resource
import tempfile
from pathlib import Path

from . import _job_evidence as evidence_io
from . import call_graph, function_features
from ._job_guardian import exit_code
from ._job_types import MAX_RAM, Code, JobError
from ._job_workspace import analysis_temp_root, capture_budget_fd
from .adapters.ghidra_process import GhidraToolchain
from .errors import IngestError
from .job_store import verified_input


def main() -> int:
    work = Path.cwd()
    scratch = work / "scratch"
    tempfile.tempdir = str(scratch)
    analysis_temp_root.set(str(scratch))
    try:
        capture_budget_fd.set(int(os.environ["BINARYLAB_CAPTURE_FD"]))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        ceiling = min([MAX_RAM] + [limit for limit in (soft, hard) if limit != resource.RLIM_INFINITY])
        resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
        descriptor = json.loads((work / "request.json").read_bytes())
        record = descriptor["record"]
        repository = Path(descriptor["repository"])
        tools = GhidraToolchain(Path(descriptor["ghidra"]), Path(descriptor["java"]))
        with verified_input(repository, record) as (snapshot, config):
            document = call_graph.analyze_snapshot(snapshot, repository=repository, config=config, toolchain=tools)
            analysis = evidence_io.json_bytes(document)
            features = function_features.export_features(analysis, snapshot, repository=repository, config=config)
            evidence_io.validate_pair(analysis, features, record, evidence_io.result_budget(record))
        fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            evidence_io.write_new(fd, evidence_io.ANALYSIS, analysis)
            evidence_io.write_new(fd, evidence_io.FEATURES, features)
            os.fsync(fd)
        finally:
            os.close(fd)
        return 0
    except JobError as exc:
        return exit_code(exc.code)
    except IngestError:
        return exit_code(Code.SNAPSHOT_INVALID)
    except MemoryError:
        return exit_code(Code.MEMORY_LIMIT)
    except ValueError as exc:
        message = str(exc)
        if message.endswith("_TIMEOUT"):
            return exit_code(Code.JOB_TIMEOUT)
        if message.endswith(("REPORT_LIMIT", "EXPORT_LIMIT", "FEATURE_BYTE_LIMIT")):
            return exit_code(Code.EXPORT_LIMIT)
        if message.endswith("OUTPUT_LIMIT"):
            return exit_code(Code.LOG_LIMIT)
        if "SNAPSHOT_INTEGRITY" in message:
            return exit_code(Code.SNAPSHOT_INVALID)
        return exit_code(Code.WORKER_FAILED)
    except OSError:
        return exit_code(Code.WORKER_FAILED)
