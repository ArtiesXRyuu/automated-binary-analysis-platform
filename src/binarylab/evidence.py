"""Identity of a verified snapshot before any binary analysis."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class IngestionEvidence:
    run_id: str
    binary_id: str
    config_sha256: str
    fixture_id: str
    size_bytes: int
    declared_format: str
    declared_architecture: str
    snapshot_path: Path
    format: None = None
    architecture: None = None
