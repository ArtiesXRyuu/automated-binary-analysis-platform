"""Stable failure identifiers for the internal ingestion boundary."""

from enum import StrEnum


class ErrorCode(StrEnum):
    UNKNOWN_FIXTURE = "UNKNOWN_FIXTURE"
    INVALID_CONFIGURATION = "INVALID_CONFIGURATION"
    INVALID_MANIFEST = "INVALID_MANIFEST"
    UNAUTHORIZED_FIXTURE = "UNAUTHORIZED_FIXTURE"
    UNSAFE_PATH = "UNSAFE_PATH"
    UNSUPPORTED_PLATFORM = "UNSUPPORTED_PLATFORM"
    NON_REGULAR_FILE = "NON_REGULAR_FILE"
    FILE_LIMIT_EXCEEDED = "FILE_LIMIT_EXCEEDED"
    SIZE_MISMATCH = "SIZE_MISMATCH"
    HASH_MISMATCH = "HASH_MISMATCH"
    SNAPSHOT_PUBLICATION_FAILED = "SNAPSHOT_PUBLICATION_FAILED"
    SNAPSHOT_INTEGRITY_MISMATCH = "SNAPSHOT_INTEGRITY_MISMATCH"
    READ_FAILED = "READ_FAILED"


_MESSAGES = {
    ErrorCode.UNKNOWN_FIXTURE: "The fixture ID is absent from the trusted manifest.",
    ErrorCode.INVALID_CONFIGURATION: "The effective ingestion configuration is invalid.",
    ErrorCode.INVALID_MANIFEST: "The trusted manifest is invalid or exceeds its parsing limit.",
    ErrorCode.UNAUTHORIZED_FIXTURE: "Fixture approval or configuration policy did not match.",
    ErrorCode.UNSAFE_PATH: "A path component is outside its trusted root or is unsafe.",
    ErrorCode.UNSUPPORTED_PLATFORM: "Secure filesystem operations are unavailable on this platform.",
    ErrorCode.NON_REGULAR_FILE: "The fixture is not a regular file.",
    ErrorCode.FILE_LIMIT_EXCEEDED: "The fixture exceeds the configured byte limit.",
    ErrorCode.SIZE_MISMATCH: "The fixture size changed or differs from its approval record.",
    ErrorCode.HASH_MISMATCH: "The fixture digest differs from its approval record.",
    ErrorCode.SNAPSHOT_PUBLICATION_FAILED: "The verified snapshot could not be published.",
    ErrorCode.SNAPSHOT_INTEGRITY_MISMATCH: "The snapshot no longer matches its verified evidence.",
    ErrorCode.READ_FAILED: "A trusted input could not be read.",
}


class IngestError(Exception):
    def __init__(self, code: ErrorCode, *, run_id: str | None = None):
        self.code = code
        self.run_id = run_id
        super().__init__(_MESSAGES[code])
