"""Load and validate the operator-controlled Part 02 fixture manifest."""

import json
import os
from dataclasses import dataclass

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry
from referencing.exceptions import Unresolvable

from ._posix import CHUNK_BYTES, read_chunk, regular_file, unchanged
from .errors import ErrorCode, IngestError

FIXTURE_ROOT = ("workspace", "fixtures")
MANIFEST_PATH = (*FIXTURE_ROOT, "manifest-part02.json")
SCHEMA_PATH = ("fixtures", "manifest.schema.json")
MAX_MANIFEST_BYTES = 1 << 20


@dataclass(frozen=True)
class ApprovedFixture:
    fixture_id: str
    path: tuple[str, ...]
    size_bytes: int
    sha256: str
    format: str
    architecture: str
    expected_source_functions: tuple[str, ...]
    authorization_kind: str


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate JSON key")
        document[key] = value
    return document


def _invalid_constant(_value: str):
    raise ValueError("non-finite JSON number")


def _read_json(root: int, path: tuple[str, ...]) -> object:
    try:
        with regular_file(root, path) as (fd, info):
            if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                raise IngestError(ErrorCode.UNSAFE_PATH)
            if info.st_size > MAX_MANIFEST_BYTES:
                raise IngestError(ErrorCode.INVALID_MANIFEST)
            content = bytearray()
            while data := read_chunk(fd, min(CHUNK_BYTES, MAX_MANIFEST_BYTES - len(content) + 1)):
                content.extend(data)
                if len(content) > MAX_MANIFEST_BYTES:
                    raise IngestError(ErrorCode.INVALID_MANIFEST)
            if not unchanged(fd, info, len(content)):
                raise IngestError(ErrorCode.INVALID_MANIFEST)
            return json.loads(content.decode("utf-8"), object_pairs_hook=_unique_keys,
                              parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise IngestError(ErrorCode.INVALID_MANIFEST) from None
    except IngestError as error:
        if error.code in {ErrorCode.NON_REGULAR_FILE, ErrorCode.READ_FAILED}:
            raise IngestError(ErrorCode.INVALID_MANIFEST) from None
        raise


def _under(path: str, root: tuple[str, ...]) -> tuple[str, ...]:
    parts = tuple(path.split("/"))
    if len(parts) <= len(root) or parts[:len(root)] != root:
        raise IngestError(ErrorCode.UNSAFE_PATH)
    if any(part in {"", ".", ".."} for part in parts):
        raise IngestError(ErrorCode.UNSAFE_PATH)
    return parts


def approved_fixtures(root: int) -> dict[str, ApprovedFixture]:
    schema = _read_json(root, SCHEMA_PATH)
    document = _read_json(root, MANIFEST_PATH)
    try:
        Draft202012Validator.check_schema(schema)
        failure = next(Draft202012Validator(schema, registry=Registry()).iter_errors(document), None)
    except (SchemaError, Unresolvable, RecursionError):
        raise IngestError(ErrorCode.INVALID_MANIFEST) from None
    if failure:
        location = list(failure.absolute_path)
        if location and location[-1] == "path":
            raise IngestError(ErrorCode.UNSAFE_PATH)
        if "authorization" in location:
            raise IngestError(ErrorCode.UNAUTHORIZED_FIXTURE)
        raise IngestError(ErrorCode.INVALID_MANIFEST)
    reviewed = {}
    for entry in document["fixtures"]:
        identity = entry["id"]
        if identity in reviewed:
            raise IngestError(ErrorCode.INVALID_MANIFEST)
        path = _under(entry["path"], FIXTURE_ROOT)
        _under(entry["source"]["path"], ("fixtures", "src"))
        approval = entry["authorization"]["reference"]
        if not approval.strip() or any(not char.isprintable() for char in approval):
            raise IngestError(ErrorCode.UNAUTHORIZED_FIXTURE)
        build = entry["build"]
        if any(not build[key].strip() or not build[key].isprintable()
               for key in ("compiler", "compiler_version")):
            raise IngestError(ErrorCode.INVALID_MANIFEST)
        expected_platform = {"ELF64": "linux", "PE64": "windows"}[entry["format"]]
        if entry["platform"] != expected_platform or type(entry["expected_size"]) is not int:
            raise IngestError(ErrorCode.INVALID_MANIFEST)
        reviewed[identity] = ApprovedFixture(identity, path, entry["expected_size"],
                                             entry["expected_sha256"], entry["format"],
                                             entry["architecture"], tuple(build["expected_source_functions"]),
                                             entry["authorization"]["kind"])
    return reviewed


def load_fixture(root: int, fixture_id: str) -> ApprovedFixture:
    try:
        return approved_fixtures(root)[fixture_id]
    except KeyError:
        raise IngestError(ErrorCode.UNKNOWN_FIXTURE) from None
