"""Load the Part 01 configuration and identify its effective values."""

import hashlib
import json
import tomllib
from pathlib import Path

_LIMITS = frozenset({
    "file_bytes", "sections", "functions", "blocks", "edges", "instructions",
    "report_bytes", "job_seconds", "workers",
})
_ANALYSIS = frozenset({"allowed_formats", "allowed_arch", "network"})


class ConfigError(ValueError):
    """The configuration cannot be used as an effective configuration."""


def _require_table(value: object, keys: frozenset[str], location: str) -> None:
    if not isinstance(value, dict):
        raise ConfigError(f"{location} must be a table")
    unknown = value.keys() - keys
    missing = keys - value.keys()
    if unknown:
        raise ConfigError(f"{location} has unknown keys: {', '.join(sorted(map(str, unknown)))}")
    if missing:
        raise ConfigError(f"{location} is missing keys: {', '.join(sorted(missing))}")


def _validate_choices(value: object, allowed: frozenset[str], location: str) -> None:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{location} must be a non-empty array")
    seen = set()
    for item in value:
        if not isinstance(item, str) or item not in allowed:
            raise ConfigError(f"{location} contains an unsupported value")
        if item in seen:
            raise ConfigError(f"{location} contains a duplicate value")
        seen.add(item)


def validate_config(config: dict) -> None:
    """Require every key and enforce the foundation's closed configuration contract."""
    _require_table(config, frozenset({"limits", "analysis"}), "config")
    limits = config["limits"]
    _require_table(limits, _LIMITS, "limits")
    for name, value in sorted(limits.items()):
        minimum = 1 if name in {"job_seconds", "workers"} else 0
        if type(value) is not int or value < minimum:
            raise ConfigError(f"limits.{name} must be an integer >= {minimum}")

    analysis = config["analysis"]
    _require_table(analysis, _ANALYSIS, "analysis")
    _validate_choices(analysis["allowed_formats"], frozenset({"PE64", "ELF64"}),
                      "analysis.allowed_formats")
    _validate_choices(analysis["allowed_arch"], frozenset({"x86_64"}),
                      "analysis.allowed_arch")
    if analysis["network"] is not False:
        raise ConfigError("analysis.network must be false")


def load_config(path: Path) -> dict:
    """Read a TOML file and return its validated values."""
    with path.open("rb") as source:
        config = tomllib.load(source)
    validate_config(config)
    return config


def config_sha256(config: dict) -> str:
    """Hash the validated effective configuration as canonical UTF-8 JSON."""
    validate_config(config)
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
