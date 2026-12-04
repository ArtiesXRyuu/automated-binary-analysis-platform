"""Resolve the repository assets or their installed wheel equivalents."""

import sys
from pathlib import Path

_SOURCE = Path(__file__).resolve().parents[2]


def data_file(*parts: str) -> Path:
    source = _SOURCE.joinpath(*parts)
    if (_SOURCE / "pyproject.toml").is_file() and source.is_file():
        return source
    return Path(sys.prefix).joinpath("share", "binarylab", *parts)
