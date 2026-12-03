"""Isolated LIEF worker for static dependency observations."""

import hashlib
import hmac
import json
import resource
import sys
from importlib.metadata import PackageNotFoundError, version
from itertools import count, islice

LIEF_VERSION = "0.17.6"
MAX_RECORDS = 2048
MAX_NAME_BYTES = 256
ELF_FORMAT, PE_FORMAT = 1, 2
ELF_BINDINGS = {"GLOBAL", "WEAK", "GNU_UNIQUE", "UNIQUE"}
ELF_VISIBILITY = {"DEFAULT", "PROTECTED"}
ELF_TYPES = {"NOTYPE", "OBJECT", "FUNC", "TLS", "GNU_IFUNC", "IFUNC"}


def safe_name(value):
    """Return ASCII display text and its acquisition status."""
    if isinstance(value, bytes):
        if len(value) > MAX_NAME_BYTES:
            return [None, "overlong"]
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return [None, "invalid_encoding"]
    if value is None or value == "":
        return [None, "missing"]
    if not isinstance(value, str):
        raise TypeError
    if len(value) > MAX_NAME_BYTES:
        return [None, "overlong"]
    try:
        if len(value.encode("utf-8")) > MAX_NAME_BYTES:
            return [None, "overlong"]
    except UnicodeEncodeError:
        return [None, "invalid_encoding"]
    display = value.encode("unicode_escape").decode("ascii")
    return [display, "escaped" if display != value else "named"]


def _name(obj, attribute="name"):
    try:
        return safe_name(getattr(obj, attribute))
    except UnicodeError:
        return [None, "unavailable"]


def _row(kind, *, library=None, symbol=None, ordinal=None, version_name=None, traits=None, forward=None,
         source_index=None):
    return {
        "kind": kind,
        "library": library,
        "symbol": symbol,
        "ordinal": ordinal,
        "source_index": source_index,
        "version": version_name,
        "elf_symbol": traits,
        "forward": forward,
    }


def _elf_rows(binary, tags):
    for entry in binary.dynamic_entries:
        yield _row("library", library=_name(entry)) if entry.tag == tags.NEEDED else None
    for index, symbol in enumerate(binary.dynamic_symbols):
        binding, visibility, kind = symbol.binding.name, symbol.visibility.name, symbol.type.name
        if (index == 0 or binding not in ELF_BINDINGS or visibility not in ELF_VISIBILITY
                or kind not in ELF_TYPES):
            yield None
            continue
        ver = symbol.symbol_version if symbol.has_version else None
        version_name = _name(ver.symbol_version_auxiliary) if ver and ver.has_auxiliary_version else None
        yield _row(
            "import" if symbol.shndx == 0 else "export",
            symbol=_name(symbol), version_name=version_name, source_index=index,
            traits={"binding": binding, "visibility": visibility, "type": kind,
                    "section_index": symbol.shndx, "version_index": ver.value if ver else None},
        )


def _pe_rows(binary):
    imports = count()
    for library in binary.imports:
        name = _name(library)
        yield _row("library", library=name)
        for entry in library.entries:
            yield _row("import", library=name,
                       symbol=None if entry.is_ordinal else _name(entry),
                       ordinal=entry.ordinal if entry.is_ordinal else None, source_index=next(imports))
    exports = binary.get_export()
    if exports is not None:
        for entry in exports.entries:
            forward = None
            if entry.is_forwarded:
                target = entry.forward_information
                forward = {"library": _name(target, "library"), "symbol": _name(target, "function")}
            symbol = _name(entry)
            yield _row("export", symbol=None if symbol[1] == "missing" else symbol,
                       ordinal=entry.ordinal, forward=forward)


def _observe(data, fmt, limit):
    import lief

    lief.logging.disable()
    elf_symbol_count = None
    if fmt == ELF_FORMAT:
        config = lief.ELF.ParserConfig()
        for name in ("parse_notes", "parse_overlay", "parse_relocations", "parse_symtab_symbols"):
            setattr(config, name, False)
        config.parse_dyn_symbols = config.parse_symbol_versions = True
        binary = lief.ELF.parse(data, config)
        if binary is None:
            raise ValueError
        elf_symbol_count = len(binary.dynamic_symbols)
        rows = _elf_rows(binary, lief.ELF.DynamicEntry.TAG)
    else:
        config = lief.PE.ParserConfig()
        for name in ("parse_arm64x_binary", "parse_exceptions", "parse_reloc", "parse_rsrc", "parse_signature"):
            setattr(config, name, False)
        config.parse_imports = config.parse_exports = True
        binary = lief.PE.parse(data, config)
        if binary is None:
            raise ValueError
        rows = _pe_rows(binary)
    bounded = list(islice(rows, limit + 1))
    return {"examined": min(len(bounded), limit), "limited": len(bounded) > limit,
            "elf_symbol_count": elf_symbol_count,
            "rows": [row for row in bounded[:limit] if row is not None]}


def _limit(kind, ceiling):
    _, hard = resource.getrlimit(kind)
    cap = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (cap, cap))


def main():
    try:
        size, fmt, records, seconds = map(int, sys.argv[1:5])
        digest = sys.argv[5]
        if not (0 < size <= 32 * 1024 * 1024 and fmt in {ELF_FORMAT, PE_FORMAT}
                and 0 < records <= MAX_RECORDS and 0 < seconds <= 30):
            return 2
    except (ValueError, IndexError):
        return 2
    try:
        _limit(resource.RLIMIT_AS, 512 * 1024 * 1024)
        _limit(resource.RLIMIT_CPU, seconds)
        _limit(resource.RLIMIT_CORE, 0)
        _limit(resource.RLIMIT_FSIZE, 0)
    except (OSError, ValueError, AttributeError):
        return 5
    try:
        if version("lief") != LIEF_VERSION:
            return 3
        data = sys.stdin.buffer.read(size + 1)
        if len(data) != size or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            return 4
        print(json.dumps(_observe(data, fmt, records), separators=(",", ":")))
    except PackageNotFoundError:
        return 3
    except (OSError, ValueError, ImportError, RuntimeError, AttributeError, TypeError, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
