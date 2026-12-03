"""Subtraction-based boundaries for metadata addresses and file spans."""

UINT64_MAX = (1 << 64) - 1


def fits(offset: int, length: int, size: int) -> bool:
    return (
        type(offset) is int and type(length) is int and type(size) is int
        and 0 <= offset <= size <= UINT64_MAX and 0 <= length <= size - offset
    )


def address(space: str, value: int) -> dict:
    return {"space": space, "value": hex(value)}


def span(space: str, start: int, size: int) -> dict | None:
    return {"start": address(space, start), "size_bytes": size} if size else None
