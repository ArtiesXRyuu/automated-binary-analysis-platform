"""Keep missing dependency errors inside the CLI exit-code contract."""

import sys


def main():
    try:
        from .cli import main as run
    except ImportError:
        print("binarylab: ENVIRONMENT_UNAVAILABLE", file=sys.stderr)
        return 4
    return run()
