#!/usr/bin/env python3
"""Check the committed dependency resolution and optionally an explicit local environment."""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, help="interpreter in the environment to check")
    args = parser.parse_args()
    uv = shutil.which("uv")
    if not uv:
        print("toolchain: uv must be available on PATH", file=sys.stderr)
        return 2

    try:
        subprocess.run([uv, "lock", "--offline", "--check", "--no-python-downloads"],
                       cwd=ROOT, check=True)
        if args.python:
            python = args.python.absolute()
            environment = python.parent.parent
            if not python.is_file() or not (environment / "pyvenv.cfg").is_file():
                raise ValueError("--python must point to a virtual environment interpreter")
            subprocess.run(
                [uv, "sync", "--check", "--locked", "--offline", "--all-groups", "--all-extras",
                 "--no-install-project", "--no-python-downloads", "--python", str(python)],
                cwd=ROOT, env={**os.environ, "UV_PROJECT_ENVIRONMENT": str(environment)}, check=True,
            )
            subprocess.run([uv, "pip", "check", "--python", str(python)], cwd=ROOT, check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"toolchain: {error}", file=sys.stderr)
        return 2
    print("Dependency checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
