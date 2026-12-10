"""Confine diagnostic inputs and outputs to the checkout and approved test storage."""
from pathlib import Path
import os

CHECKOUT = Path(__file__).resolve().parents[3]
ROOTS = (CHECKOUT, Path("/Volumes/Lacie/AI-Scratch/codex"),
         Path("/Volumes/Lacie/NickDiagnosticArchives-20261207"), Path("/private/tmp"), Path("/tmp").resolve())
try:
    managed_temporary = os.confstr("CS_DARWIN_USER_TEMP_DIR")
    if managed_temporary:
        ROOTS += (Path(managed_temporary).resolve(),)
except (ValueError, OSError):
    pass


def permitted_path(value, must_exist=True):
    path = Path(value).expanduser().resolve(strict=must_exist)
    if not any(path != root and path.is_relative_to(root) for root in ROOTS):
        raise ValueError("Diagnostic path is outside the checkout and approved test storage")
    return path


def json_input(value):
    path = permitted_path(value)
    if path.suffix != ".json" or not path.is_file():
        raise ValueError("Expected a JSON evidence file")
    return path
