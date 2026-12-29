import sqlite3
from zoneinfo import ZoneInfoNotFoundError

from sluicegate.ingest import RotatedFileError
from sluicegate.lock import LockHeldError

EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_BAD_INPUT = 2
EXIT_INTERRUPTED = 130

_INPUT_ERRORS = (
    FileNotFoundError,
    IsADirectoryError,
    PermissionError,
    RotatedFileError,
    ZoneInfoNotFoundError,
)


def exit_code_for_error(exc: BaseException) -> int:
    if isinstance(exc, KeyboardInterrupt):
        return EXIT_INTERRUPTED
    if  isinstance(exc, _INPUT_ERRORS):
        return EXIT_BAD_INPUT
    if isinstance(exc, (LockHeldError, sqlite3.Error, OSError)):
        return EXIT_RUNTIME_ERROR
    return EXIT_RUNTIME_ERROR