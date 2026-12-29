import sqlite3

from sluicegate.ingest import InputFileError, InvalidTimezoneError, RotatedFileError
from sluicegate.lock import LockHeldError

EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_BAD_INPUT = 2
EXIT_INTERRUPTED = 130


def exit_code_for_error(exc: BaseException) -> int:
    if isinstance(exc, KeyboardInterrupt):
        return EXIT_INTERRUPTED
    if isinstance(exc, (InputFileError, RotatedFileError, InvalidTimezoneError)):
        return EXIT_BAD_INPUT
    if isinstance(exc, (LockHeldError, sqlite3.Error, OSError)):
        return EXIT_RUNTIME_ERROR
    return EXIT_RUNTIME_ERROR
