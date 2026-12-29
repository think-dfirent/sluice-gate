import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


class LockHeldError(RuntimeError):
    """Raised when another SluiceGate run already holds the sluicegate.lock."""


@contextmanager
def acquire_lock(db_path: Path) -> Iterator[Path]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = db_path.parent / "sluicegate.lock"

    fh = lock_path.open("a", encoding="utf-8")
    locked = False
    try:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError as exc:
            raise LockHeldError("another run in progress") from exc
        yield lock_path
    finally:
        if locked:
            fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()
