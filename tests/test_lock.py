"""Run lock, the part of I11 that needs no CLI (exit code 1 comes with the CLI)."""

import subprocess
import sys
from pathlib import Path

import pytest

from sluicegate.lock import LockHeldError, acquire_lock

HOLD_LOCK = """
import sys
from pathlib import Path
from sluicegate.lock import acquire_lock
with acquire_lock(Path(sys.argv[1])):
    print("held", flush=True)
    sys.stdin.read()
"""


def test_i11_second_process_is_refused_until_the_first_dies(tmp_path: Path) -> None:
    db_path = tmp_path / "sluicegate.db"
    with subprocess.Popen(
        [sys.executable, "-c", HOLD_LOCK, str(db_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as first_run:
        try:
            assert first_run.stdout is not None
            assert first_run.stdout.readline() == "held\n"
            with (
                pytest.raises(LockHeldError, match="another run in progress"),
                acquire_lock(db_path),
            ):
                pass
        finally:
            first_run.kill()  # SIGKILL: no Python cleanup runs in that process

    with acquire_lock(db_path) as lock_path:
        assert lock_path.exists()


def test_lock_is_released_when_the_run_fails(tmp_path: Path) -> None:
    db_path = tmp_path / "sluicegate.db"
    with pytest.raises(ValueError, match="boom"), acquire_lock(db_path):
        raise ValueError("boom")
    with acquire_lock(db_path):
        pass
