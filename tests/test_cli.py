"""CLI cases I11-I13: exit codes, messages and what a failed run leaves behind."""

import sqlite3
from pathlib import Path

import pytest

from sluicegate.cli import main
from sluicegate.lock import acquire_lock

SAMPLE = Path(__file__).parents[1] / "sample" / "OpenSSH_2k.log"


def run(log: Path, db_path: Path, *extra: str) -> int:
    return main(
        ["run", "--input", str(log), "--year", "2026", "--db", str(db_path), *extra]
    )


def count_events(db_path: Path) -> int:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT count(*) FROM events").fetchone()[0]
    finally:
        conn.close()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "sluicegate.db"


def test_second_run_reports_nothing_new(
    db_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(SAMPLE, db_path) == 0
    assert "inserted 2000, already present 0" in capsys.readouterr().out
    assert run(SAMPLE, db_path) == 0
    assert "inserted 0, already present 2000" in capsys.readouterr().out


def test_rotated_copy_exits_2(tmp_path: Path, db_path: Path) -> None:
    copy = tmp_path / "OpenSSH_2k.log.1"
    copy.write_bytes(SAMPLE.read_bytes())
    run(SAMPLE, db_path)
    assert run(copy, db_path) == 2
    assert count_events(db_path) == 2000


def test_i11_lock_held_exits_1_and_leaves_db_untouched(
    db_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with acquire_lock(db_path):
        assert run(SAMPLE, db_path) == 1
    assert "another run in progress" in caplog.text
    assert not db_path.exists()


def test_i12_missing_file_exits_2(tmp_path: Path, db_path: Path) -> None:
    assert run(tmp_path / "nope.log", db_path) == 2


def test_i12_directory_exits_2(tmp_path: Path, db_path: Path) -> None:
    assert run(tmp_path, db_path) == 2


def test_i12_empty_file_exits_0_with_a_warning(
    tmp_path: Path, db_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    empty = tmp_path / "auth.log"
    empty.touch()
    assert run(empty, db_path) == 0
    assert "no log lines" in caplog.text
    assert count_events(db_path) == 0


@pytest.mark.parametrize(("bad", "expected"), [(2, 0), (3, 1)], ids=["half", "over"])
def test_i13_mostly_unparseable_file_keeps_rows(
    tmp_path: Path, db_path: Path, bad: int, expected: int
) -> None:
    good = "Dec 10 09:33:00 LabSZ sshd[24680]: Connection closed by 119.137.62.142"
    nginx = '1.2.3.4 - - [10/Dec/2026:09:33:00 +0000] "GET / HTTP/1.1" 200 1'
    log = tmp_path / "access.log"
    # The empty lines must not dilute the ratio.
    log.write_text("\n".join([good] * 2 + [nginx] * bad + [""] * 5))
    assert run(log, db_path) == expected
    assert count_events(db_path) == 2 + bad


@pytest.mark.parametrize("tz", ["Nope/City", "../etc"])
def test_bad_timezone_exits_2(db_path: Path, tz: str) -> None:
    with pytest.raises(SystemExit) as exit_info:
        run(SAMPLE, db_path, "--tz", tz)
    assert exit_info.value.code == 2


# Proposed, not in the I1-I16 list: the exit code depends on which file failed.


def test_unusable_lock_file_exits_1(db_path: Path) -> None:
    (db_path.parent / "sluicegate.lock").mkdir(parents=True)
    assert run(SAMPLE, db_path) == 1


def test_input_path_through_a_file_exits_2(tmp_path: Path, db_path: Path) -> None:
    (tmp_path / "file.txt").touch()
    assert run(tmp_path / "file.txt" / "auth.log", db_path) == 2
