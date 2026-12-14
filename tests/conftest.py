from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from iai import db
from iai.config import SAMPLE_DIR
from iai.pipeline import run_pipeline

AS_OF = date(2026, 12, 14)


@pytest.fixture
def demo_con():
    """In-memory database built from the shipped sample data."""
    con = db.connect(":memory:")
    run_pipeline(con, mode="demo", as_of=AS_OF)
    yield con
    con.close()


@pytest.fixture
def sample_copy(tmp_path: Path) -> Path:
    """A writable copy of the sample data, for tests that change one record."""
    target = tmp_path / "sample"
    shutil.copytree(SAMPLE_DIR, target)
    return target


def build_from(sample_dir: Path):
    con = db.connect(":memory:")
    run_pipeline(con, mode="demo", sample_dir=sample_dir, as_of=AS_OF)
    return con


def edit_json(path: Path, mutate) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    mutate(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def findings(con, check_id: str) -> dict[str, tuple[str, dict]]:
    """subject_id -> (severity, evidence) for one check."""
    rows = con.execute(
        "SELECT subject_id, severity, evidence FROM findings WHERE check_id = ?", [check_id]
    ).fetchall()
    return {subject: (severity, json.loads(evidence)) for subject, severity, evidence in rows}
