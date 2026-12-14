"""collect -> stage -> normalize -> check, in one call."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

import duckdb

from iai import db
from iai.checks import ALL_CHECKS, Check
from iai.collectors import (
    collect_aws_iam_users,
    collect_aws_resources,
    collect_github_members,
    collect_idp_users,
)
from iai.config import SAMPLE_DIR, LiveSettings

SOURCES = (
    ("idp", "stg_idp_users", collect_idp_users),
    ("github", "stg_github_members", collect_github_members),
    ("aws_iam", "stg_aws_iam_users", collect_aws_iam_users),
    ("aws_resources", "stg_aws_resources", collect_aws_resources),
)

# The sample snapshot was taken on this date; demo runs use it so results never drift.
DEMO_AS_OF = date(2026, 12, 14)


@dataclass
class RunResult:
    as_of: date
    mode: str
    rows_loaded: dict[str, int] = field(default_factory=dict)
    findings_by_check: dict[str, int] = field(default_factory=dict)

    @property
    def total_findings(self) -> int:
        return sum(self.findings_by_check.values())


def run_check(con: duckdb.DuckDBPyConnection, check: Check, as_of: date) -> list[tuple]:
    params = {"as_of": as_of} if "$as_of" in check.sql else {}
    return con.execute(check.sql, params).fetchall()


def run_checks(con: duckdb.DuckDBPyConnection, as_of: date) -> dict[str, int]:
    detected_at = datetime.now(timezone.utc).replace(tzinfo=None)
    counts: dict[str, int] = {}
    con.execute("DELETE FROM findings")
    for check in ALL_CHECKS:
        rows = run_check(con, check, as_of)
        for severity, subject_type, subject_id, person_id, summary, evidence in rows:
            finding_id = hashlib.sha1(f"{check.check_id}|{subject_id}".encode()).hexdigest()[:12]
            con.execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [finding_id, check.check_id, check.name, severity, subject_type,
                 subject_id, person_id, summary, evidence, detected_at],
            )
        counts[check.check_id] = len(rows)
    return counts


def run_pipeline(
    con: duckdb.DuckDBPyConnection,
    mode: str = "demo",
    sample_dir: Path = SAMPLE_DIR,
    as_of: date | None = None,
) -> RunResult:
    if mode not in ("demo", "live"):
        raise ValueError("mode must be 'demo' or 'live'")
    settings = LiveSettings.from_env() if mode == "live" else None
    if settings and settings.missing():
        raise SystemExit("Live mode needs these environment variables: " + ", ".join(settings.missing()))

    as_of = as_of or (DEMO_AS_OF if mode == "demo" else date.today())
    result = RunResult(as_of=as_of, mode=mode)
    run_at = datetime.now(timezone.utc).replace(tzinfo=None)

    db.create_staging(con)
    for source, table, collect in SOURCES:
        rows = collect(mode, sample_dir, settings)
        result.rows_loaded[source] = db.load_staging(con, table, rows)
        con.execute(
            "INSERT INTO run_metadata VALUES (?, ?, ?, ?, ?)",
            [run_at, as_of, mode, source, result.rows_loaded[source]],
        )
    db.build_model(con)
    result.findings_by_check = run_checks(con, as_of)
    return result
