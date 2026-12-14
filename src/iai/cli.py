"""Command line entry point.

    iai up        build the database from demo data and open the dashboard
    iai build     build the database only (--mode live to use real APIs)
    iai findings  print findings to the terminal
    iai dashboard open the dashboard on an existing database
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import date
from pathlib import Path

from iai import db
from iai.checks import ALL_CHECKS, SEVERITY_ORDER
from iai.config import DEFAULT_DB_PATH, PROJECT_ROOT
from iai.pipeline import run_pipeline

DASHBOARD = PROJECT_ROOT / "app" / "dashboard.py"


def _build(mode: str, db_path: Path, as_of: date | None) -> None:
    con = db.connect(db_path)
    try:
        result = run_pipeline(con, mode=mode, as_of=as_of)
    finally:
        con.close()
    loaded = ", ".join(f"{k}={v}" for k, v in result.rows_loaded.items())
    print(f"Built {db_path} ({result.mode} mode, as of {result.as_of})")
    print(f"  rows loaded: {loaded}")
    names = {c.check_id: c.name for c in ALL_CHECKS}
    for check_id, count in result.findings_by_check.items():
        print(f"  {check_id} {names[check_id]:<26} {count} finding(s)")
    print(f"  total: {result.total_findings}", flush=True)


def _findings(db_path: Path) -> None:
    con = db.connect(db_path)
    rows = con.execute(
        "SELECT severity, check_id, summary FROM findings"
    ).fetchall()
    con.close()
    for severity, check_id, summary in sorted(rows, key=lambda r: (SEVERITY_ORDER[r[0]], r[1])):
        print(f"[{severity.upper():<8}] {check_id}  {summary}")


def _dashboard(db_path: Path, port: int, host: str) -> None:
    cmd = [
        sys.executable, "-m", "streamlit", "run", str(DASHBOARD),
        "--server.port", str(port), "--server.address", host, "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
        "--", "--db", str(db_path),
    ]
    print(f"Dashboard: http://localhost:{port}", flush=True)
    subprocess.run(cmd, check=False)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="iai", description="Identity & Asset Intelligence")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="DuckDB file")
    sub = parser.add_subparsers(dest="command", required=True)

    up = sub.add_parser("up", help="build from demo data and open the dashboard")
    up.add_argument("--port", type=int, default=8501)
    up.add_argument("--host", default="localhost", help="0.0.0.0 inside a container")

    build = sub.add_parser("build", help="collect, normalize and run checks")
    build.add_argument("--mode", choices=["demo", "live"], default="demo")
    build.add_argument("--as-of", type=date.fromisoformat, default=None)

    sub.add_parser("findings", help="print findings")

    dash = sub.add_parser("dashboard", help="open the dashboard")
    dash.add_argument("--port", type=int, default=8501)
    dash.add_argument("--host", default="localhost", help="0.0.0.0 inside a container")

    args = parser.parse_args(argv)
    if args.command == "up":
        _build("demo", args.db, None)
        _dashboard(args.db, args.port, args.host)
    elif args.command == "build":
        _build(args.mode, args.db, args.as_of)
    elif args.command == "findings":
        _findings(args.db)
    elif args.command == "dashboard":
        _dashboard(args.db, args.port, args.host)


if __name__ == "__main__":
    main()
