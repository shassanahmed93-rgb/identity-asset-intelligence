"""Streamlit dashboard over the IAI DuckDB file.

Run through the CLI (`iai up` or `iai dashboard`), which passes --db.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import duckdb
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from iai.checks import ALL_CHECKS, SEVERITY_ORDER  # noqa: E402
from iai.config import DEFAULT_DB_PATH  # noqa: E402

SEVERITY_COLORS = {"critical": "#d92d20", "high": "#f79009", "medium": "#eaaa08", "low": "#98a2b3"}


def db_path() -> Path:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    args, _ = parser.parse_known_args(sys.argv[1:])
    return args.db


def query(sql: str, params: list | None = None) -> pd.DataFrame:
    # Open per query: a long-lived handle would lock the file (on Windows) and
    # stop `iai build` from refreshing it while the dashboard is open.
    with duckdb.connect(str(DB), read_only=True) as con:
        return con.execute(sql, params or []).df()


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#98a2b3")
    text = "white" if severity == "critical" else "#101828"
    return (
        f"<span style='background:{color};color:{text};padding:2px 8px;border-radius:4px;"
        f"font-size:0.75rem;font-weight:600'>{severity.upper()}</span>"
    )


st.set_page_config(page_title="Identity & Asset Intelligence", layout="wide")
DB = db_path()
if not DB.exists():
    st.error(f"No database at {DB}. Run `iai build` first.")
    st.stop()

meta = query("SELECT max(run_at) AS run_at, max(as_of) AS as_of, max(mode) AS mode FROM run_metadata")
st.title("Identity & Asset Intelligence")
st.caption(
    f"Correlates the identity provider, GitHub and AWS. "
    f"Mode: **{meta['mode'][0]}** · as of **{meta['as_of'][0]:%Y-%m-%d}** · built {meta['run_at'][0]:%Y-%m-%d %H:%M} UTC"
)

findings = query("SELECT * FROM findings")
findings["rank"] = findings.severity.map(SEVERITY_ORDER)
findings = findings.sort_values(["rank", "check_id"]).drop(columns="rank")

# ------------------------------------------------------------------ headline
counts = query(
    """
    SELECT
        (SELECT count(*) FROM people) AS people,
        (SELECT count(*) FROM people WHERE is_employed) AS employed,
        (SELECT count(*) FROM accounts) AS accounts,
        (SELECT count(*) FROM accounts WHERE person_id IS NULL AND account_type <> 'service') AS unmatched,
        (SELECT count(*) FROM assets) AS assets
    """
).iloc[0]
cols = st.columns(6)
cols[0].metric("People", int(counts.people))
cols[0].caption(f"{int(counts.employed)} currently employed")
cols[1].metric("Accounts", int(counts.accounts))
cols[1].caption(f"{int(counts.unmatched)} match no person")
cols[2].metric("Cloud assets", int(counts.assets))
for col, sev in zip(cols[3:], ["critical", "high", "medium"]):
    col.metric(f"{sev.title()} findings", int((findings.severity == sev).sum()))

tab_findings, tab_checks, tab_person, tab_coverage, tab_model = st.tabs(
    ["Findings", "Checks", "Person 360", "Identity coverage", "Data model"]
)

# ------------------------------------------------------------------ findings
with tab_findings:
    left, right = st.columns(2)
    check_filter = left.multiselect(
        "Check", [f"{c.check_id} {c.name}" for c in ALL_CHECKS], placeholder="All checks"
    )
    severity_filter = right.multiselect("Severity", list(SEVERITY_ORDER), placeholder="All severities")
    view = findings
    if check_filter:
        view = view[view.check_id.isin([c.split(" ", 1)[0] for c in check_filter])]
    if severity_filter:
        view = view[view.severity.isin(severity_filter)]

    by_check = (
        findings.groupby(["check_name", "severity"]).size().unstack(fill_value=0)
        .reindex(columns=[s for s in SEVERITY_ORDER if s in findings.severity.unique()])
    )
    st.bar_chart(by_check, color=[SEVERITY_COLORS[s] for s in by_check.columns], horizontal=True, height=220)

    st.write(f"**{len(view)}** finding(s). Open one to see the evidence behind it.")
    for row in view.itertuples():
        with st.expander(f"{row.severity.upper()} · {row.check_id} · {row.summary}"):
            st.markdown(severity_badge(row.severity) + f"&nbsp; **{row.check_name}**", unsafe_allow_html=True)
            st.write(f"Subject: `{row.subject_type}` `{row.subject_id}`")
            st.json(json.loads(row.evidence))

    st.download_button(
        "Download findings (CSV)", view.to_csv(index=False), "iai_findings.csv", "text/csv"
    )

# ------------------------------------------------------------------ checks
with tab_checks:
    for check in ALL_CHECKS:
        n = int((findings.check_id == check.check_id).sum())
        st.subheader(f"{check.check_id} · {check.name} ({n})")
        st.write(f"**Question:** {check.question}")
        st.write(f"**Why it needs the join:** {check.why_join}")
        st.write("**Sources:** " + ", ".join(check.sources))
        with st.expander("SQL"):
            st.code(check.sql.strip(), language="sql")

# ------------------------------------------------------------------ person 360
with tab_person:
    people = query("SELECT person_id, full_name, department, title, employment_status FROM people ORDER BY full_name")
    label = st.selectbox(
        "Person",
        people.person_id,
        format_func=lambda pid: "{full_name} · {department} · {employment_status}".format(
            **people.set_index("person_id").loc[pid]
        ),
    )
    person = query("SELECT * FROM people WHERE person_id = ?", [label]).iloc[0]
    a, b, c = st.columns(3)
    a.write(f"**{person.full_name}**  \n{person.title}, {person.department}  \n{person.email}")
    b.write(
        f"Status: **{person.employment_status}**"
        + (f" (left {person.termination_date:%Y-%m-%d})" if pd.notna(person.termination_date) else "")
        + f"  \nAWS entitlement: **{person.entitled_aws_level}**"
    )
    c.write(f"Privileged access approved: **{'yes' if person.privileged_access_approved else 'no'}**")

    st.markdown("**Accounts**")
    st.dataframe(
        query(
            """SELECT platform, username, privilege_level, status, match_method, mfa_enabled,
                      last_active_at, entitlements
               FROM accounts WHERE person_id = ? ORDER BY platform""",
            [label],
        ),
        hide_index=True, width="stretch",
    )
    st.markdown("**Owned assets**")
    st.dataframe(
        query("SELECT service, resource_type, name, env, data_class, region FROM assets WHERE owner_person_id = ?", [label]),
        hide_index=True, width="stretch",
    )
    st.markdown("**Findings**")
    mine = findings[findings.person_id == label][["severity", "check_name", "summary"]]
    if mine.empty:
        st.success("No findings for this person.")
    else:
        st.dataframe(mine, hide_index=True, width="stretch")

# ------------------------------------------------------------------ coverage
with tab_coverage:
    st.write(
        "How many accounts on each platform could be tied to a person. Unmatched accounts are "
        "the blind spot: no check that depends on employment can see them."
    )
    st.dataframe(
        query(
            """SELECT platform,
                      count(*) AS accounts,
                      count(person_id) AS matched_to_person,
                      count(*) FILTER (account_type = 'service') AS service_accounts,
                      count(*) FILTER (person_id IS NULL AND account_type <> 'service') AS unmatched,
                      round(100.0 * count(person_id) / count(*), 1) AS match_rate_pct
               FROM accounts GROUP BY platform ORDER BY platform"""
        ),
        hide_index=True, width="stretch",
    )
    st.markdown("**How accounts were matched**")
    st.dataframe(
        query(
            """SELECT platform, COALESCE(match_method, '(unmatched)') AS match_method, count(*) AS accounts
               FROM accounts GROUP BY ALL ORDER BY platform, accounts DESC"""
        ),
        hide_index=True, width="stretch",
    )
    st.markdown("**Unmatched accounts**")
    st.dataframe(
        query(
            """SELECT platform, username, account_type, privilege_level, entitlements, owner_email
               FROM accounts WHERE person_id IS NULL ORDER BY privilege_rank DESC, platform"""
        ),
        hide_index=True, width="stretch",
    )

# ------------------------------------------------------------------ data model
with tab_model:
    st.write(
        "Three normalized tables. `accounts.person_id` and `assets.owner_person_id` point at "
        "`people.person_id`; every check is a join across them."
    )
    for table in ["people", "accounts", "assets", "findings"]:
        with st.expander(table, expanded=table == "accounts"):
            st.dataframe(query(f"DESCRIBE {table}")[["column_name", "column_type"]], hide_index=True)
            st.dataframe(query(f"SELECT * FROM {table} LIMIT 5"), hide_index=True, width="stretch")
