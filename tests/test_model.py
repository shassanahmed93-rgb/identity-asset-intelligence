"""The normalized model: identity resolution across platforms."""

from __future__ import annotations

AWS = "aws:111122223333:"


def _account(con, account_id):
    cols = [c[0] for c in con.execute("DESCRIBE accounts").fetchall()]
    row = con.execute("SELECT * FROM accounts WHERE account_id = ?", [account_id]).fetchone()
    return dict(zip(cols, row))


def test_table_sizes(demo_con):
    counts = {
        t: demo_con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        for t in ("people", "accounts", "assets")
    }
    # 20 IdP users + 19 GitHub logins + 17 IAM users
    assert counts == {"people": 20, "accounts": 56, "assets": 14}


def test_github_accounts_resolve_through_idp_link(demo_con):
    account = _account(demo_con, "github:priya-n")
    assert account["person_id"] == "E1003"
    assert account["match_method"] == "idp_github_link"


def test_aws_accounts_resolve_by_tag_then_username(demo_con):
    assert _account(demo_con, AWS + "priya.natarajan")["match_method"] == "tag_email"
    lucas = _account(demo_con, AWS + "lucas.moreau")  # has no email tag
    assert lucas["person_id"] == "E1019"
    assert lucas["match_method"] == "username_convention"


def test_aws_privilege_comes_from_group_policies(demo_con):
    assert _account(demo_con, AWS + "marcus.bell")["privilege_level"] == "admin"
    assert _account(demo_con, AWS + "sofia.lindqvist")["privilege_level"] == "write"
    assert _account(demo_con, AWS + "ci-deployer")["privilege_level"] == "write"  # direct policy


def test_service_and_unknown_accounts_are_kept_apart(demo_con):
    ci = _account(demo_con, AWS + "ci-deployer")
    assert ci["account_type"] == "service" and ci["person_id"] is None
    assert ci["owner_email"] == "daniel.reyes@kestrel.example"
    assert _account(demo_con, AWS + "temp-admin")["account_type"] == "unknown"
    assert _account(demo_con, "github:vendor-acme-dev")["account_type"] == "unknown"


def test_unmatched_accounts(demo_con):
    rows = demo_con.execute(
        "SELECT account_id FROM accounts WHERE person_id IS NULL AND account_type <> 'service'"
    ).fetchall()
    assert {r[0] for r in rows} == {
        "github:deploy-bot-legacy",
        "github:ghost-octo-99",
        "github:vendor-acme-dev",
        AWS + "temp-admin",
    }


def test_people_are_employed_when_active_or_on_leave(demo_con):
    rows = dict(demo_con.execute("SELECT employment_status, bool_and(is_employed) FROM people GROUP BY 1").fetchall())
    assert rows == {"active": True, "on_leave": True, "terminated": False}
