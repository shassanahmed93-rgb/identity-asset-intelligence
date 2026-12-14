"""Collector parsing, plus the live HTTP paths against a fake session."""

from __future__ import annotations

import pytest
import requests

from iai.collectors.auth0 import fetch_auth0_users, parse_idp_users
from iai.collectors.aws import parse_arn, parse_iam_snapshot
from iai.collectors.github import fetch_github_org, parse_github_org


class FakeResponse:
    def __init__(self, payload, links=None, status=200):
        self._payload = payload
        self.links = links or {}
        self.status_code = status

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")


class FakeSession:
    """Answers GET/POST from a function of (url, params)."""

    def __init__(self, router):
        self.router = router
        self.headers = {}
        self.calls = []

    def get(self, url, params=None, **_):
        self.calls.append((url, params))
        return self.router(url, params)

    def post(self, url, json=None, **_):
        self.calls.append((url, json))
        return self.router(url, json)


# ---------------------------------------------------------------- GitHub


def test_github_admin_listing_wins_over_member_listing():
    rows = parse_github_org(
        {
            "org": "o",
            "admins": [{"login": "Alice", "id": 1}],
            "members": [{"login": "alice", "id": 1}, {"login": "bob", "id": 2}],
            "two_factor_disabled": ["BOB"],
        }
    )
    by_login = {r["login"]: r for r in rows}
    assert by_login["alice"]["org_role"] == "admin"
    assert by_login["bob"]["two_factor_disabled"] is True
    assert by_login["alice"]["two_factor_disabled"] is False


def test_github_2fa_unknown_when_not_reported():
    rows = parse_github_org({"org": "o", "admins": [], "members": [{"login": "a", "id": 1}], "two_factor_disabled": None})
    assert rows[0]["two_factor_disabled"] is None


def test_github_live_fetch_follows_pagination_and_tolerates_2fa_denial():
    page2 = "https://api.github.com/orgs/o/members?role=member&page=2"

    def router(url, params):
        if url == page2:
            return FakeResponse([{"login": "m2", "id": 3}])
        if params and params.get("filter") == "2fa_disabled":
            return FakeResponse({"message": "forbidden"}, status=403)
        if params and params.get("role") == "admin":
            return FakeResponse([{"login": "a1", "id": 1}])
        if params and params.get("role") == "member":
            return FakeResponse([{"login": "m1", "id": 2}], links={"next": {"url": page2}})
        return FakeResponse([])  # outside collaborators

    snapshot = fetch_github_org("o", "token", session=FakeSession(router))
    assert [m["login"] for m in snapshot["members"]] == ["m1", "m2"]
    assert snapshot["two_factor_disabled"] is None


# ---------------------------------------------------------------- Auth0


def test_auth0_parse_normalizes_case_and_defaults():
    [row] = parse_idp_users([{"user_id": "auth0|1", "email": " Ann@X.Example ", "app_metadata": {"github_username": "AnnGH"}}])
    assert row["email"] == "ann@x.example"
    assert row["github_username"] == "anngh"
    assert row["employment_status"] == "unknown"
    assert row["aws_role"] == "None"
    assert row["blocked"] is False


def test_auth0_live_fetch_pages_until_total():
    def router(url, body):
        if url.endswith("/oauth/token"):
            return FakeResponse({"access_token": "t"})
        page = body["page"]
        users = [{"user_id": f"u{page}-{i}"} for i in range(100 if page == 0 else 5)]
        return FakeResponse({"users": users, "total": 105})

    session = FakeSession(router)
    users = fetch_auth0_users("tenant.example", "id", "secret", session=session)
    assert len(users) == 105
    assert sum(1 for url, _ in session.calls if url.endswith("/users")) == 2


# ---------------------------------------------------------------- AWS


@pytest.mark.parametrize(
    ("arn", "service", "rtype", "rid", "region"),
    [
        ("arn:aws:s3:::my-bucket", "s3", "bucket", "my-bucket", None),
        ("arn:aws:ec2:us-east-1:1:instance/i-1", "ec2", "instance", "i-1", "us-east-1"),
        ("arn:aws:rds:eu-west-1:1:db:main", "rds", "db", "main", "eu-west-1"),
        ("arn:aws:lambda:us-east-1:1:function:fn", "lambda", "function", "fn", "us-east-1"),
    ],
)
def test_parse_arn(arn, service, rtype, rid, region):
    parts = parse_arn(arn)
    assert (parts["service"], parts["resource_type"], parts["resource_id"], parts["region"]) == (service, rtype, rid, region)


def test_iam_effective_policies_include_groups_and_skip_inactive_keys():
    [row] = parse_iam_snapshot(
        {
            "account_id": "1",
            "group_policies": {"devs": ["arn:aws:iam::aws:policy/PowerUserAccess"]},
            "users": [
                {
                    "UserName": "u", "UserId": "id", "Arn": "arn", "Groups": ["devs"],
                    "AttachedPolicies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
                    "Tags": [{"Key": "Email", "Value": "U@X.example"}],
                    "AccessKeys": [
                        {"Status": "Inactive", "LastUsedDate": "2026-12-01T00:00:00Z"},
                        {"Status": "Active", "LastUsedDate": "2026-11-01T00:00:00Z"},
                    ],
                }
            ],
        }
    )
    assert row["policies"] == ["PowerUserAccess", "ReadOnlyAccess"]
    assert row["tag_email"] == "u@x.example"
    assert row["active_access_keys"] == 1
    assert row["access_key_last_used"] == "2026-11-01T00:00:00Z"
    assert row["mfa_enabled"] is False
