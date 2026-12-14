"""GitHub organization collector (REST API, read-only).

Needs a token that can read org membership (read:org). The 2FA filter
only returns results when the token belongs to an org owner.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import requests

API = "https://api.github.com"


def parse_github_org(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten an org snapshot into one staging row per login."""
    org = snapshot["org"]
    listed = snapshot.get("two_factor_disabled")
    no_2fa = None if listed is None else {login.lower() for login in listed}
    rows: dict[str, dict[str, Any]] = {}

    def add(members: list[dict[str, Any]], role: str) -> None:
        for member in members:
            login = member["login"].lower()
            # A login listed as admin wins over a duplicate member listing.
            if login in rows and rows[login]["org_role"] == "admin":
                continue
            rows[login] = {
                "org": org,
                "login": login,
                "github_id": member.get("id"),
                "org_role": role,
                "two_factor_disabled": None if no_2fa is None else login in no_2fa,
            }

    add(snapshot.get("admins", []), "admin")
    add(snapshot.get("members", []), "member")
    add(snapshot.get("outside_collaborators", []), "outside_collaborator")
    return list(rows.values())


def _paginate(http: requests.Session, url: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    next_url: str | None = url
    next_params: dict[str, Any] | None = {**params, "per_page": 100}
    while next_url:
        resp = http.get(next_url, params=next_params, timeout=30)
        resp.raise_for_status()
        items.extend(resp.json())
        next_url = resp.links.get("next", {}).get("url")
        next_params = None  # the "next" link already carries the query string
    return items


def fetch_github_org(org: str, token: str, session: requests.Session | None = None) -> dict[str, Any]:
    http = session or requests.Session()
    http.headers.update(
        {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    )
    members_url = f"{API}/orgs/{org}/members"
    try:
        no_2fa: list[str] | None = [
            m["login"] for m in _paginate(http, members_url, {"filter": "2fa_disabled"})
        ]
    except requests.HTTPError:
        no_2fa = None  # token is not an org owner: 2FA status is unknown, not "enabled"
    return {
        "org": org,
        "admins": _paginate(http, members_url, {"role": "admin"}),
        "members": _paginate(http, members_url, {"role": "member"}),
        "two_factor_disabled": no_2fa,
        "outside_collaborators": _paginate(http, f"{API}/orgs/{org}/outside_collaborators", {}),
    }


def collect_github_members(mode: str, sample_dir: Path, settings=None) -> list[dict[str, Any]]:
    if mode == "demo":
        snapshot = json.loads((sample_dir / "github_org.json").read_text(encoding="utf-8"))
    else:
        snapshot = fetch_github_org(settings.github_org, settings.github_token)
    return parse_github_org(snapshot)
