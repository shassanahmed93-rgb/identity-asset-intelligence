"""Identity provider collector (Auth0 Management API).

The identity provider is the system of record for *people*: employment
status, department, and the access each person is entitled to are kept in
each user's app_metadata. In a real company HR would feed this; in an
Auth0 developer tenant you set app_metadata yourself.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import requests

PAGE_SIZE = 100


def parse_idp_users(users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten Auth0 user objects into staging rows."""
    rows = []
    for user in users:
        meta = user.get("app_metadata") or {}
        rows.append(
            {
                "user_id": user["user_id"],
                "email": (user.get("email") or "").strip().lower() or None,
                "name": user.get("name"),
                "blocked": bool(user.get("blocked", False)),
                "created_at": user.get("created_at"),
                "last_login": user.get("last_login"),
                "employee_id": meta.get("employee_id"),
                "department": meta.get("department"),
                "title": meta.get("title"),
                "manager_email": (meta.get("manager_email") or "").lower() or None,
                "employment_status": (meta.get("employment_status") or "unknown").lower(),
                "termination_date": meta.get("termination_date"),
                "github_username": (meta.get("github_username") or "").lower() or None,
                "aws_role": meta.get("aws_role") or "None",
                "privileged_access_approved": bool(meta.get("privileged_access_approved", False)),
            }
        )
    return rows


def fetch_auth0_users(
    domain: str,
    client_id: str,
    client_secret: str,
    session: requests.Session | None = None,
) -> list[dict[str, Any]]:
    """Read every user from the Auth0 Management API (read:users scope)."""
    http = session or requests.Session()
    token_resp = http.post(
        f"https://{domain}/oauth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "audience": f"https://{domain}/api/v2/",
        },
        timeout=30,
    )
    token_resp.raise_for_status()
    headers = {"Authorization": f"Bearer {token_resp.json()['access_token']}"}

    users: list[dict[str, Any]] = []
    page = 0
    while True:
        resp = http.get(
            f"https://{domain}/api/v2/users",
            headers=headers,
            params={"page": page, "per_page": PAGE_SIZE, "include_totals": "true"},
            timeout=30,
        )
        resp.raise_for_status()
        body = resp.json()
        batch = body.get("users", [])
        users.extend(batch)
        if len(batch) < PAGE_SIZE or len(users) >= body.get("total", 0):
            return users
        page += 1


def collect_idp_users(mode: str, sample_dir: Path, settings=None) -> list[dict[str, Any]]:
    if mode == "demo":
        raw = json.loads((sample_dir / "auth0_users.json").read_text(encoding="utf-8"))
    else:
        raw = fetch_auth0_users(
            settings.auth0_domain, settings.auth0_client_id, settings.auth0_client_secret
        )
    return parse_idp_users(raw)
