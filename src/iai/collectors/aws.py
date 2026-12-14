"""AWS collectors (boto3, read-only).

IAM users come from the IAM API. Resources come from the Resource Groups
Tagging API, which lists resources across services in one call per region.
The SecurityAudit or ReadOnlyAccess managed policy is enough for both.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _iso(value: Any) -> str | None:
    """boto3 returns datetimes; the fixtures hold ISO strings. Accept both."""
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _tags(tag_list: list[dict[str, str]]) -> dict[str, str]:
    return {t["Key"].lower(): t["Value"] for t in tag_list or []}


# ---------------------------------------------------------------- IAM users


def parse_iam_snapshot(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    account_id = snapshot["account_id"]
    group_policies: dict[str, list[str]] = snapshot.get("group_policies", {})
    rows = []
    for user in snapshot["users"]:
        tags = _tags(user.get("Tags", []))
        groups = sorted(user.get("Groups", []))
        policies = set(user.get("AttachedPolicies", []))
        for group in groups:
            policies.update(group_policies.get(group, []))
        active_keys = [k for k in user.get("AccessKeys", []) if k.get("Status") == "Active"]
        key_last_used = max((_iso(k.get("LastUsedDate")) or "" for k in active_keys), default="")
        rows.append(
            {
                "account_id": account_id,
                "user_name": user["UserName"],
                "user_id": user["UserId"],
                "arn": user["Arn"],
                "created_at": _iso(user.get("CreateDate")),
                "password_last_used": _iso(user.get("PasswordLastUsed")),
                "tag_email": (tags.get("email") or "").lower() or None,
                "tag_owner": (tags.get("owner") or "").lower() or None,
                "tag_account_type": (tags.get("account-type") or "human").lower(),
                "groups": groups,
                # Short policy names: arn:aws:iam::aws:policy/ReadOnlyAccess -> ReadOnlyAccess
                "policies": sorted(p.rsplit("/", 1)[-1] for p in policies),
                "mfa_enabled": int(user.get("MFADevices", 0)) > 0,
                "active_access_keys": len(active_keys),
                "access_key_last_used": key_last_used or None,
            }
        )
    return rows


def fetch_iam_snapshot(session) -> dict[str, Any]:
    iam = session.client("iam")
    sts = session.client("sts")
    account_id = sts.get_caller_identity()["Account"]

    def pages(op: str, key: str, **kwargs) -> list[Any]:
        out: list[Any] = []
        for page in iam.get_paginator(op).paginate(**kwargs):
            out.extend(page[key])
        return out

    group_policies: dict[str, list[str]] = {}
    users = []
    for user in pages("list_users", "Users"):
        name = user["UserName"]
        groups = [g["GroupName"] for g in pages("list_groups_for_user", "Groups", UserName=name)]
        for group in groups:
            if group not in group_policies:
                group_policies[group] = [
                    p["PolicyArn"]
                    for p in pages("list_attached_group_policies", "AttachedPolicies", GroupName=group)
                ]
        keys = []
        for key in pages("list_access_keys", "AccessKeyMetadata", UserName=name):
            last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
            keys.append({**key, "LastUsedDate": last["AccessKeyLastUsed"].get("LastUsedDate")})
        users.append(
            {
                **user,
                "Tags": pages("list_user_tags", "Tags", UserName=name),
                "Groups": groups,
                "AttachedPolicies": [
                    p["PolicyArn"]
                    for p in pages("list_attached_user_policies", "AttachedPolicies", UserName=name)
                ],
                "MFADevices": len(pages("list_mfa_devices", "MFADevices", UserName=name)),
                "AccessKeys": keys,
            }
        )
    return {"account_id": account_id, "group_policies": group_policies, "users": users}


# ---------------------------------------------------------------- resources

def parse_arn(arn: str) -> dict[str, str | None]:
    """arn:partition:service:region:account:resource -> parts we care about."""
    _, _, service, region, account, resource = arn.split(":", 5)
    if service == "s3":
        resource_type, resource_id = "bucket", resource
    elif "/" in resource:
        resource_type, resource_id = resource.split("/", 1)
    elif ":" in resource:
        resource_type, resource_id = resource.split(":", 1)
    else:
        resource_type, resource_id = resource, resource
    return {
        "service": service,
        "region": region or None,
        "account_id": account or None,
        "resource_type": resource_type,
        "resource_id": resource_id,
    }


def parse_resources(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for item in snapshot["ResourceTagMappingList"]:
        tags = _tags(item.get("Tags", []))
        parts = parse_arn(item["ResourceARN"])
        rows.append(
            {
                "arn": item["ResourceARN"],
                **parts,
                "name": tags.get("name") or parts["resource_id"],
                "owner_tag": (tags.get("owner") or "").strip().lower() or None,
                "env": tags.get("env"),
                "data_class": tags.get("data-class"),
            }
        )
    return rows


def fetch_resources(session, regions: list[str] | None = None) -> dict[str, Any]:
    regions = regions or [session.region_name or "us-east-1"]
    items: list[dict[str, Any]] = []
    for region in regions:
        client = session.client("resourcegroupstaggingapi", region_name=region)
        for page in client.get_paginator("get_resources").paginate():
            items.extend(page["ResourceTagMappingList"])
    return {"ResourceTagMappingList": items}


# ---------------------------------------------------------------- entry points


def _session(settings):
    import boto3  # imported lazily so demo mode never needs AWS configured

    return boto3.Session(profile_name=settings.aws_profile) if settings.aws_profile else boto3.Session()


def collect_aws_iam_users(mode: str, sample_dir: Path, settings=None) -> list[dict[str, Any]]:
    if mode == "demo":
        snapshot = json.loads((sample_dir / "aws_iam.json").read_text(encoding="utf-8"))
    else:
        snapshot = fetch_iam_snapshot(_session(settings))
    return parse_iam_snapshot(snapshot)


def collect_aws_resources(mode: str, sample_dir: Path, settings=None) -> list[dict[str, Any]]:
    if mode == "demo":
        snapshot = json.loads((sample_dir / "aws_resources.json").read_text(encoding="utf-8"))
    else:
        snapshot = fetch_resources(_session(settings))
    return parse_resources(snapshot)
