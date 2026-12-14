"""Each check is tested against the sample data (exact expected subjects) and
with a one-record change that should make a finding appear or disappear."""

from __future__ import annotations

from conftest import build_from, edit_json, findings

AWS = "aws:111122223333:"


def _idp_user(data, employee_id):
    return next(u for u in data if u["app_metadata"]["employee_id"] == employee_id)


# ---------------------------------------------------------------- IAI-001


def test_orphaned_github_admin_finds_unmatched_and_departed_admins(demo_con):
    found = findings(demo_con, "IAI-001")
    assert set(found) == {"github:deploy-bot-legacy", "github:hweiss"}
    assert found["github:deploy-bot-legacy"][0] == "critical"  # nobody behind it at all
    assert found["github:hweiss"][0] == "high"
    assert found["github:hweiss"][1]["employment_status"] == "terminated"


def test_orphaned_github_admin_ignores_employed_admins(sample_copy):
    def rehire(data):
        _idp_user(data, "E1009")["app_metadata"].update(employment_status="on_leave", termination_date=None)

    edit_json(sample_copy / "auth0_users.json", rehire)
    assert "github:hweiss" not in findings(build_from(sample_copy), "IAI-001")


# ---------------------------------------------------------------- IAI-002


def test_aws_drift_compares_real_access_with_entitlement(demo_con):
    found = findings(demo_con, "IAI-002")
    assert set(found) == {"E1004", "E1005", "E1011", "E1012", AWS + "temp-admin"}
    assert found["E1004"][1]["drift_type"] == "over_entitled"
    assert found["E1004"][0] == "high"  # admin where developer was approved
    assert found["E1005"][1]["drift_type"] == "over_entitled"
    assert found["E1011"][1]["drift_type"] == "over_entitled"  # access with no entitlement
    assert found["E1012"][1]["drift_type"] == "not_provisioned"
    assert found["E1012"][0] == "low"
    assert found[AWS + "temp-admin"][1]["drift_type"] == "unknown_identity"


def test_aws_drift_skips_people_who_left_and_service_accounts(demo_con):
    found = findings(demo_con, "IAI-002")
    assert "E1015" not in found  # terminated: entitled but unprovisioned is expected
    assert AWS + "ci-deployer" not in found  # service account with an owner tag


def test_aws_drift_clears_when_entitlement_matches(sample_copy):
    edit_json(
        sample_copy / "auth0_users.json",
        lambda data: _idp_user(data, "E1004")["app_metadata"].update(aws_role="Admin"),
    )
    assert "E1004" not in findings(build_from(sample_copy), "IAI-002")


# ---------------------------------------------------------------- IAI-003


def test_ghost_accounts_finds_every_live_account_of_leavers(demo_con):
    found = findings(demo_con, "IAI-003")
    assert set(found) == {
        "github:hweiss",
        "github:leo-martins",
        AWS + "leo.martins",
        "github:jweber-ml",
        "idp:auth0|e1015",
    }


def test_ghost_accounts_is_critical_only_when_used_after_termination(demo_con):
    found = findings(demo_con, "IAI-003")
    assert found[AWS + "leo.martins"][0] == "critical"
    assert found[AWS + "leo.martins"][1]["used_after_termination"] is True
    assert found[AWS + "leo.martins"][1]["days_since_termination"] == 44
    assert found["github:leo-martins"][0] == "high"  # no activity data for GitHub


def test_ghost_accounts_respects_idp_block(sample_copy):
    edit_json(sample_copy / "auth0_users.json", lambda data: _idp_user(data, "E1015").update(blocked=True))
    assert "idp:auth0|e1015" not in findings(build_from(sample_copy), "IAI-003")


# ---------------------------------------------------------------- IAI-004


def test_unowned_assets_covers_missing_unresolvable_and_departed_owners(demo_con):
    found = findings(demo_con, "IAI-004")
    reasons = {arn.rsplit(":", 1)[-1].rsplit("/", 1)[-1]: ev["reason"] for arn, (_, ev) in found.items()}
    assert reasons == {
        "kestrel-ml-scratch": "owner_departed",
        "i-0a1b2c3d4e5f60002": "missing_tag",
        "i-0a1b2c3d4e5f60003": "owner_departed",
        "i-0a1b2c3d4e5f60004": "owner_departed",
        "legacy-billing": "missing_tag",
        "nightly-export": "unresolvable",
    }
    assert found["arn:aws:rds:us-east-1:111122223333:db:legacy-billing"][0] == "critical"


def test_unowned_assets_accepts_owner_on_leave(demo_con):
    # etl-runner belongs to Noah Fischer, who is on leave but still employed.
    found = findings(demo_con, "IAI-004")
    assert "arn:aws:ec2:us-east-1:111122223333:instance/i-0a1b2c3d4e5f60005" not in found


def test_unowned_assets_clears_when_owner_is_reassigned(sample_copy):
    def reassign(data):
        for item in data["ResourceTagMappingList"]:
            if item["ResourceARN"].endswith("kestrel-ml-scratch"):
                item["Tags"] = [{"Key": "owner", "Value": "Priya.Natarajan@kestrel.example"}]

    edit_json(sample_copy / "aws_resources.json", reassign)
    found = findings(build_from(sample_copy), "IAI-004")
    assert "arn:aws:s3:::kestrel-ml-scratch" not in found  # also proves owner tags are case-insensitive


# ---------------------------------------------------------------- IAI-005


def test_privilege_mismatch_finds_unapproved_and_out_of_role_admins(demo_con):
    found = findings(demo_con, "IAI-005")
    assert set(found) == {"E1004", "E1007"}
    assert found["E1004"][1]["reasons"] == ["cross_platform_admin_unapproved"]
    assert found["E1004"][1]["admin_platforms"] == ["aws", "github"]
    assert found["E1007"][1]["reasons"] == ["admin_in_non_technical_role"]
    # Both have an admin account without MFA, which raises severity.
    assert found["E1004"][0] == found["E1007"][0] == "critical"


def test_privilege_mismatch_respects_approval(sample_copy):
    edit_json(
        sample_copy / "auth0_users.json",
        lambda data: _idp_user(data, "E1004")["app_metadata"].update(privileged_access_approved=True),
    )
    assert "E1004" not in findings(build_from(sample_copy), "IAI-005")


# ---------------------------------------------------------------- general


def test_finding_ids_are_stable_across_runs(sample_copy):
    first = {r[0] for r in build_from(sample_copy).execute("SELECT finding_id FROM findings").fetchall()}
    second = {r[0] for r in build_from(sample_copy).execute("SELECT finding_id FROM findings").fetchall()}
    assert first == second and len(first) == 20
