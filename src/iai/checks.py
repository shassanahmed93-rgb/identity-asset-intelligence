"""The five correlation checks.

Every check joins at least two sources. None of them can be answered from
GitHub, AWS or the identity provider alone; that is the point of the project.

Each check is one SQL query over the normalized model (people, accounts,
assets) that returns:
    severity, subject_type, subject_id, person_id, summary, evidence (JSON)
`$as_of` is the date the review is run for.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Check:
    check_id: str
    name: str
    question: str
    why_join: str
    sources: tuple[str, ...]
    sql: str


ORPHANED_GITHUB_ADMIN = Check(
    check_id="IAI-001",
    name="Orphaned GitHub admin",
    question="Which GitHub org admins have no matching employed person?",
    why_join="GitHub knows who is an admin but not who is employed. The identity provider "
    "knows employment but not GitHub roles. Only the join shows an admin with nobody behind it.",
    sources=("github", "idp"),
    sql="""
SELECT
    CASE WHEN p.person_id IS NULL THEN 'critical' ELSE 'high' END AS severity,
    'account'   AS subject_type,
    a.account_id AS subject_id,
    a.person_id,
    CASE
        WHEN p.person_id IS NULL
            THEN 'GitHub admin ' || a.username || ' does not map to anyone in the identity provider'
        ELSE 'GitHub admin ' || a.username || ' belongs to ' || p.full_name
             || ', whose status is ' || p.employment_status
    END AS summary,
    json_object(
        'github_login', a.username,
        'org_role', a.entitlements[1],
        'two_factor_enabled', a.mfa_enabled,
        'matched_person', p.full_name,
        'employment_status', COALESCE(p.employment_status, 'no record'),
        'termination_date', p.termination_date
    ) AS evidence
FROM accounts a
LEFT JOIN people p USING (person_id)
WHERE a.platform = 'github'
  AND a.is_admin
  AND (p.person_id IS NULL OR NOT p.is_employed)
""",
)

AWS_ACCESS_DRIFT = Check(
    check_id="IAI-002",
    name="AWS access drift",
    question="Whose real AWS access differs from what the identity provider says they should have?",
    why_join="AWS shows effective policies; the identity provider holds the approved aws_role. "
    "Drift only exists as the difference between the two.",
    sources=("aws", "idp"),
    sql="""
WITH actual AS (
    SELECT person_id,
           MAX(privilege_rank) AS actual_rank,
           arg_max(privilege_level, privilege_rank) AS actual_level,
           list(account_id) AS aws_accounts,
           flatten(list(entitlements)) AS aws_entitlements
    FROM accounts
    WHERE platform = 'aws' AND account_type = 'human'
    GROUP BY person_id
),
person_drift AS (
    SELECT
        p.person_id, p.full_name, p.department, p.title,
        p.entitled_aws_level, p.entitled_aws_rank,
        COALESCE(x.actual_level, 'none') AS actual_level,
        COALESCE(x.actual_rank, 0)       AS actual_rank,
        x.aws_accounts, x.aws_entitlements
    FROM people p
    LEFT JOIN actual x USING (person_id)
    WHERE p.is_employed
      AND COALESCE(x.actual_rank, 0) <> p.entitled_aws_rank
)
SELECT
    CASE
        WHEN actual_rank > entitled_aws_rank AND actual_rank = 3 THEN 'high'
        WHEN actual_rank > entitled_aws_rank THEN 'medium'
        ELSE 'low'
    END AS severity,
    'person' AS subject_type,
    person_id AS subject_id,
    person_id,
    full_name || ': AWS access is ' || actual_level || ' but entitlement is ' || entitled_aws_level AS summary,
    json_object(
        'drift_type', CASE
            WHEN actual_rank > entitled_aws_rank THEN 'over_entitled'
            WHEN actual_rank = 0 THEN 'not_provisioned'
            ELSE 'under_entitled' END,
        'entitled_level', entitled_aws_level,
        'actual_level', actual_level,
        'department', department,
        'title', title,
        'aws_accounts', aws_accounts,
        'aws_entitlements', aws_entitlements
    ) AS evidence
FROM person_drift

UNION ALL

-- IAM users that claim to be human but match nobody: access with no approved owner at all.
SELECT
    CASE WHEN a.is_admin THEN 'high' ELSE 'medium' END,
    'account',
    a.account_id,
    NULL,
    'AWS IAM user ' || a.username || ' has ' || a.privilege_level
        || ' access and matches no person or service owner',
    json_object(
        'drift_type', 'unknown_identity',
        'actual_level', a.privilege_level,
        'aws_entitlements', a.entitlements,
        'mfa_enabled', a.mfa_enabled,
        'created_at', a.created_at,
        'last_active_at', a.last_active_at
    )
FROM accounts a
WHERE a.platform = 'aws' AND a.account_type = 'unknown' AND a.privilege_rank > 0
""",
)

GHOST_ACCOUNTS = Check(
    check_id="IAI-003",
    name="Ghost accounts",
    question="Which accounts are still active for people who have left?",
    why_join="Termination dates live in the identity provider; account state and last activity "
    "live in GitHub and AWS. Activity after the termination date needs both.",
    sources=("idp", "github", "aws"),
    sql="""
SELECT
    CASE
        WHEN a.last_active_at::DATE > p.termination_date THEN 'critical'
        ELSE 'high'
    END AS severity,
    'account' AS subject_type,
    a.account_id AS subject_id,
    p.person_id,
    a.platform || ' account ' || a.username || ' is still active; ' || p.full_name
        || ' left on ' || strftime(p.termination_date, '%Y-%m-%d')
        || CASE WHEN a.last_active_at::DATE > p.termination_date
                THEN ' and the account was used on ' || strftime(a.last_active_at, '%Y-%m-%d')
                ELSE '' END AS summary,
    json_object(
        'platform', a.platform,
        'username', a.username,
        'privilege_level', a.privilege_level,
        'termination_date', p.termination_date,
        'days_since_termination', date_diff('day', p.termination_date, $as_of::DATE),
        'last_active_at', a.last_active_at,
        'used_after_termination', COALESCE(a.last_active_at::DATE > p.termination_date, FALSE)
    ) AS evidence
FROM accounts a
JOIN people p USING (person_id)
WHERE p.employment_status = 'terminated'
  AND a.status = 'active'
""",
)

UNOWNED_CLOUD_ASSETS = Check(
    check_id="IAI-004",
    name="Unowned cloud assets",
    question="Which AWS resources have no current employee accountable for them?",
    why_join="AWS holds the owner tag; only the identity provider can say whether that tag "
    "is a real person who still works here.",
    sources=("aws", "idp"),
    sql="""
SELECT
    CASE
        WHEN s.data_class = 'restricted' THEN 'critical'
        WHEN s.env = 'prod' OR s.owner_resolution = 'owner_departed' THEN 'high'
        ELSE 'medium'
    END AS severity,
    'asset' AS subject_type,
    s.asset_id AS subject_id,
    s.owner_person_id AS person_id,
    s.service || ' ' || s.resource_type || ' ' || s.name || ': ' || CASE s.owner_resolution
        WHEN 'missing_tag' THEN 'no owner tag'
        WHEN 'unresolvable' THEN 'owner tag "' || s.owner_tag || '" is not a person'
        ELSE 'owner ' || s.owner_name || ' left on ' || strftime(s.termination_date, '%Y-%m-%d')
    END AS summary,
    json_object(
        'reason', s.owner_resolution,
        'owner_tag', s.owner_tag,
        'owner_name', s.owner_name,
        'owner_status', s.owner_status,
        'env', s.env,
        'data_class', s.data_class,
        'region', s.region,
        'arn', s.asset_id
    ) AS evidence
FROM (
    SELECT
        a.* EXCLUDE (owner_resolution),
        p.full_name AS owner_name,
        p.employment_status AS owner_status,
        p.termination_date,
        CASE
            WHEN a.owner_resolution <> 'resolved' THEN a.owner_resolution
            WHEN NOT p.is_employed THEN 'owner_departed'
        END AS owner_resolution
    FROM assets a
    LEFT JOIN people p ON p.person_id = a.owner_person_id
) s
WHERE s.owner_resolution IS NOT NULL
""",
)

PRIVILEGE_MISMATCH = Check(
    check_id="IAI-005",
    name="Privilege mismatch",
    question="Who holds admin across platforms without approval, or admin that does not fit their job?",
    why_join="Each platform sees only its own admins. Counting admin rights per person across "
    "GitHub and AWS, and comparing them with department and approval in the identity "
    "provider, needs all three sources.",
    sources=("github", "aws", "idp"),
    sql="""
WITH admin_rights AS (
    SELECT
        person_id,
        list(DISTINCT platform ORDER BY platform) AS admin_platforms,
        list(account_id ORDER BY account_id) AS admin_accounts,
        bool_or(mfa_enabled IS FALSE) AS admin_without_mfa
    FROM accounts
    WHERE is_admin AND person_id IS NOT NULL
    GROUP BY person_id
),
flagged AS (
    SELECT
        p.*, r.admin_platforms, r.admin_accounts, r.admin_without_mfa,
        len(r.admin_platforms) >= 2 AND NOT p.privileged_access_approved AS cross_platform,
        NOT p.is_technical_role AS non_technical
    FROM people p
    JOIN admin_rights r USING (person_id)
    WHERE p.is_employed
)
SELECT
    CASE WHEN admin_without_mfa THEN 'critical' ELSE 'high' END AS severity,
    'person' AS subject_type,
    person_id AS subject_id,
    person_id,
    full_name || ' (' || department || ') is admin on ' || array_to_string(admin_platforms, ' + ')
        || CASE
            WHEN cross_platform AND non_technical THEN ' without approval, in a non-technical role'
            WHEN cross_platform THEN ' without privileged-access approval'
            ELSE ' in a non-technical role'
        END AS summary,
    json_object(
        'reasons', list_filter(
            [CASE WHEN cross_platform THEN 'cross_platform_admin_unapproved' END,
             CASE WHEN non_technical THEN 'admin_in_non_technical_role' END],
            lambda x: x IS NOT NULL),
        'admin_platforms', admin_platforms,
        'admin_accounts', admin_accounts,
        'admin_without_mfa', admin_without_mfa,
        'department', department,
        'title', title,
        'privileged_access_approved', privileged_access_approved
    ) AS evidence
FROM flagged
WHERE cross_platform OR non_technical
""",
)

ALL_CHECKS: tuple[Check, ...] = (
    ORPHANED_GITHUB_ADMIN,
    AWS_ACCESS_DRIFT,
    GHOST_ACCOUNTS,
    UNOWNED_CLOUD_ASSETS,
    PRIVILEGE_MISMATCH,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
