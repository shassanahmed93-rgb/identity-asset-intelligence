"""DuckDB schema, staging loads and normalization.

Layers:
  stg_*   one table per source, flat rows exactly as the collectors produce
  ref_*   small reference tables that encode policy (privilege levels, departments)
  people / accounts / assets   the normalized model every check joins across
  findings                      check output, one row per issue with JSON evidence
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import duckdb

STAGING_DDL = """
CREATE OR REPLACE TABLE stg_idp_users (
    user_id VARCHAR, email VARCHAR, name VARCHAR, blocked BOOLEAN,
    created_at TIMESTAMP, last_login TIMESTAMP,
    employee_id VARCHAR, department VARCHAR, title VARCHAR, manager_email VARCHAR,
    employment_status VARCHAR, termination_date DATE,
    github_username VARCHAR, aws_role VARCHAR, privileged_access_approved BOOLEAN
);
CREATE OR REPLACE TABLE stg_github_members (
    org VARCHAR, login VARCHAR, github_id BIGINT, org_role VARCHAR, two_factor_disabled BOOLEAN
);
CREATE OR REPLACE TABLE stg_aws_iam_users (
    account_id VARCHAR, user_name VARCHAR, user_id VARCHAR, arn VARCHAR,
    created_at TIMESTAMP, password_last_used TIMESTAMP,
    tag_email VARCHAR, tag_owner VARCHAR, tag_account_type VARCHAR,
    groups VARCHAR[], policies VARCHAR[], mfa_enabled BOOLEAN,
    active_access_keys INTEGER, access_key_last_used TIMESTAMP
);
CREATE OR REPLACE TABLE stg_aws_resources (
    arn VARCHAR, service VARCHAR, region VARCHAR, account_id VARCHAR,
    resource_type VARCHAR, resource_id VARCHAR, name VARCHAR,
    owner_tag VARCHAR, env VARCHAR, data_class VARCHAR
);
"""

REFERENCE_SQL = """
-- Effective AWS privilege of a managed policy. Anything not listed counts as 'read'.
CREATE OR REPLACE TABLE ref_aws_policy_level AS
SELECT * FROM (VALUES
    ('AdministratorAccess', 'admin', 3),
    ('IAMFullAccess',       'admin', 3),
    ('PowerUserAccess',     'write', 2),
    ('ReadOnlyAccess',      'read',  1),
    ('ViewOnlyAccess',      'read',  1),
    ('SecurityAudit',       'read',  1)
) AS t(policy_name, privilege_level, privilege_rank);

-- What each identity-provider aws_role entitles a person to.
CREATE OR REPLACE TABLE ref_aws_entitlement AS
SELECT * FROM (VALUES
    ('None',      'none',  0),
    ('ReadOnly',  'read',  1),
    ('Developer', 'write', 2),
    ('Admin',     'admin', 3)
) AS t(aws_role, privilege_level, privilege_rank);

-- Departments whose staff should never hold admin on engineering platforms.
CREATE OR REPLACE TABLE ref_department AS
SELECT * FROM (VALUES
    ('Security', TRUE), ('Engineering', TRUE), ('Platform Engineering', TRUE), ('Data', TRUE),
    ('Finance', FALSE), ('Sales', FALSE), ('Marketing', FALSE), ('People', FALSE), ('Legal', FALSE)
) AS t(department, is_technical);
"""

MODEL_SQL = """
-- People: one row per person in the identity provider (system of record).
CREATE OR REPLACE TABLE people AS
SELECT
    i.employee_id                                   AS person_id,
    i.email,
    i.name                                          AS full_name,
    i.department,
    i.title,
    i.manager_email,
    i.employment_status,
    i.termination_date,
    i.employment_status IN ('active', 'on_leave')   AS is_employed,
    i.github_username,
    e.privilege_level                               AS entitled_aws_level,
    COALESCE(e.privilege_rank, 0)                   AS entitled_aws_rank,
    i.privileged_access_approved,
    COALESCE(d.is_technical, FALSE)                 AS is_technical_role,
    i.user_id                                       AS idp_user_id
FROM stg_idp_users i
LEFT JOIN ref_aws_entitlement e ON e.aws_role = i.aws_role
LEFT JOIN ref_department d      ON d.department = i.department
WHERE i.employee_id IS NOT NULL;

-- Accounts: every login on every platform, resolved to a person where possible.
CREATE OR REPLACE TABLE accounts AS
WITH idp AS (
    SELECT
        'idp:' || i.user_id          AS account_id,
        'idp'                        AS platform,
        i.user_id                    AS native_id,
        i.email                      AS username,
        i.email,
        'human'                      AS account_type,
        p.person_id,
        CASE WHEN p.person_id IS NOT NULL THEN 'idp_record' END AS match_method,
        'none'                       AS privilege_level,
        0                            AS privilege_rank,
        []::VARCHAR[]                AS entitlements,
        CASE WHEN i.blocked THEN 'disabled' ELSE 'active' END AS status,
        NULL::BOOLEAN                AS mfa_enabled,
        i.created_at,
        i.last_login                 AS last_active_at,
        NULL::VARCHAR                AS owner_email
    FROM stg_idp_users i
    LEFT JOIN people p ON p.idp_user_id = i.user_id
),
gh AS (
    SELECT
        'github:' || g.login         AS account_id,
        'github'                     AS platform,
        CAST(g.github_id AS VARCHAR) AS native_id,
        g.login                      AS username,
        NULL::VARCHAR                AS email,
        CASE WHEN p.person_id IS NOT NULL THEN 'human' ELSE 'unknown' END AS account_type,
        p.person_id,
        CASE WHEN p.person_id IS NOT NULL THEN 'idp_github_link' END AS match_method,
        CASE g.org_role WHEN 'admin' THEN 'admin' WHEN 'member' THEN 'write' ELSE 'read' END AS privilege_level,
        CASE g.org_role WHEN 'admin' THEN 3 WHEN 'member' THEN 2 ELSE 1 END AS privilege_rank,
        [g.org || ':' || g.org_role] AS entitlements,
        'active'                     AS status,
        NOT g.two_factor_disabled    AS mfa_enabled,
        NULL::TIMESTAMP              AS created_at,
        NULL::TIMESTAMP              AS last_active_at,
        NULL::VARCHAR                AS owner_email
    FROM stg_github_members g
    LEFT JOIN people p ON p.github_username = g.login
),
aws_policy AS (
    SELECT user_name, unnest(policies) AS policy_name FROM stg_aws_iam_users
),
aws_priv AS (
    -- Highest privilege across a user's direct and group policies; unknown policies count as read.
    SELECT
        u.user_name,
        MAX(CASE WHEN ap.policy_name IS NULL THEN 0 ELSE COALESCE(l.privilege_rank, 1) END) AS privilege_rank
    FROM stg_aws_iam_users u
    LEFT JOIN aws_policy ap          ON ap.user_name = u.user_name
    LEFT JOIN ref_aws_policy_level l ON l.policy_name = ap.policy_name
    GROUP BY u.user_name
),
aws_match AS (
    SELECT
        u.user_name,
        COALESCE(by_tag.person_id, by_name.person_id) AS person_id,
        CASE
            WHEN by_tag.person_id IS NOT NULL THEN 'tag_email'
            WHEN by_name.person_id IS NOT NULL THEN 'username_convention'
        END AS match_method
    FROM stg_aws_iam_users u
    LEFT JOIN people by_tag  ON u.tag_account_type = 'human' AND by_tag.email = u.tag_email
    LEFT JOIN people by_name ON u.tag_account_type = 'human' AND split_part(by_name.email, '@', 1) = lower(u.user_name)
),
aws AS (
    SELECT
        'aws:' || u.account_id || ':' || u.user_name AS account_id,
        'aws'                        AS platform,
        u.user_id                    AS native_id,
        u.user_name                  AS username,
        u.tag_email                  AS email,
        CASE
            WHEN u.tag_account_type = 'service' THEN 'service'
            WHEN m.person_id IS NOT NULL THEN 'human'
            ELSE 'unknown'
        END                          AS account_type,
        m.person_id,
        m.match_method,
        CASE ap.privilege_rank WHEN 3 THEN 'admin' WHEN 2 THEN 'write' WHEN 1 THEN 'read' ELSE 'none' END AS privilege_level,
        ap.privilege_rank,
        list_concat(u.groups, u.policies) AS entitlements,
        'active'                     AS status,
        u.mfa_enabled,
        u.created_at,
        CASE
            WHEN u.password_last_used IS NULL THEN u.access_key_last_used
            WHEN u.access_key_last_used IS NULL THEN u.password_last_used
            ELSE greatest(u.password_last_used, u.access_key_last_used)
        END                          AS last_active_at,
        u.tag_owner                  AS owner_email
    FROM stg_aws_iam_users u
    JOIN aws_priv ap  ON ap.user_name = u.user_name
    JOIN aws_match m  ON m.user_name = u.user_name
)
SELECT *, privilege_rank = 3 AS is_admin FROM (
    SELECT * FROM idp
    UNION ALL BY NAME SELECT * FROM gh
    UNION ALL BY NAME SELECT * FROM aws
);

-- Assets: cloud resources with their owner tag resolved to a person.
CREATE OR REPLACE TABLE assets AS
SELECT
    r.arn                       AS asset_id,
    'aws'                       AS platform,
    r.service,
    r.resource_type,
    r.name,
    r.region,
    r.account_id                AS cloud_account_id,
    r.env,
    r.data_class,
    r.owner_tag,
    p.person_id                 AS owner_person_id,
    CASE
        WHEN r.owner_tag IS NULL THEN 'missing_tag'
        WHEN p.person_id IS NULL THEN 'unresolvable'
        ELSE 'resolved'
    END                         AS owner_resolution
FROM stg_aws_resources r
LEFT JOIN people p ON p.email = r.owner_tag;
"""

FINDINGS_DDL = """
CREATE OR REPLACE TABLE findings (
    finding_id   VARCHAR PRIMARY KEY,
    check_id     VARCHAR,
    check_name   VARCHAR,
    severity     VARCHAR,
    subject_type VARCHAR,
    subject_id   VARCHAR,
    person_id    VARCHAR,
    summary      VARCHAR,
    evidence     JSON,
    detected_at  TIMESTAMP
);
CREATE OR REPLACE TABLE run_metadata (
    run_at TIMESTAMP, as_of DATE, mode VARCHAR, source VARCHAR, row_count INTEGER
);
"""

TIMESTAMP_COLUMNS = {
    "created_at", "last_login", "password_last_used", "access_key_last_used",
}
DATE_COLUMNS = {"termination_date"}


def _coerce(column: str, value: Any) -> Any:
    """ISO strings with offsets -> naive UTC datetimes, so DuckDB TIMESTAMP is unambiguous."""
    if value is None or value == "":
        return None
    if column in TIMESTAMP_COLUMNS:
        if isinstance(value, datetime):
            dt = value
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    if column in DATE_COLUMNS:
        return value if isinstance(value, date) else date.fromisoformat(str(value)[:10])
    return value


def connect(db_path: Path | str = ":memory:") -> duckdb.DuckDBPyConnection:
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(str(db_path))


def create_staging(con: duckdb.DuckDBPyConnection) -> None:
    con.execute(STAGING_DDL)
    con.execute(REFERENCE_SQL)
    con.execute(FINDINGS_DDL)


def load_staging(con: duckdb.DuckDBPyConnection, table: str, rows: Iterable[dict[str, Any]]) -> int:
    columns = [r[0] for r in con.execute(f"DESCRIBE {table}").fetchall()]
    values = [tuple(_coerce(c, row.get(c)) for c in columns) for row in rows]
    con.execute(f"DELETE FROM {table}")
    if values:
        placeholders = ", ".join("?" for _ in columns)
        con.executemany(f"INSERT INTO {table} VALUES ({placeholders})", values)
    return len(values)


def build_model(con: duckdb.DuckDBPyConnection) -> None:
    con.execute(MODEL_SQL)
