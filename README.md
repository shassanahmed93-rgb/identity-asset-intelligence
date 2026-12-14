# Identity & Asset Intelligence

Pulls people, accounts and cloud assets from an identity provider (Auth0), GitHub and AWS into one DuckDB database. It then runs five checks that only work because the data is joined. One example: a GitHub org admin with no matching active employee.

![Dashboard](docs/dashboard.png)

## The job and the requirement it proves

**Target role:** IAM Analyst / Identity Governance Analyst (also relevant to GRC Engineer and Cloud Security Engineer).

**Requirement it proves:** *"Perform user access reviews across SaaS and cloud platforms, and identify orphaned, excessive and non-compliant access."*

Access reviews usually fail in the gaps between systems. GitHub knows who is an admin but not who still works here. AWS knows which policies a user has but not which they were approved for. The identity provider knows employment and approvals but nothing about the other two. This project closes those gaps with a data model and checks that a reviewer can read, run and challenge.

## What I built

```
Auth0 (people, entitlements) ─┐
GitHub org (members, roles) ──┼─> collectors ─> stg_* ─> people / accounts / assets ─> 5 checks ─> findings ─> Streamlit
AWS IAM + tagged resources ───┘                 (DuckDB)        (identity resolution)          (JSON evidence)
```

- **Three collectors** (`src/iai/collectors/`): Auth0 Management API, GitHub REST API and AWS via boto3, all read-only. Demo mode reads fictional snapshots in `data/sample/` with the same shape the live APIs return. The parsing code is the same in both modes.
- **A normalized model** (`src/iai/db.py`): `people`, `accounts` and `assets`, with written identity-resolution rules and a `match_method` on every account. See [docs/data-model.md](docs/data-model.md).
- **Five correlation checks** (`src/iai/checks.py`): each one is a single SQL query with a severity rule and JSON evidence.
- **A dashboard** (`app/dashboard.py`) with these tabs:
  - findings with their evidence
  - each check's question and SQL
  - a person-360 view of one person's accounts, assets and findings
  - identity coverage, meaning which accounts match nobody
  - the data model
- **31 tests** (`tests/`). Every check is tested against the sample data, and again with a one-record change that should make its finding appear or disappear.

### Data model

```mermaid
erDiagram
    people ||--o{ accounts : "person_id"
    people ||--o{ assets : "owner_person_id"
    people {
        varchar person_id PK
        varchar email
        varchar department
        varchar employment_status
        date termination_date
        varchar entitled_aws_level
        boolean privileged_access_approved
    }
    accounts {
        varchar account_id PK
        varchar platform "idp | github | aws"
        varchar person_id FK "NULL = unmatched"
        varchar match_method
        varchar privilege_level
        boolean mfa_enabled
        timestamp last_active_at
    }
    assets {
        varchar asset_id PK "ARN"
        varchar owner_tag
        varchar owner_person_id FK
        varchar env
        varchar data_class
    }
```

The full model, the matching rules and how privilege is scored are in [docs/data-model.md](docs/data-model.md).

### The five checks

| ID | Check | Question | Why it needs the join |
|---|---|---|---|
| IAI-001 | Orphaned GitHub admin | Which GitHub admins have no matching employed person? | GitHub has roles, the IdP has employment |
| IAI-002 | AWS access drift | Whose real AWS access differs from the access the IdP approved? Which IAM users match nobody? | AWS has effective policies, the IdP has the approved role |
| IAI-003 | Ghost accounts | Which accounts are still active for people who have left, and were any used after the leave date? | The IdP has termination dates, GitHub and AWS have account state and last use |
| IAI-004 | Unowned cloud assets | Which resources have no current employee accountable for them? | AWS has the owner tag, only the IdP can say whether it is a current employee |
| IAI-005 | Privilege mismatch | Who is admin on more than one platform without approval, or is admin in a non-technical role? | Admin rights have to be counted per person across platforms, then compared with department and approval |

On the sample data the checks produce 20 findings: 6 critical, 10 high, 3 medium and 1 low. Two examples:

- Leo Martins left on 31 October. His AWS access key was used on 20 November.
- `legacy-billing` is a production database classed as restricted, and it has no owner tag.

## How to run it

You need [uv](https://docs.astral.sh/uv/). It installs the right Python and the dependencies for you.

```bash
uv run iai up
```

That one command loads the demo data, builds `data/iai.duckdb`, runs the checks and opens the dashboard at http://localhost:8501.

Other commands:

```bash
uv run iai build              # build the database only
uv run iai findings           # print findings in the terminal
uv run --group dev pytest     # run the tests
docker compose up --build     # same as `iai up`, in a container
```

> **Windows note:** if Smart App Control blocks programs inside `.venv` ("An Application Control policy has blocked this file"), use `docker compose up --build` instead.

### Live mode (optional)

Use only accounts you own: an Auth0 developer tenant, a test GitHub org and a sandbox AWS account. Every call is read-only.

| Variable | What |
|---|---|
| `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET` | A machine-to-machine app with the `read:users` scope |
| `IAI_GITHUB_ORG`, `GITHUB_TOKEN` | A token with `read:org`. 2FA status needs an org owner's token; without one it is recorded as unknown, not as enabled |
| `AWS_PROFILE` (optional) | Credentials with `SecurityAudit` or `ReadOnlyAccess` |

Put employment data in each Auth0 user's `app_metadata` (`employee_id`, `department`, `employment_status`, `termination_date`, `github_username`, `aws_role`, `privileged_access_approved`). [data/sample/auth0_users.json](data/sample/auth0_users.json) shows the format. Then run:

```bash
uv run iai build --mode live
uv run iai dashboard
```

The demo paths are fully tested. The live HTTP paths for GitHub and Auth0 are tested against fake sessions (pagination, token exchange, a refused 2FA call). The boto3 path has not been run against a real account.

## What I would do differently in production

- **Use HR as the source of truth, not the IdP.** Here employment status sits in Auth0 `app_metadata`. A real deployment would read it from the HRIS (Workday, BambooHR) and treat a disagreement between HR and the IdP as a finding of its own.
- **Use stronger identity links than naming conventions.** `username_convention` matching is convenient, but it can be spoofed and it breaks when two people share a name. In production, GitHub would come through SAML SSO / SCIM linked identities, and AWS through IAM Identity Center rather than IAM users.
- **Calculate effective permissions properly.** I score managed policies from a lookup table and treat unknown policies as read. Real effective access needs inline policies, permission boundaries, SCPs and role assumption. I would use IAM Access Analyzer or a policy simulator for that.
- **Keep history.** Each run replaces the tables. Production needs dated snapshots, so it can answer "when did this start?", show trends, and prove to an auditor that a finding was fixed.
- **Manage findings over their lifetime.** Findings need assignees, ticket links, risk acceptances with expiry dates, and suppression rules with a reason. The stable `finding_id` is already in place for this.
- **Cover more resources.** The tagging API only lists resources that have, or once had, tags, so a resource that was never tagged is invisible to it. I would add AWS Config or per-service listing.
- **Protect the data and the deployment.** Run on a schedule in CI with short-lived OIDC credentials, keep secrets out of environment files, and put the dashboard behind SSO. The database holds personal data, so it needs access control and a retention period.

## What I learned

- **Identity resolution is most of the work.** The checks are short SQL once `accounts.person_id` is right. Getting it right took explicit matching rules, a recorded `match_method`, and a separate place for accounts that match nobody. An unmatched account is not clean; it is invisible to every check that depends on employment, so coverage has to be reported next to the findings.
- **"Unknown" is not "fine".** The GitHub 2FA filter only works for org owners. My first version would have treated a refused call as "everyone has 2FA". It now stores `NULL`, so missing data can't hide a finding.
- **Severity should come from joined context.** A ghost account is high. A ghost account used after the termination date is critical, and only the join can tell them apart. The same goes for an unowned asset that holds restricted data in production.
- **Policy belongs in data, not code.** Putting privilege levels, entitlements and technical departments in `ref_*` tables means a reviewer can change policy without touching the checks. A risk owner can also read the policy in one place.
- **Tests should change one fact.** The most useful tests change a single record, such as approving Marcus's privileged access or blocking Jonas in the IdP, and check that one finding disappears. That shows the check responds to the right signal and isn't just matching the sample data.

## Data and scope

All people, accounts and resources in `data/sample/` are fictional, and every email uses the reserved `.example` domain. The project makes read-only API calls, and only to accounts you own. It does no network scanning.

## License

MIT
