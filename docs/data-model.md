# Data model

The database has four layers. Everything lives in one DuckDB file, `data/iai.duckdb`.

| Layer | Tables | Purpose |
|---|---|---|
| Staging | `stg_idp_users`, `stg_github_members`, `stg_aws_iam_users`, `stg_aws_resources` | One flat table per source, exactly as the collectors produce it. No joins. |
| Reference | `ref_aws_policy_level`, `ref_aws_entitlement`, `ref_department` | Policy written as data: what each AWS policy is worth, what each IdP role entitles, which departments are technical. |
| Model | `people`, `accounts`, `assets` | The normalized model. Every check joins across these. |
| Output | `findings`, `run_metadata` | One row per issue with JSON evidence, plus what was loaded and when. |

```mermaid
erDiagram
    people ||--o{ accounts : "has (person_id)"
    people ||--o{ assets : "owns (owner_person_id)"
    people ||--o{ findings : "is subject of"
    accounts ||--o{ findings : "is subject of"
    assets ||--o{ findings : "is subject of"

    people {
        varchar person_id PK "employee_id from the IdP"
        varchar email
        varchar full_name
        varchar department
        varchar title
        varchar employment_status "active | on_leave | terminated"
        date termination_date
        boolean is_employed "active or on_leave"
        varchar github_username "link key to GitHub"
        varchar entitled_aws_level "none | read | write | admin"
        boolean privileged_access_approved
        boolean is_technical_role
    }
    accounts {
        varchar account_id PK "platform:native key"
        varchar platform "idp | github | aws"
        varchar username
        varchar account_type "human | service | unknown"
        varchar person_id FK "NULL when unmatched"
        varchar match_method "idp_record | idp_github_link | tag_email | username_convention"
        varchar privilege_level "none | read | write | admin"
        boolean is_admin
        varchar_list entitlements "groups, policies or org role"
        varchar status "active | disabled"
        boolean mfa_enabled "NULL when unknown"
        timestamp last_active_at
        varchar owner_email "service accounts only"
    }
    assets {
        varchar asset_id PK "ARN"
        varchar service "s3 | ec2 | rds | lambda"
        varchar resource_type
        varchar name
        varchar env
        varchar data_class
        varchar owner_tag "raw tag value"
        varchar owner_person_id FK
        varchar owner_resolution "resolved | missing_tag | unresolvable"
    }
    findings {
        varchar finding_id PK "hash of check + subject, stable across runs"
        varchar check_id
        varchar severity
        varchar subject_type "person | account | asset"
        varchar subject_id
        varchar person_id
        varchar summary
        json evidence
    }
```

## Identity resolution

Linking accounts to people is the hard part, and the rules are explicit so a reviewer can challenge them:

| Platform | Rule, in order | `match_method` |
|---|---|---|
| IdP | The IdP user is the person record | `idp_record` |
| GitHub | `people.github_username = login` (set in IdP app_metadata). GitHub emails are usually private, so email matching is not reliable here | `idp_github_link` |
| AWS | IAM tag `email` equals `people.email` | `tag_email` |
| AWS | IAM user name equals the local part of the email (`leo.martins`) | `username_convention` |
| AWS | Tagged `account-type=service`: never matched to a person; `owner` tag kept | (service) |

Anything that matches no rule becomes `account_type = 'unknown'`. Unknown accounts are shown on the dashboard's coverage tab, because no employment-based check can see them.

## Privilege

- **AWS:** the highest level across a user's direct and group policies, using `ref_aws_policy_level`. Any policy not in the table counts as `read`, so a custom policy is never treated as harmless by mistake.
- **GitHub:** org `admin` is admin, `member` is write, outside collaborator is read.
- **Entitlement:** the IdP `aws_role` maps through `ref_aws_entitlement` to the level the person should have.
