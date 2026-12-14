"""Source collectors.

Each collector turns one platform's API responses into flat staging rows.
Demo mode reads a fictional snapshot from data/sample/ that has the same
shape the live API calls produce, so the parsing code is the same in both
modes.
"""

from iai.collectors.auth0 import collect_idp_users
from iai.collectors.aws import collect_aws_iam_users, collect_aws_resources
from iai.collectors.github import collect_github_members

__all__ = [
    "collect_idp_users",
    "collect_github_members",
    "collect_aws_iam_users",
    "collect_aws_resources",
]
