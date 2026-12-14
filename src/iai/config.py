"""Paths and settings. Live credentials come only from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_DIR = PROJECT_ROOT / "data" / "sample"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "iai.duckdb"


@dataclass(frozen=True)
class LiveSettings:
    github_org: str | None
    github_token: str | None
    auth0_domain: str | None
    auth0_client_id: str | None
    auth0_client_secret: str | None
    aws_profile: str | None

    @classmethod
    def from_env(cls) -> "LiveSettings":
        return cls(
            github_org=os.getenv("IAI_GITHUB_ORG"),
            github_token=os.getenv("GITHUB_TOKEN"),
            auth0_domain=os.getenv("AUTH0_DOMAIN"),
            auth0_client_id=os.getenv("AUTH0_CLIENT_ID"),
            auth0_client_secret=os.getenv("AUTH0_CLIENT_SECRET"),
            aws_profile=os.getenv("AWS_PROFILE"),
        )

    def missing(self) -> list[str]:
        """Names of required variables that are not set."""
        required = {
            "IAI_GITHUB_ORG": self.github_org,
            "GITHUB_TOKEN": self.github_token,
            "AUTH0_DOMAIN": self.auth0_domain,
            "AUTH0_CLIENT_ID": self.auth0_client_id,
            "AUTH0_CLIENT_SECRET": self.auth0_client_secret,
        }
        return [name for name, value in required.items() if not value]
