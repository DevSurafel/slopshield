"""Server settings, read from the environment. See .env.example."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class SettingsError(ValueError):
    """A required setting is missing or unsafe."""


@dataclass(frozen=True)
class Settings:
    app_id: str
    private_key: str
    webhook_secret: str
    oauth_client_id: str
    oauth_client_secret: str
    session_secret: str
    public_url: str
    dashboard_role: str = "admin"
    security_label: str = "security"
    notify_url: str | None = None
    worker: bool = True

    @property
    def secure(self) -> bool:
        return self.public_url.startswith("https://")

    @classmethod
    def from_env(cls) -> Settings:
        def need(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise SettingsError(f"{name} is not set")
            return value

        key = os.environ.get("SLOPSHIELD_PRIVATE_KEY", "")
        if not key:
            key = Path(need("SLOPSHIELD_PRIVATE_KEY_FILE")).read_text(encoding="utf-8")
        session = need("SLOPSHIELD_SESSION_SECRET")
        webhook = need("SLOPSHIELD_WEBHOOK_SECRET")
        if len(session) < 32 or len(webhook) < 16:
            raise SettingsError(
                "SLOPSHIELD_SESSION_SECRET needs 32 or more characters and "
                "SLOPSHIELD_WEBHOOK_SECRET 16 or more"
            )
        url = need("SLOPSHIELD_PUBLIC_URL").rstrip("/")
        if not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
            raise SettingsError("SLOPSHIELD_PUBLIC_URL must use https")
        role = os.environ.get("SLOPSHIELD_DASHBOARD_ROLE") or "admin"
        if role not in ("admin", "write"):
            raise SettingsError("SLOPSHIELD_DASHBOARD_ROLE must be admin or write")
        return cls(
            app_id=need("SLOPSHIELD_APP_ID"),
            private_key=key.replace("\\n", "\n"),
            webhook_secret=webhook,
            oauth_client_id=need("SLOPSHIELD_OAUTH_CLIENT_ID"),
            oauth_client_secret=need("SLOPSHIELD_OAUTH_CLIENT_SECRET"),
            session_secret=session,
            public_url=url,
            dashboard_role=role,
            security_label=os.environ.get("SLOPSHIELD_SECURITY_LABEL") or "security",
            notify_url=os.environ.get("SLOPSHIELD_NOTIFY_URL") or None,
        )
