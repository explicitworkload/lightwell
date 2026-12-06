"""Email allowlist for the local app.

Google sign-in is not available in the container. When APP_PASSWORD is set,
visitors sign in with an approved email and that shared password. When it is
empty, the app treats every request as the owner so a laptop can open it
immediately.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$")
MAX_USERS = 100


def owner_email() -> str:
    return (os.environ.get("ACCESS_OWNER_EMAIL") or "jgoh@redhat.com").strip().lower()


def app_password() -> str:
    return os.environ.get("APP_PASSWORD") or ""


def normalize_email(email: str) -> str:
    return str(email or "").strip().lower()


def valid_email(email: str) -> bool:
    return len(email) <= 254 and bool(EMAIL_RE.match(email))


def _path(data_dir: Path) -> Path:
    return data_dir / "access.json"


def load_users(data_dir: Path) -> dict:
    owner = owner_email()
    path = _path(data_dir)
    users: list[str] = []
    if path.is_file():
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(parsed, list):
                for item in parsed:
                    email = normalize_email(item)
                    if email and email not in users:
                        users.append(email)
        except (OSError, json.JSONDecodeError):
            users = []
    if owner and owner not in users:
        users.insert(0, owner)
        save_users(data_dir, users)
    return {"admin": owner, "users": users}


def save_users(data_dir: Path, users: list[str]) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    _path(data_dir).write_text(json.dumps(users), encoding="utf-8")


def rows(data_dir: Path) -> list[dict]:
    state = load_users(data_dir)
    admin = state["admin"]
    out = [{"email": email, "owner": email == admin} for email in state["users"]]
    out.sort(key=lambda row: (not row["owner"], row["email"]))
    return out


def is_approved(data_dir: Path, email: str) -> bool:
    email = normalize_email(email)
    return bool(email) and email in load_users(data_dir)["users"]


def is_admin(email: str) -> bool:
    return normalize_email(email) == owner_email()


def add_user(data_dir: Path, email: str) -> tuple[bool, str]:
    email = normalize_email(email)
    if not valid_email(email):
        return False, "Enter one full email address."
    state = load_users(data_dir)
    users = state["users"]
    if email not in users:
        if len(users) >= MAX_USERS:
            return False, "The approved list is full."
        users.append(email)
        save_users(data_dir, users)
    return True, ""


def remove_user(data_dir: Path, email: str) -> tuple[bool, str]:
    email = normalize_email(email)
    if not email:
        return False, "Missing email."
    state = load_users(data_dir)
    if email == state["admin"]:
        return False, "The owner stays on the list."
    kept = [item for item in state["users"] if item != email]
    if state["admin"] and state["admin"] not in kept:
        kept.insert(0, state["admin"])
    save_users(data_dir, kept)
    return True, ""
