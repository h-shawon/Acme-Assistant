"""Synthetic users (data/users.json): the fixed roles table from CLAUDE.md."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

USERS_PATH = Path("data/users.json")

Role = Literal["intern", "employee", "manager", "hr_admin", "exec"]


class User(BaseModel):
    """One synthetic user. Frozen: identity data is never changed at runtime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    role: Role
    department: str
    email: str


@lru_cache(maxsize=1)
def load_users(path: Path = USERS_PATH) -> dict[str, User]:
    """Return all users keyed by id."""
    return {u["id"]: User(**u) for u in json.loads(path.read_text(encoding="utf-8"))}
