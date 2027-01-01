import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, EmailStr, Field, TypeAdapter

from app.config import Settings
from app.database import Database
from app.domain.enums import Role, UserStatus
from app.domain.models import User
from app.repositories.user_repository import UserRepository

logger = logging.getLogger("penguwave")


class SeedUser(BaseModel):
    """One entry of the seed file. It holds an argon2id hash, never a password, and is validated
    like any other input: unknown fields, roles or statuses stop the app from starting."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    email: EmailStr
    role: Role
    status: UserStatus
    password_hash: str = Field(pattern=r"^\$argon2id\$")
    must_change_password: bool = False


class Seeder:
    """Loads the demo users from the seed file (data/seed_users.json) into an empty database, only
    when PENGUWAVE_SEED_DEMO_USERS=true. Their IDs match the `userId` owners in mock_events.json,
    and their passwords are listed in the README: they are public, for local testing only."""

    def __init__(self, database: Database, settings: Settings):
        self._database = database
        self._enabled = settings.seed_demo_users
        self._file: Path = settings.seed_users_file

    def seed_if_empty(self) -> None:
        if not self._enabled:
            return
        # Validate the whole file before touching the database.
        entries = TypeAdapter(list[SeedUser]).validate_python(json.loads(self._file.read_text(encoding="utf-8")))
        with self._database.session() as session:
            users = UserRepository(session)
            if users.count():
                return
            now = datetime.now(UTC)
            for entry in entries:
                users.add(User(**entry.model_dump(exclude={"email"}), email=entry.email.lower(), created_at=now))
        logger.info("Seeded %d demo users from %s", len(entries), self._file.name)
