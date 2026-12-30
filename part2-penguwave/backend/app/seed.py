import logging
import secrets
from datetime import UTC, datetime

from pydantic import SecretStr

from app.config import Settings
from app.database import Database
from app.domain.enums import Role, UserStatus
from app.domain.models import User
from app.repositories.user_repository import UserRepository
from app.services.password_hasher import PasswordHasher

logger = logging.getLogger("penguwave")


class Seeder:
    """Creates the demo users on an empty database. Their IDs match the `userId` owners in
    mock_events.json. Passwords come from env vars or are generated and printed once — no
    credential is ever stored in the repository."""

    DEMO_USERS = (
        ("usr-001", "admin@penguwave.io", Role.ADMIN, UserStatus.ACTIVE, "seed_admin_password"),
        ("usr-002", "analyst@penguwave.io", Role.ANALYST, UserStatus.ACTIVE, "seed_analyst_password"),
        ("usr-003", "viewer@penguwave.io", Role.VIEWER, UserStatus.DISABLED, "seed_viewer_password"),
    )

    def __init__(self, database: Database, hasher: PasswordHasher, settings: Settings):
        self._database = database
        self._hasher = hasher
        self._settings = settings

    def seed_if_empty(self) -> None:
        with self._database.session() as session:
            users = UserRepository(session)
            if users.count():
                return
            generated = []
            for user_id, email, role, status, setting in self.DEMO_USERS:
                configured: SecretStr | None = getattr(self._settings, setting)
                password = configured.get_secret_value() if configured else secrets.token_urlsafe(12)
                if not configured:
                    generated.append(f"  {email:<24} {password}  ({role}, {status})")
                users.add(
                    User(
                        id=user_id,
                        email=email,
                        password_hash=self._hasher.hash(password),
                        role=role,
                        status=status,
                        created_at=datetime.now(UTC),
                    )
                )
        if generated:
            # Printed (not logged) so the passwords don't end up in log aggregation.
            print("Seeded demo users. Generated passwords are shown only this once:", *generated, sep="\n")
        logger.info("Seeded %d demo users", len(self.DEMO_USERS))
