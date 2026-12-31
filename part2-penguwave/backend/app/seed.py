import logging
import secrets
from datetime import UTC, datetime

from app.config import Settings
from app.database import Database
from app.domain.enums import Role, UserStatus
from app.domain.models import User
from app.domain.schemas import PASSWORD_MIN
from app.repositories.user_repository import UserRepository
from app.services.password_hasher import PasswordHasher

logger = logging.getLogger("penguwave")


class Seeder:
    """Creates the demo users on an empty database. Their IDs match the `userId` owners in
    mock_events.json. Passwords come from env vars or are generated and printed once — no
    credential is ever stored in the repository."""

    def __init__(self, database: Database, hasher: PasswordHasher, settings: Settings):
        self._database = database
        self._hasher = hasher
        self._enabled = settings.seed_demo_users
        self._demo_users = (
            ("usr-001", "admin@penguwave.io", Role.ADMIN, UserStatus.ACTIVE, settings.seed_admin_password),
            ("usr-002", "analyst@penguwave.io", Role.ANALYST, UserStatus.ACTIVE, settings.seed_analyst_password),
            ("usr-003", "viewer@penguwave.io", Role.VIEWER, UserStatus.DISABLED, settings.seed_viewer_password),
        )

    def seed_if_empty(self) -> None:
        if not self._enabled:
            return
        for _, email, _, _, configured in self._demo_users:
            if configured and len(configured.get_secret_value()) < PASSWORD_MIN:
                raise ValueError(f"Seed password for {email} must have at least {PASSWORD_MIN} characters")
        with self._database.session() as session:
            users = UserRepository(session)
            if users.count():
                return
            generated = []
            for user_id, email, role, status, configured in self._demo_users:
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
                        # A generated password was printed to a console or log: replace it at first login.
                        must_change_password=not configured,
                    )
                )
        if generated:
            # Printed to the console once, for local development. In a container stdout *is* the
            # log stream, which is one reason the seeder is off unless PENGUWAVE_SEED_DEMO_USERS=true.
            print("Seeded demo users. Generated passwords are shown only this once:", *generated, sep="\n")
        logger.info("Seeded %d demo users", len(self._demo_users))
