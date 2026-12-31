from app.domain.errors import ForbiddenError
from app.domain.models import User
from app.domain.schemas import Event


class AccessPolicy:
    """Every authorization rule in one place, so it can be read and tested on its own.

    - Admins manage users and see every event.
    - Everyone else sees only the events assigned to them (event.userId == user.id).
    """

    def require_admin(self, user: User) -> None:
        if not user.is_admin:
            raise ForbiddenError()

    def can_view_event(self, user: User, event: Event) -> bool:
        return self.event_owner_filter(user) in (None, event.userId)

    def event_owner_filter(self, user: User) -> str | None:
        """The owner a user's event queries are restricted to: None (everyone's) for admins."""
        return None if user.is_admin else user.id
