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
        return user.is_admin or event.userId == user.id
