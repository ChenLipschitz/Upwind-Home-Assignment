from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session as DbSession

from app.container import Container
from app.domain.errors import AppError, ForbiddenError
from app.domain.models import User
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.services.audit_log import AuditLog
from app.services.auth_service import AuthService
from app.services.event_service import EventService
from app.services.user_service import UserService


def get_container(request: Request) -> Container:
    return request.app.state.container


ContainerDep = Annotated[Container, Depends(get_container)]
# FastAPI caches a dependency per request, so get_db and every service of one request share this
# one AuditLog: the services record entries, get_db writes them once the outcome is known.
AuditDep = Annotated[AuditLog, Depends(AuditLog)]


def get_db(container: ContainerDep, audit: AuditDep) -> Iterator[DbSession]:
    """One transaction per request: committed on success, rolled back on any error. Audit entries
    are written after the outcome is known, so "success" means the change was committed."""
    try:
        with container.database.session() as session:
            yield session
    except AppError as exc:
        audit.flush_rejected(exc.status_code, exc.message)
        raise
    except Exception:
        audit.flush("error")
        raise
    audit.flush("success")


# scope="function": commit before the response is sent, so a failed commit is never reported as success.
DbDep = Annotated[DbSession, Depends(get_db, scope="function")]


def get_auth_service(container: ContainerDep, db: DbDep, audit: AuditDep) -> AuthService:
    return AuthService(
        UserRepository(db),
        SessionRepository(db),
        container.hasher,
        container.limiter,
        container.device_cookies,
        audit,
        container.settings,
    )


def get_user_service(container: ContainerDep, db: DbDep, audit: AuditDep) -> UserService:
    return UserService(UserRepository(db), SessionRepository(db), container.hasher, audit)


def get_event_service(container: ContainerDep, audit: AuditDep) -> EventService:
    return EventService(container.events, container.policy, audit)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
UserServiceDep = Annotated[UserService, Depends(get_user_service)]
EventServiceDep = Annotated[EventService, Depends(get_event_service)]


def get_session_token(request: Request, container: ContainerDep) -> str | None:
    return request.cookies.get(container.settings.session_cookie_name)


SessionTokenDep = Annotated[str | None, Depends(get_session_token)]


def get_signed_in_user(auth: AuthServiceDep, token: SessionTokenDep, db: DbDep) -> User:
    """The session check is its own short transaction, committed before the endpoint runs: a
    refreshed last-seen time survives even if the request then fails, and the deletion of an
    expired or revoked session is kept even though the request answers 401."""
    try:
        return auth.authenticate(token)
    finally:
        db.commit()


# Any valid session, even one whose user must still replace an admin-chosen password. Only for
# the routes that make that possible: who am I, and change my password.
SignedInUser = Annotated[User, Depends(get_signed_in_user)]

PASSWORD_CHANGE_REQUIRED = "Change your password to continue"


def get_current_user(user: SignedInUser) -> User:
    if user.must_change_password:
        raise ForbiddenError(PASSWORD_CHANGE_REQUIRED)
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_admin(user: CurrentUser, container: ContainerDep, request: Request, audit: AuditDep) -> User:
    try:
        container.policy.require_admin(user)
    except ForbiddenError:
        # The route template (/api/users/{user_id}), not the raw URL: the client controls the URL.
        route = getattr(request.scope.get("route"), "path", "?")
        audit.denied("admin_route", user.id, role=user.role, request=f"{request.method} {route}")
        raise
    return user


AdminUser = Annotated[User, Depends(require_admin)]
