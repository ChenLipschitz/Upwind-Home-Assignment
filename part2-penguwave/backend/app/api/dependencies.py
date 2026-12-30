from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session as DbSession

from app.container import Container
from app.domain.models import User
from app.repositories.session_repository import SessionRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import AuthService
from app.services.event_service import EventService
from app.services.user_service import UserService


def get_container(request: Request) -> Container:
    return request.app.state.container


ContainerDep = Annotated[Container, Depends(get_container)]


def get_db(container: ContainerDep) -> Iterator[DbSession]:
    """One transaction per request: committed on success, rolled back on any error."""
    with container.database.session() as session:
        yield session


# scope="function": commit before the response is sent, so a failed commit is never reported as success.
DbDep = Annotated[DbSession, Depends(get_db, scope="function")]


def get_auth_service(container: ContainerDep, db: DbDep) -> AuthService:
    return AuthService(
        UserRepository(db), SessionRepository(db), container.hasher, container.limiter, container.settings
    )


def get_user_service(container: ContainerDep, db: DbDep) -> UserService:
    return UserService(UserRepository(db), SessionRepository(db), container.hasher)


def get_event_service(container: ContainerDep) -> EventService:
    return EventService(container.events, container.policy)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
UserServiceDep = Annotated[UserService, Depends(get_user_service)]
EventServiceDep = Annotated[EventService, Depends(get_event_service)]


def get_session_token(request: Request, container: ContainerDep) -> str | None:
    return request.cookies.get(container.settings.session_cookie_name)


SessionTokenDep = Annotated[str | None, Depends(get_session_token)]


def get_current_user(auth: AuthServiceDep, token: SessionTokenDep) -> User:
    return auth.authenticate(token)


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_admin(user: CurrentUser, container: ContainerDep) -> User:
    container.policy.require_admin(user)
    return user


AdminUser = Annotated[User, Depends(require_admin)]
