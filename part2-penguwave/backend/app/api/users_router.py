from typing import Annotated

from fastapi import APIRouter, Query, Response, status

from app.api.dependencies import AdminUser, UserServiceDep
from app.domain.schemas import Message, Page, PasswordReset, UserCreate, UserOut, UserUpdate

# Every route requires an admin (AdminUser dependency); others get 403, anonymous 401.
router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("")
def list_users(_: AdminUser, users: UserServiceDep, page: Annotated[Page, Query()], response: Response) -> list[UserOut]:
    found, total = users.list(page.limit, page.offset)
    response.headers["X-Total-Count"] = str(total)
    return [UserOut.model_validate(user) for user in found]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, actor: AdminUser, users: UserServiceDep) -> UserOut:
    return UserOut.model_validate(users.create(actor, body))


@router.patch("/{user_id}")
def update_user(user_id: str, body: UserUpdate, actor: AdminUser, users: UserServiceDep) -> UserOut:
    return UserOut.model_validate(users.update(actor, user_id, body))


@router.post("/{user_id}/password")
def reset_password(user_id: str, body: PasswordReset, actor: AdminUser, users: UserServiceDep) -> UserOut:
    return UserOut.model_validate(users.reset_password(actor, user_id, body))


@router.delete("/{user_id}")
def delete_user(user_id: str, actor: AdminUser, users: UserServiceDep) -> Message:
    users.delete(actor, user_id)
    return Message(message="User deleted")
