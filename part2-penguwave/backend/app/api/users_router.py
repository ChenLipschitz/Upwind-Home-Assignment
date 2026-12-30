from fastapi import APIRouter, status

from app.api.dependencies import AdminUser, UserServiceDep
from app.domain.schemas import Message, UserCreate, UserOut, UserUpdate

# Every route requires an admin (AdminUser dependency); others get 403, anonymous 401.
router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("")
def list_users(_: AdminUser, users: UserServiceDep) -> list[UserOut]:
    return [UserOut.model_validate(user) for user in users.list()]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, actor: AdminUser, users: UserServiceDep) -> UserOut:
    return UserOut.model_validate(users.create(actor, body))


@router.patch("/{user_id}")
def update_user(user_id: str, body: UserUpdate, actor: AdminUser, users: UserServiceDep) -> UserOut:
    return UserOut.model_validate(users.update(actor, user_id, body))


@router.delete("/{user_id}")
def delete_user(user_id: str, actor: AdminUser, users: UserServiceDep) -> Message:
    users.delete(actor, user_id)
    return Message(message="User deleted")
