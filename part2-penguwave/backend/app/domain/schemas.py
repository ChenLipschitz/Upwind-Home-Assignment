"""Request/response shapes. Every request model forbids unknown fields (no mass assignment), and no
response model has a password field, so a hash can never be serialised by mistake."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.domain.enums import Role, Severity, UserStatus

PASSWORD_MIN, PASSWORD_MAX = 12, 128


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(RequestModel):
    email: EmailStr
    # Login only bounds the length; the policy is applied when passwords are set.
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)


class UserCreate(RequestModel):
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)
    role: Role


class UserUpdate(RequestModel):
    role: Role | None = None
    status: UserStatus | None = None


class PasswordChange(RequestModel):
    """A user changing their own password: proves they know the current one."""

    current_password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    new_password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)


class PasswordReset(RequestModel):
    """An admin setting a temporary password; the user must replace it at their next login."""

    password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: Role
    status: UserStatus
    must_change_password: bool


class LoginResponse(BaseModel):
    user: UserOut


class Page(RequestModel):
    """Pagination query: ?limit=&offset=. The total is returned in the X-Total-Count header."""

    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0, le=1_000_000)


class EventQuery(Page):
    severity: Severity | None = None
    # Searched server-side (title, description, asset hostname), so it covers every visible event.
    q: str | None = Field(default=None, max_length=200)


class Message(BaseModel):
    message: str


class Event(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    timestamp: datetime
    severity: Severity
    title: str
    description: str
    assetHostname: str
    assetIp: str
    sourceIp: str
    tags: tuple[str, ...]
    userId: str
