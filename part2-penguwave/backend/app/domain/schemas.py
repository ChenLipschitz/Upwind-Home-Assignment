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


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: Role
    status: UserStatus


class LoginResponse(BaseModel):
    user: UserOut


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
    tags: list[str]
    userId: str
