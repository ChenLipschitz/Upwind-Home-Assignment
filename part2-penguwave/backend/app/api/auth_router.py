from fastapi import APIRouter, Request, Response

from app.api.dependencies import AuthServiceDep, ContainerDep, CurrentUser, SessionTokenDep
from app.domain.schemas import LoginRequest, LoginResponse, Message, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])

COOKIE_PATH = "/api"


@router.post("/login")
def login(
    body: LoginRequest, request: Request, response: Response, auth: AuthServiceDep, container: ContainerDep
) -> LoginResponse:
    client_ip = request.client.host if request.client else "unknown"
    token, user = auth.login(body.email, body.password, client_ip)
    settings = container.settings
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=settings.session_absolute_hours * 3600,
        path=COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )
    return LoginResponse(user=UserOut.model_validate(user))


@router.post("/logout")
def logout(response: Response, auth: AuthServiceDep, token: SessionTokenDep, container: ContainerDep) -> Message:
    auth.logout(token)
    response.delete_cookie(
        container.settings.session_cookie_name,
        path=COOKIE_PATH,
        httponly=True,
        secure=container.settings.cookie_secure,
        samesite="strict",
    )
    return Message(message="Logged out")


@router.get("/me")
def me(user: CurrentUser) -> UserOut:
    return UserOut.model_validate(user)
