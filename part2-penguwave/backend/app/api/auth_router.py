from fastapi import APIRouter, Request, Response

from app.api.dependencies import AuthServiceDep, ContainerDep, SessionTokenDep, SignedInUser
from app.config import Settings
from app.domain.schemas import LoginRequest, LoginResponse, Message, PasswordChange, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])

COOKIE_PATH = "/api"
DEVICE_COOKIE_PATH = "/api/auth/login"  # only the login request needs it


IDLE_HEADER = "X-Session-Idle-Seconds"


def announce_idle_limit(response: Response, settings: Settings) -> None:
    """Tells the app the server's idle limit, so its own idle timer signs out at the same moment."""
    response.headers[IDLE_HEADER] = str(settings.session_idle_minutes * 60)


def cookie_flags(settings: Settings, path: str = COOKIE_PATH) -> dict:
    """The same attributes on set and delete, or browsers keep the old cookie."""
    return {"path": path, "httponly": True, "secure": settings.cookie_secure, "samesite": "strict"}


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    auth: AuthServiceDep,
    container: ContainerDep,
    previous_token: SessionTokenDep,
) -> LoginResponse:
    client_ip = request.client.host if request.client else "unknown"
    settings = container.settings
    device_cookie = request.cookies.get(settings.device_cookie_name)
    token, user, new_device_cookie = auth.login(body.email, body.password, client_ip, previous_token, device_cookie)
    response.set_cookie(
        settings.session_cookie_name, token, max_age=settings.session_absolute_hours * 3600, **cookie_flags(settings)
    )
    # Kept on logout: it is what lets this browser past a lockout that strangers caused.
    response.set_cookie(
        settings.device_cookie_name,
        new_device_cookie,
        max_age=settings.device_cookie_days * 86400,
        **cookie_flags(settings, DEVICE_COOKIE_PATH),
    )
    announce_idle_limit(response, settings)
    return LoginResponse(user=UserOut.model_validate(user))


@router.post("/logout")
def logout(response: Response, auth: AuthServiceDep, token: SessionTokenDep, container: ContainerDep) -> Message:
    auth.logout(token)
    response.delete_cookie(container.settings.session_cookie_name, **cookie_flags(container.settings))
    return Message(message="Logged out")


@router.get("/me")
def me(user: SignedInUser, response: Response, container: ContainerDep) -> UserOut:
    announce_idle_limit(response, container.settings)
    return UserOut.model_validate(user)


@router.post("/password")
def change_password(
    body: PasswordChange, request: Request, user: SignedInUser, auth: AuthServiceDep, token: SessionTokenDep
) -> UserOut:
    client_ip = request.client.host if request.client else "unknown"
    return UserOut.model_validate(auth.change_password(user, body.current_password, body.new_password, client_ip, token))
