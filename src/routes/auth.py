from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from xcore.kernel.api import AuthPayload, get_current_user

from ..schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    SelectTenantRequest,
    SetupCreateRequest,
    SetupJoinRequest,
    TokenResponse,
    UserResponse,
)
from ..services.auth import (
    AuthenticationService,
    OnboardingService,
    RegistrationService,
    SessionService,
)
from ..services.email import AuthEmailService
from ..services.events import XAuthEvents
from ..services.token import TokenService
from ..utils.http import get_client_ip
from ..utils.rate_limit import RateLimiter


def auth_router(
    db,
    token_service: TokenService,
    email_service: AuthEmailService,
    events: XAuthEvents | None = None,
    cache=None,
    user_role_name: str = "user",
    # Le nom du rôle d'administration de la PLATEFORME (seed). Il ne doit JAMAIS servir à donner un rôle à qui crée
    # son organisation : celui-là reçoit `tenant_admin` (voir `/setup/create` plus bas).
    admin_role_name: str = "admin",
) -> APIRouter:
    router = APIRouter(tags=["auth"])

    _rl_login    = RateLimiter(cache, max_calls=5,  period=60).for_route("login")
    _rl_register = RateLimiter(cache, max_calls=3,  period=60).for_route("register")
    _rl_refresh  = RateLimiter(cache, max_calls=15, period=60).for_route("refresh")

    REFRESH_COOKIE = "xauth_refresh"
    REFRESH_PATH = "/"

    def _set_refresh_cookie(response: Response, token: str | None, *, max_days: int = 30) -> None:
        if token:
            response.set_cookie(
                key=REFRESH_COOKIE,
                value=token,
                httponly=True,
                secure=False,
                samesite="lax",
                path=REFRESH_PATH,
                max_age=max_days * 24 * 3600,
            )
        else:
            response.delete_cookie(key=REFRESH_COOKIE, path=REFRESH_PATH)

    def _refresh_from(request: Request, body_token: str | None) -> str:
        token = (body_token or "").strip() or (request.cookies.get(REFRESH_COOKIE) or "").strip()
        if not token:
            raise HTTPException(status_code=401, detail="Missing refresh token")
        return token

    def _token_response(result: dict[str, Any], *, max_days: int = 30) -> JSONResponse:
        # Le refresh token reste dans le corps pour les clients natifs (Tauri/CLI) ;
        # le navigateur web l'ignore et s'appuie sur le cookie HttpOnly posé ci-dessous.
        refresh = result.get("refresh_token")
        response = JSONResponse(content=result)
        _set_refresh_cookie(response, refresh, max_days=max_days)
        if result.get("access_token"):
            response.set_cookie(
                key="access_token",
                value=result["access_token"],
                httponly=True,
                secure=False,
                samesite="lax",
                path=REFRESH_PATH,
                max_age=1800,
            )
        return response


    @router.post(
        "/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED
    )
    async def register(body: RegisterRequest, _rl: None = Depends(_rl_register)):
        async with db.session() as session:
            svc = RegistrationService(session, token_service, events)
            try:
                user = await svc.register(
                    email=body.email,
                    password=body.password,
                    username=body.username,
                )
                await session.commit()
                await session.refresh(user)
                email_service.auth.queue_template(
                    to=user.email,
                    subject=f"Bienvenue sur {email_service.auth.app_name}",
                    template="welcome",
                    context={
                        "username": user.username or user.email,
                        # Lien WEB vers la page de connexion du Desk (jamais un deep-link `erp://`).
                        "login_url": f"{email_service.auth.desk_url}#/login",
                    },
                )
                return user
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/login", response_model=TokenResponse)
    async def login(body: LoginRequest, request: Request, _rl: None = Depends(_rl_login)):
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = AuthenticationService(session, token_service, events, cache=cache)
            try:
                result = await svc.login(
                    identifier=body.identifier,
                    password=body.password,
                    tenant_id=body.tenant_id,
                    ip_address=ip,
                    device_fingerprint=body.device_fingerprint,
                )
                await session.commit()
                return _token_response(result, max_days=token_service.refresh_expire)
            except ValueError as exc:
                raise HTTPException(status_code=401, detail=str(exc))

    @router.post("/refresh", response_model=TokenResponse)
    async def refresh(body: RefreshRequest, request: Request, _rl: None = Depends(_rl_refresh)):
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = SessionService(session, token_service, events, cache=cache)
            try:
                result = await svc.refresh(
                    refresh_token=_refresh_from(request, body.refresh_token), ip_address=ip
                )
                await session.commit()
                return _token_response(result, max_days=token_service.refresh_expire)
            except ValueError as exc:
                raise HTTPException(status_code=401, detail=str(exc))

    @router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
    async def logout(body: LogoutRequest, request: Request):
        async with db.session() as session:
            svc = SessionService(session, token_service, events, cache=cache)
            token = (body.refresh_token or "").strip() or (request.cookies.get(REFRESH_COOKIE) or "").strip()
            if token:
                await svc.logout(token)
                await session.commit()
        response = Response(status_code=status.HTTP_204_NO_CONTENT)
        _set_refresh_cookie(response, None)
        response.delete_cookie(key="access_token", path=REFRESH_PATH)
        return response

    @router.post("/setup/create", response_model=TokenResponse)
    async def setup_create(body: SetupCreateRequest, request: Request):
        ip = get_client_ip(request)
        async with db.session() as session:
            # Celui qui crée son organisation reçoit `tenant_admin` (le défaut du service), JAMAIS le rôle `admin` de
            # la plateforme : la seed garnit ce dernier de TOUTES les permissions, `admin:*` comprise
            # (`services/seed.seed_admin_role`). En passant `admin_role_name` ici, n'importe quel compte qui
            # s'inscrivait puis créait une organisation devenait administrateur de la PLATEFORME. `POST /tenants/`,
            # l'autre chemin de création, cherchait déjà `tenant_admin` nommément.
            svc = OnboardingService(session, token_service, events)
            try:
                result = await svc.setup_create_tenant(
                    refresh_token=_refresh_from(request, body.refresh_token),
                    name=body.name,
                    slug=body.slug,
                    ip_address=ip,
                )
                await session.commit()
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

        if events and result.get("tenant_id"):
            await events.tenant_created(
                result["tenant_id"], result["user_id"], body.slug
            )
        return _token_response(result, max_days=token_service.refresh_expire)

    @router.post("/setup/join", response_model=TokenResponse)
    async def setup_join(body: SetupJoinRequest, request: Request):
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = OnboardingService(session, token_service, events)
            try:
                result = await svc.setup_join_tenant(
                    refresh_token=_refresh_from(request, body.refresh_token),
                    invite_token=body.invite_token,
                    ip_address=ip,
                )
                await session.commit()
                return _token_response(result, max_days=token_service.refresh_expire)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/select-tenant", response_model=TokenResponse)
    async def select_tenant(body: SelectTenantRequest, request: Request):
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = AuthenticationService(session, token_service, events)
            try:
                result = await svc.select_tenant(
                    refresh_token=_refresh_from(request, body.refresh_token),
                    tenant_id=body.tenant_id,
                    ip_address=ip,
                )
                await session.commit()
                return _token_response(result, max_days=token_service.refresh_expire)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

    @router.get("/me", response_model=UserResponse)
    async def me(current_user: AuthPayload = Depends(get_current_user)):
        from ..repositories.user import UserRepository

        async with db.session() as session:
            repo = UserRepository(session)
            user = await repo.get(current_user["sub"])
            if user is None:
                raise HTTPException(status_code=404, detail="User not found")
            return user

    return router
