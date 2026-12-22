from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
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
from ..utils.cookies import SessionCookies
from ..utils.http import get_client_ip
from ..utils.rate_limit import RateLimiter


def auth_router(
    db,
    token_service: TokenService,
    email_service: AuthEmailService,
    cookies: SessionCookies,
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
                return cookies.opened(request, "/login", result)
            except ValueError as exc:
                await session.commit()  # l'échec est inscrit au journal d'audit : sortir par une exception l'effacerait avec la transaction
                raise HTTPException(status_code=401, detail=str(exc))

    @router.post("/refresh", response_model=TokenResponse)
    async def refresh(request: Request, body: RefreshRequest | None = None, _rl: None = Depends(_rl_refresh)):
        # Le corps est facultatif : le navigateur web se présente avec son cookie HttpOnly.
        token, by_cookie = cookies.refresh_token(request, body.refresh_token if body else None)
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = SessionService(session, token_service, events, cache=cache)
            try:
                result = await svc.refresh(refresh_token=token, ip_address=ip)
                await session.commit()
                return cookies.opened(request, "/refresh", result, by_cookie=by_cookie)
            except ValueError as exc:
                await session.commit()  # une session refusée ici (expirée, membre désactivé) est fermée pour de bon
                raise HTTPException(status_code=401, detail=str(exc))

    @router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
    async def logout(request: Request, body: LogoutRequest | None = None):
        """Idempotent : sans jeton, ou avec un jeton inconnu, expiré ou déjà fermé, la réponse est la même (204) et les cookies s'effacent."""
        try:
            token, _ = cookies.refresh_token(request, body.refresh_token if body else None)
        except HTTPException:
            token = None
        if token:
            async with db.session() as session:
                await SessionService(session, token_service, events, cache=cache).logout(token)
                await session.commit()
        return cookies.closed(request, "/logout", Response(status_code=status.HTTP_204_NO_CONTENT))

    @router.post("/setup/create", response_model=TokenResponse)
    async def setup_create(body: SetupCreateRequest, request: Request):
        token, by_cookie = cookies.refresh_token(request, body.refresh_token)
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
                    refresh_token=token,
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
        return cookies.opened(request, "/setup/create", result, by_cookie=by_cookie)

    @router.post("/setup/join", response_model=TokenResponse)
    async def setup_join(body: SetupJoinRequest, request: Request):
        token, by_cookie = cookies.refresh_token(request, body.refresh_token)
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = OnboardingService(session, token_service, events)
            try:
                result = await svc.setup_join_tenant(
                    refresh_token=token,
                    invite_token=body.invite_token,
                    ip_address=ip,
                )
                await session.commit()
                return cookies.opened(request, "/setup/join", result, by_cookie=by_cookie)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/select-tenant", response_model=TokenResponse)
    async def select_tenant(body: SelectTenantRequest, request: Request):
        token, by_cookie = cookies.refresh_token(request, body.refresh_token)
        ip = get_client_ip(request)
        async with db.session() as session:
            svc = AuthenticationService(session, token_service, events)
            try:
                result = await svc.select_tenant(
                    refresh_token=token,
                    tenant_id=body.tenant_id,
                    ip_address=ip,
                )
                await session.commit()
                return cookies.opened(request, "/select-tenant", result, by_cookie=by_cookie)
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
