from __future__ import annotations

import contextlib
import time
from contextvars import ContextVar
from typing import Any

from xcore.kernel.api.auth import AuthPayload
from xcore.sdk import get_logger

from .services.auth.closed import ClosedTokens
from .services.token import TokenService
from .repositories.user import UserRepository

logger = get_logger("xauth.backend")

# xcore décode le jeton DEUX fois par requête : son `TenantMiddleware`, pour lier la requête à une organisation, puis la route (`get_current_user`). Chaque
# fois par les deux mêmes appels, à la suite : `extract_token(request)`, puis `decode_token(token)`. Le premier retient donc la requête pour le second, qui
# range sur ELLE (`request.state`, que les deux portes partagent) le compte, ses rôles et ses permissions : la seconde porte les y reprend au lieu de relire
# la base. Rien ne passe d'une requête à l'autre, et la signature, l'expiration et la fermeture du jeton sont revérifiées à chaque porte.
_ASKED: ContextVar[Any | None] = ContextVar("xauth_asked", default=None)  # la requête dont on vient d'extraire un jeton
SAME_REQUEST = 2.0  # secondes : une requête qui dure (un flux) redemande, elle ne garde pas ses droits


_KNOWN = "xauth_identity"  # sur `request.state` : (jeton, instant, identité)


def _own(payload: AuthPayload) -> AuthPayload:
    """Chaque porte reçoit SA copie : ce que l'une y ajoute ou en retire ne change rien pour l'autre."""
    return AuthPayload(sub=payload["sub"], roles=list(payload["roles"]), permissions=list(payload["permissions"]), user=dict(payload["user"]))


class XAuthBackend:
    """
    Implémentation concrète du protocole AuthBackend de Xcore.

    Le protocole exige trois méthodes async :
        extract_token(request: RequestAdapter) -> str | None
        decode_token(token: str)              -> AuthPayload | None
        has_permission(payload, permission)   -> bool

    RequestAdapter expose : headers, cookies, query_params
    On cherche le token dans cet ordre :
        1. Authorization: Bearer <token>   (header standard)
        2. Cookie: access_token=<token>    (SPA same-site)
        3. ?access_token=<token>           (WebSocket / lien signé)
    """

    def __init__(self, token_service: TokenService, db: Any, cache: Any) -> None:
        self._token = token_service
        self._db = db
        self._cache = cache
        self._closed = ClosedTokens(cache, token_service.access_expire)

    # ── Protocol AuthBackend ──────────────────────────────────────────────────

    async def extract_token(self, request: Any) -> str | None:
        token = self._token_of(request)
        _ASKED.set(request if token else None)
        return token

    @staticmethod
    def _token_of(request: Any) -> str | None:
        # 1. Authorization header
        auth: str = request.headers.get("authorization") or request.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            return auth[7:].strip() or None

        # 2. Cookie
        token = request.cookies.get("access_token")
        if token:
            return token

        # 3. Query param (WebSocket, liens signés)
        token = request.query_params.get("access_token")
        if token:
            logger.warning("Token transmitted via query param (insecure)")
        return token or None

    async def decode_token(self, token: str) -> AuthPayload | None:
        state = getattr(_ASKED.get(), "state", None)
        _ASKED.set(None)  # une extraction, un décodage : appelé seul, sans requête, il relit toujours la base
        try:
            claims = self._token.verify_access_token(token)
        except ValueError:
            return None

        user_id: str = claims["sub"]
        try:
            if await self._closed.refuses(claims):  # sa session est fermée, ou toutes celles du compte (`SessionService.close_all`)
                return None
        except Exception:
            logger.exception("JTI blacklist cache check failed, rejecting token")
            return None
        known = getattr(state, _KNOWN, None)
        if known is not None and known[0] == token and time.monotonic() - known[1] < SAME_REQUEST:
            return _own(known[2])
        tenant_id: str | None = claims.get("tenant_id")
        permissions: list[str] = []

        roles: list[str] = []
        with contextlib.suppress(Exception):
            async with self._db.session() as session:
                from .repositories.user import TenantMemberRepository
                if not tenant_id:
                    member_repo = TenantMemberRepository(session)
                    # Une session ouverte sans organisation, qui vient d'accepter une invitation. Jamais celle où il est désactivé.
                    active = [m for m in await member_repo.get_memberships_for_user(user_id) if m.user_tenant_status]
                    if active:
                        tenant_id = active[0].tenant_id

                if tenant_id:
                    from .services.rbac import MemberRoleService, PermissionService

                    perm_svc = PermissionService(session, cache=self._cache)
                    permissions = await perm_svc.get_permissions_for_user(user_id, tenant_id)
                    member_svc = MemberRoleService(session, cache=self._cache)
                    roles = await member_svc.get_roles_for_user(user_id, tenant_id)
        async with self._db.session() as session:
            user_repo = UserRepository(session)
            user = await user_repo.get(user_id)
            if user is None or not user.is_active:
                return None

        payload = AuthPayload(
            sub=user_id,
            roles=roles,
            permissions=permissions,
            user={
                "email": user.email,
                "tenant_id": tenant_id
            },
        )
        if state is not None:
            with contextlib.suppress(Exception):  # une requête d'un autre genre, sans `state` où ranger : la porte suivante recalculera
                setattr(state, _KNOWN, (token, time.monotonic(), _own(payload)))
        return payload

    async def has_permission(self, payload: AuthPayload, permission: str) -> bool:
        return permission in set(payload.get("permissions", []))
