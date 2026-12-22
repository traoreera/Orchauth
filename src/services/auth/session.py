from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from xcore.sdk import get_logger

from ...models.session import Session
from ...repositories.session import SessionRepository
from ...repositories.user import TenantMemberRepository
from ..audit import AuditService
from ..events import XAuthEvents
from ..token import TokenService
from .password import _JTI_BLACKLIST_PREFIX, _VALID_AFTER_PREFIX

logger = get_logger(__name__)


class SessionService:
    def __init__(
        self,
        session: AsyncSession,
        token_service: TokenService,
        events: XAuthEvents | None = None,
        cache: Any = None,
    ) -> None:
        self._session = session
        self._token = token_service
        self._events = events
        self._cache = cache

    async def open_session(self, refresh_token: str) -> Session:
        """La session de ce jeton, si elle vaut encore quelque chose : ouverte, pas expirée, et d'un compte qui n'est pas suspendu. Le seul endroit où
        cela se juge ; ce qu'on peut en faire (renouveler, choisir, créer) reste à l'appelant."""
        session = await SessionRepository(self._session).get_by_refresh_token(self._token.hash_token(refresh_token))
        if session is None:
            raise ValueError("Invalid or expired refresh token")
        expires = session.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        refused = None
        if expires < datetime.now(tz=timezone.utc):
            refused = "Refresh token expired"
        elif not session.user.is_active:
            refused = "Account is inactive"
        if refused:
            session.is_revoked = True
            await self._session.flush()
            logger.warning("Session refused for user %s: %s", session.user_id, refused)
            raise ValueError(refused)
        return session

    async def refresh(
        self, refresh_token: str, ip_address: Optional[str] = None
    ) -> dict[str, Any]:
        session_repo = SessionRepository(self._session)
        session = await self.open_session(refresh_token)
        await self._refuse_unproved_second_factor(session)

        if session.tenant_id is not None:
            # Un membre désactivé DANS cette organisation ne renouvelle plus sa session ici (la connexion le refusait déjà) :
            # sinon une session ouverte avant la désactivation reste valable tant qu'on la rafraîchit.
            if await TenantMemberRepository(self._session).get_active_membership(session.user_id, session.tenant_id) is None:
                session.is_revoked = True
                await self._session.flush()
                logger.warning("Refresh refused: user %s not active in tenant %s", session.user_id, session.tenant_id)
                raise ValueError("Your account is desactivate on this organisation")

        if not await session_repo.consume(session):
            raise ValueError("Invalid or expired refresh token")

        new_refresh_plain = self._token.create_refresh_token()
        new_refresh_hashed = self._token.hash_token(new_refresh_plain)

        access_token, jti = self._token.create_access_token(
            user_id=session.user_id, tenant_id=session.tenant_id, email=session.user.email
        )

        new_session = Session.build(
            user_id=session.user_id,
            tenant_id=session.tenant_id,
            refresh_token=new_refresh_hashed,
            device_fingerprint=session.device_fingerprint,
            ip_address=ip_address or session.ip_address,
            expires_at=datetime.now(tz=timezone.utc)
            + timedelta(days=self._token.refresh_expire),
            last_jti=jti,
        )
        await session_repo.save(new_session)

        if self._events:
            await self._events.session_refreshed(
                user_id=session.user_id, tenant_id=session.tenant_id
            )

        logger.info("Session refreshed: user=%s tenant=%s", session.user_id, session.tenant_id)

        return {
            "access_token": access_token,
            "refresh_token": new_refresh_plain,
            "token_type": "bearer",
        }

    async def logout(self, refresh_token: str) -> None:
        """Ferme CETTE session et son dernier jeton d'accès. Un jeton d'accès d'avant le dernier renouvellement vit jusqu'à son expiration (15 minutes par
        défaut) : couper tous les jetons du compte, comme `close_all`, fermerait aussi ses autres appareils."""
        hashed = self._token.hash_token(refresh_token)
        session_repo = SessionRepository(self._session)
        session = await session_repo.get_by_refresh_token(hashed)
        if session:
            audit = AuditService(self._session)
            await audit.log_event(
                action="logout",
                user_id=session.user_id,
                tenant_id=session.tenant_id,
                resource="session",
                resource_id=session.id,
            )
            logger.info("User logged out: user=%s tenant=%s", session.user_id, session.tenant_id)
            if self._cache and session.last_jti:
                ttl = self._token.access_expire * 60 + 30
                await self._cache.set(
                    f"{_JTI_BLACKLIST_PREFIX}{session.last_jti}", "1", ttl=ttl
                )
            session.is_revoked = True
            await self._session.flush()
            if self._events:
                await self._events.user_logout(user_id=session.user_id)

    async def resolve_pending_session(self, refresh_token: str) -> Session:
        session = await self.open_session(refresh_token)
        await self._refuse_unproved_second_factor(session)
        return session

    async def _refuse_unproved_second_factor(self, session: Session) -> None:
        """Une session « en attente » (plusieurs organisations, choix à faire) naît du seul MOT DE PASSE : aucun jeton d'accès n'en est sorti (`last_jti`
        vide). Pour un compte à double authentification, elle ne mène qu'à `select-tenant`, qui pose le défi ; la rafraîchir, ou créer une organisation
        avec, donnait un jeton d'accès sans jamais demander le second facteur. Sans aucune organisation il n'y a pas de défi à passer : rien ne change."""
        if session.last_jti is None and session.user.mfa_enabled:
            if await TenantMemberRepository(self._session).get_memberships_for_user(session.user_id):
                logger.warning("Refused: second factor not proved for user %s", session.user_id)
                raise ValueError("Double authentification requise : choisissez votre organisation, puis donnez votre code")

    async def close_all(self, user_id: str) -> set[str]:
        """Ferme toutes les sessions d'un compte, et TOUS ses jetons d'accès : le dernier de chaque session passe en liste noire, et ceux d'avant un
        renouvellement, dont plus aucune session ne garde trace, sont refusés sur leur date (`iat`, en secondes entières : la connexion qui suit dans la même
        seconde reste bonne). Rend les jetons de rafraîchissement (hachés) des sessions fermées. L'appelant valide la transaction."""
        repo = SessionRepository(self._session)
        sessions = await repo.get_active_sessions_for_user(user_id)
        if self._cache:
            ttl = self._token.access_expire * 60 + 30
            await self._cache.set(f"{_VALID_AFTER_PREFIX}{user_id}", str(int(datetime.now(tz=timezone.utc).timestamp())), ttl=ttl)
            for s in sessions:
                if s.last_jti:
                    await self._cache.set(f"{_JTI_BLACKLIST_PREFIX}{s.last_jti}", "1", ttl=ttl)
        await repo.revoke_all_for_user(user_id)
        return {s.refresh_token for s in sessions}
