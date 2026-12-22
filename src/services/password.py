from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession
from xcore.sdk import get_logger

logger = get_logger("xauth.password")

from ..repositories.user import UserRepository
from .auth.password import _check_password_policy, get_pwd_context
from .auth.session import SessionService
from .events import XAuthEvents
from .token import TokenService

_RESET_KEY_PREFIX = "xauth:pwd_reset:"
_RESET_TTL = 1800  # 30 minutes
_CHANGE_MARK = "change:"  # devant l'identifiant : le jeton vient du mot de passe PROVISOIRE, pas d'un e-mail


class PasswordService:
    def __init__(self, session: AsyncSession, cache: Any, events: XAuthEvents | None = None, token_service: TokenService | None = None) -> None:
        self._session = session
        self._cache = cache
        self._events = events
        self._token = token_service

    # ── Forgot password ───────────────────────────────────────────────────────

    async def create_reset_token(self, email: str) -> tuple[str, str] | None:
        """
        Génère un token de reset et le stocke en cache (TTL 30min).
        Retourne (token, adresse DU COMPTE) si l'email existe, None sinon — mais l'appelant
        ne doit PAS révéler cette distinction à l'utilisateur (anti-énumération). C'est à
        l'adresse du compte que le lien s'envoie, pas à celle qui a été tapée.
        """
        repo = UserRepository(self._session)
        user = await repo.get_by_email(email)
        if user is None or not user.is_active:
            return None

        token = secrets.token_urlsafe(48)
        await self._cache.set(
            f"{_RESET_KEY_PREFIX}{token}",
            user.id,
            ttl=_RESET_TTL,
        )
        if self._events:
            await self._events.password_reset_requested(email=user.email)
        logger.info("Password reset token created for %s", user.email)
        return token, user.email

    async def create_change_token(self, user: Any) -> str:
        """Le jeton du PREMIER changement (mot de passe provisoire) : comme celui d'un « mot de passe oublié » — même cache, même
        durée, même usage unique par `reset_password` —, mais remis à qui vient de PROUVER le mot de passe provisoire, pas
        envoyé par courriel. L'administrateur qui a créé le compte le connaît aussi : ce jeton est donc marqué, et ne vaut
        plus rien dès que le compte a cessé d'être provisoire. Sans cache il n'y a nulle part où le tenir : la connexion est refusée."""
        if self._cache is None:
            raise ValueError("Changement de mot de passe indisponible")
        token = secrets.token_urlsafe(48)
        await self._cache.set(f"{_RESET_KEY_PREFIX}{token}", f"{_CHANGE_MARK}{user.id}", ttl=_RESET_TTL)
        return token

    async def reset_password(
        self,
        *,
        token: str,
        new_password: str,
        min_length: int = 8,
        require_uppercase: bool = True,
        require_digit: bool = True,
    ) -> str:
        """Valide le token de reset, change le mot de passe, retourne l'email du user."""
        key = f"{_RESET_KEY_PREFIX}{token}"
        held = await self._cache.get(key)
        if held is None:
            raise ValueError("Token invalide ou expiré.")
        user_id = held.removeprefix(_CHANGE_MARK)

        _check_password_policy(new_password, min_length, require_uppercase, require_digit)

        repo = UserRepository(self._session)
        user = await repo.get(user_id)
        if user is None or not user.is_active:
            raise ValueError("Utilisateur introuvable ou inactif.")
        if held != user_id and not user.must_change_password:  # il a déjà choisi le sien, ou il est entré par un fournisseur externe
            raise ValueError("Token invalide ou expiré.")
        if user.must_change_password and user.hashed_password and get_pwd_context().verify(new_password, user.hashed_password):
            # « Changer » pour le même : le mot de passe provisoire, connu de qui a créé le compte, resterait le sien.
            raise ValueError("Choisissez un mot de passe différent du mot de passe provisoire.")

        user.hashed_password = get_pwd_context().hash(new_password)
        user.must_change_password = False  # il a choisi le sien : le provisoire n'existe plus
        await self._session.flush()
        if self._token is not None:
            # On réinitialise souvent parce qu'un autre s'est connecté : sa session ne doit pas survivre au nouveau mot de passe.
            await SessionService(self._session, self._token, cache=self._cache).close_all(user.id)

        await self._cache.delete(key)
        if self._events:
            await self._events.password_reset_completed(email=user.email)
        logger.info("Password reset completed for %s", user.email)
        return user.email

    # ── Change password (utilisateur authentifié) ─────────────────────────────

    async def change_password(
        self,
        user_id: str,
        current_password: str,
        new_password: str,
        min_length: int = 8,
        require_uppercase: bool = True,
        require_digit: bool = True,
    ) -> None:
        repo = UserRepository(self._session)
        user = await repo.get(user_id)
        if user is None:
            raise ValueError("Utilisateur introuvable.")

        if not user.hashed_password:
            raise ValueError(
                "Ce compte n'a pas de mot de passe. "
                "Utilisez 'Définir un mot de passe' à la place."
            )

        if not get_pwd_context().verify(current_password, user.hashed_password):
            raise ValueError("Mot de passe actuel incorrect.")

        _check_password_policy(new_password, min_length, require_uppercase, require_digit)

        if get_pwd_context().verify(new_password, user.hashed_password):
            raise ValueError("Le nouveau mot de passe doit être différent de l'actuel.")

        user.hashed_password = get_pwd_context().hash(new_password)
        user.must_change_password = False  # il a choisi le sien : le provisoire n'existe plus
        await self._session.flush()
        if self._events:
            await self._events.password_changed(user_id=user_id)
        logger.info("Password changed for user %s", user_id)

    # ── Set password (comptes OAuth sans password) ────────────────────────────

    async def set_password(
        self,
        user_id: str,
        new_password: str,
        min_length: int = 8,
        require_uppercase: bool = True,
        require_digit: bool = True,
    ) -> None:
        """Pour les utilisateurs OAuth qui n'ont pas encore de mot de passe."""
        repo = UserRepository(self._session)
        user = await repo.get(user_id)
        if user is None:
            raise ValueError("Utilisateur introuvable.")

        if user.hashed_password:
            raise ValueError(
                "Ce compte a déjà un mot de passe. Utilisez 'Changer le mot de passe'."
            )

        _check_password_policy(new_password, min_length, require_uppercase, require_digit)
        user.hashed_password = get_pwd_context().hash(new_password)
        user.must_change_password = False  # il a choisi le sien : le provisoire n'existe plus
        await self._session.flush()
        if self._events:
            await self._events.password_set(user_id=user_id)
        logger.info("Password set for user %s", user_id)


    async def verify_password(self, user_id: str, password: str) -> bool:
        """Vérifie si le mot de passe correspond à l'utilisateur."""
        repo = UserRepository(self._session)
        user = await repo.get(user_id)
        if user is None or not user.hashed_password:
            return False
        return get_pwd_context().verify(password, user.hashed_password)
