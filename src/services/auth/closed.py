"""Les jetons d'accès fermés avant leur expiration : une liste par jeton (`jti`), et une date par compte.

Un jeton fermé l'est PARTOUT : dans toutes les organisations du compte, et dès la première porte d'xcore (`utils/cache.py` dit pourquoi ce n'allait pas de
soi). Les trois gestes qui ferment — se déconnecter, fermer une session par son numéro, fermer toutes celles du compte — et le décodage qui demande passent
par ici, et par ici seulement.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from ...utils.cache import account_wide
from .password import _JTI_BLACKLIST_PREFIX, _VALID_AFTER_PREFIX


class ClosedTokens:
    def __init__(self, cache: Any, access_minutes: int) -> None:
        self._cache = account_wide(cache)
        self._ttl = access_minutes * 60 + 30  # d'un jeton expiré il n'y a plus rien à retenir

    async def close(self, jti: str | None) -> None:
        """Ferme UN jeton d'accès : le dernier d'une session."""
        if self._cache and jti:
            await self._cache.set(f"{_JTI_BLACKLIST_PREFIX}{jti}", "1", ttl=self._ttl)

    async def close_account(self, user_id: str) -> None:
        """Ferme tous les jetons d'accès du compte émis jusqu'à cette seconde, y compris ceux d'avant un renouvellement, dont plus aucune session ne garde
        trace. `iat` est en secondes entières : la connexion qui suit dans la même seconde reste bonne."""
        if self._cache:
            await self._cache.set(f"{_VALID_AFTER_PREFIX}{user_id}", str(int(datetime.now(tz=timezone.utc).timestamp())), ttl=self._ttl)

    async def refuses(self, claims: Mapping[str, Any]) -> bool:
        """Ce jeton, dont la signature et l'expiration sont déjà vérifiées, a-t-il été fermé ? Une erreur du cache sort telle quelle : à l'appelant de
        refuser, jamais de laisser passer."""
        if not self._cache:
            return False
        jti = claims.get("jti")
        if jti and await self._cache.get(f"{_JTI_BLACKLIST_PREFIX}{jti}"):
            return True
        cut = await self._cache.get(f"{_VALID_AFTER_PREFIX}{claims['sub']}")
        return bool(cut) and claims.get("iat", 0) < int(cut)
