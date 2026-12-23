"""Les jetons d'accès fermés avant leur expiration : une liste par jeton (`jti`), et une date par compte.

Un jeton fermé l'est PARTOUT. Sous xcore, avec `tenancy.isolate_cache`, le cache remis à un plugin range chaque clé sous l'organisation de la requête en
cours. Écrites telles quelles, ces clés n'étaient donc relues que par les requêtes de la MÊME organisation : « fermer toutes mes sessions » depuis une
organisation laissait vivre, jusqu'à son expiration, le jeton d'accès ouvert dans une autre ; et la première porte d'xcore — son `TenantMiddleware`, qui
décode le jeton avant de connaître l'organisation — ne voyait jamais une session fermée, si bien qu'une route qui se contente de ce premier décodage
acceptait un jeton déconnecté. Elles se rangent ici sous UN seul espace, quelle que soit la requête qui ferme ou qui demande.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from typing import Any, Iterator, Mapping

from .password import _JTI_BLACKLIST_PREFIX, _VALID_AFTER_PREFIX

try:  # l'organisation de la requête en cours, d'après laquelle le cache d'xcore range ses clés
    from xcore.kernel.tenancy import _current_tenant_id as _organisation
except Exception:  # un xcore sans cloisonnement du cache : il n'y a qu'un espace
    _organisation = None

EVERYWHERE = "default"  # l'espace d'xcore tant qu'aucune organisation n'est connue : celui que lit sa première porte


@contextlib.contextmanager
def _everywhere() -> Iterator[None]:
    """Le temps d'une lecture ou d'une écriture du cache, et de rien d'autre : la requête retrouve son organisation en sortant, même sur une erreur."""
    if _organisation is None:
        yield
        return
    mark = _organisation.set(EVERYWHERE)
    try:
        yield
    finally:
        _organisation.reset(mark)


class ClosedTokens:
    def __init__(self, cache: Any, access_minutes: int) -> None:
        self._cache = cache
        self._ttl = access_minutes * 60 + 30  # d'un jeton expiré il n'y a plus rien à retenir

    async def close(self, jti: str | None) -> None:
        """Ferme UN jeton d'accès : le dernier d'une session."""
        if self._cache and jti:
            await self._put(f"{_JTI_BLACKLIST_PREFIX}{jti}", "1")

    async def close_account(self, user_id: str) -> None:
        """Ferme tous les jetons d'accès du compte émis jusqu'à cette seconde, y compris ceux d'avant un renouvellement, dont plus aucune session ne garde
        trace. `iat` est en secondes entières : la connexion qui suit dans la même seconde reste bonne."""
        if self._cache:
            await self._put(f"{_VALID_AFTER_PREFIX}{user_id}", str(int(datetime.now(tz=timezone.utc).timestamp())))

    async def refuses(self, claims: Mapping[str, Any]) -> bool:
        """Ce jeton, dont la signature et l'expiration sont déjà vérifiées, a-t-il été fermé ? Une erreur du cache sort telle quelle : à l'appelant de
        refuser, jamais de laisser passer."""
        if not self._cache:
            return False
        jti = claims.get("jti")
        if jti and await self._get(f"{_JTI_BLACKLIST_PREFIX}{jti}"):
            return True
        cut = await self._get(f"{_VALID_AFTER_PREFIX}{claims['sub']}")
        return bool(cut) and claims.get("iat", 0) < int(cut)

    async def _put(self, key: str, value: str) -> None:
        with _everywhere():
            await self._cache.set(key, value, ttl=self._ttl)

    async def _get(self, key: str) -> Any:
        with _everywhere():
            return await self._cache.get(key)
