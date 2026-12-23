"""Le cache d'xauth n'est jamais rangé par organisation.

Sous xcore, avec `tenancy.isolate_cache`, le cache remis à un plugin range chaque clé sous l'organisation de la requête en cours. Or tout ce qu'xauth y
garde parle d'un COMPTE, d'un jeton ou d'une adresse, jamais d'une organisation : une session fermée, un compteur de tentatives, un lien de
réinitialisation, un aller-retour OAuth. Rangé par organisation :

- une session fermée depuis une organisation restait ouverte dans les autres, et la première porte d'xcore — son `TenantMiddleware`, qui décode le jeton
  avant de connaître l'organisation — ne voyait jamais une fermeture ;
- les tentatives de connexion se comptaient par organisation : présenter le jeton d'une autre organisation ouvrait un compteur neuf ;
- un lien de réinitialisation demandé avec une session ouverte ne se retrouvait plus, ouvert sans elle.

Tout se range donc sous UN espace, celui que lit la première porte, quelle que soit la requête qui écrit ou qui demande.
"""

from __future__ import annotations

import contextlib
from typing import Any, Iterator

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


class AccountWide:
    """Le cache de l'hôte, lu et écrit sous le même espace pour toutes les organisations. Ses erreurs sortent telles quelles."""

    def __init__(self, cache: Any) -> None:
        self._cache = cache

    async def get(self, key: str) -> Any:
        with _everywhere():
            return await self._cache.get(key)

    async def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        with _everywhere():
            await self._cache.set(key, value, ttl=ttl)

    async def delete(self, key: str) -> Any:
        with _everywhere():
            return await self._cache.delete(key)


def account_wide(cache: Any) -> Any:
    """Ce cache, pour xauth. Sans cache il n'y a rien à ranger ; déjà commun, il le reste."""
    return cache if cache is None or isinstance(cache, AccountWide) else AccountWide(cache)
