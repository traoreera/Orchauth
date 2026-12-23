"""Un jeton d'accès fermé l'est PARTOUT : dans toutes les organisations du compte, et dès la première porte d'xcore.

Reproduit sur le vrai `TenantMiddleware` et le vrai cache par organisation d'xcore : « fermer toutes mes sessions » depuis une organisation rangeait la date
de fermeture sous CETTE organisation, et le jeton d'accès ouvert dans une autre restait bon jusqu'à son expiration — quinze minutes par défaut, pour un
geste que l'on fait justement quand on craint qu'un appareil soit entre de mauvaises mains.
"""

from datetime import datetime, timedelta

import pytest
from xcore.kernel.tenancy import _current_tenant_id

from src.services.auth.closed import ClosedTokens
from src.utils.cache import EVERYWHERE
from tests.web import add_user, bearer, login, xcore_host

FIRST_DOOR = {"error": "authentication_required", "detail": "Authentification requise."}  # ce que répond le middleware d'xcore, avant toute route


async def opened(h, user="alice", orgs=("acme", "globex")):
    """Un compte membre de plusieurs organisations, une session ouverte dans chacune."""
    await add_user(h, user, tenants=orgs)
    return {org: (await login(h, user, tenant_id=org)).json() for org in orgs}


async def sessions(h, token):
    return await h.client.get(f"{h.prefix}/auth/sessions", headers=bearer(token))


async def test_closing_every_session_from_one_organisation_closes_the_tokens_of_the_others_too(tmp_path):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        assert [(await sessions(h, mine[org]["access_token"])).status_code for org in mine] == [200, 200]

        closed = await h.client.delete(f"{h.prefix}/auth/sessions", headers=bearer(mine["acme"]["access_token"]))

        assert closed.status_code == 204
        refused = {org: await sessions(h, mine[org]["access_token"]) for org in mine}
        assert {org: r.status_code for org, r in refused.items()} == {"acme": 401, "globex": 401}
        assert all(key.startswith(f"{EVERYWHERE}:") for key in h.stored), sorted(h.stored)


class Later(datetime):
    """Dix secondes plus tard : la fermeture d'un compte laisse vivre, exprès, le jeton émis dans la même seconde qu'elle."""

    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + timedelta(seconds=10)


async def test_a_token_from_before_a_renewal_is_closed_in_the_other_organisation_too(tmp_path, monkeypatch):
    """Plus aucune session ne garde trace de ce jeton-là : seule la date de fermeture du compte le refuse."""
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        earlier = mine["globex"]["access_token"]
        renewed = await h.client.post(f"{h.prefix}/refresh", json={"refresh_token": mine["globex"]["refresh_token"]})
        assert renewed.status_code == 200 and (await sessions(h, earlier)).status_code == 200
        monkeypatch.setattr("src.services.auth.closed.datetime", Later)

        await h.client.delete(f"{h.prefix}/auth/sessions", headers=bearer(mine["acme"]["access_token"]))

        assert (await sessions(h, earlier)).status_code == 401
        assert (await sessions(h, renewed.json()["access_token"])).status_code == 401


async def test_a_closed_session_is_already_refused_at_the_first_door(tmp_path):
    """Une route qui se contente du premier décodage (`request.state.principal`) ne doit pas servir un jeton déconnecté."""
    async with xcore_host(tmp_path) as h:
        mine = await opened(h, orgs=("acme",))
        token = mine["acme"]["access_token"]

        # Le Desk se déconnecte en présentant son jeton : la requête est donc liée à son organisation, et c'est là que la fermeture se rangeait.
        out = await h.client.post(f"{h.prefix}/logout", json={"refresh_token": mine["acme"]["refresh_token"]}, headers=bearer(token))

        assert out.status_code == 204
        refused = await sessions(h, token)
        assert (refused.status_code, refused.json()) == (401, FIRST_DOOR)


async def test_a_logout_closes_that_session_and_no_other(tmp_path, monkeypatch):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        monkeypatch.setattr("src.services.auth.closed.datetime", Later)  # une date posée à tort sur le compte fermerait l'autre session

        await h.client.post(f"{h.prefix}/logout", json={"refresh_token": mine["acme"]["refresh_token"]}, headers=bearer(mine["acme"]["access_token"]))

        assert (await sessions(h, mine["acme"]["access_token"])).status_code == 401
        assert (await sessions(h, mine["globex"]["access_token"])).status_code == 200


async def test_a_session_closed_by_its_number_from_another_organisation_is_closed(tmp_path):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        here = mine["globex"]["access_token"]
        other = next(s["id"] for s in (await sessions(h, here)).json() if s["tenant_id"] == "acme")

        closed = await h.client.delete(f"{h.prefix}/auth/sessions/{other}", headers=bearer(here))

        assert closed.status_code == 204
        assert (await sessions(h, mine["acme"]["access_token"])).status_code == 401
        assert (await sessions(h, here)).status_code == 200


async def test_someone_else_s_sessions_stay_open(tmp_path):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        await add_user(h, "bob", tenants=("acme",))
        bob = (await login(h, "bob", tenant_id="acme")).json()["access_token"]

        await h.client.delete(f"{h.prefix}/auth/sessions", headers=bearer(mine["acme"]["access_token"]))

        assert (await sessions(h, bob)).status_code == 200


class Organisations:
    """Le cache d'xcore réduit à ce qu'on observe : sous quelle organisation chaque clé est lue ou écrite."""

    def __init__(self, broken=False):
        self.seen, self.broken = [], broken

    async def get(self, key):
        self.seen.append(("get", _current_tenant_id.get(), None))
        if self.broken:
            raise ConnectionError("cache injoignable")

    async def set(self, key, value, ttl=None):
        self.seen.append(("set", _current_tenant_id.get(), ttl))
        if self.broken:
            raise ConnectionError("cache injoignable")


@pytest.mark.parametrize("broken", [False, True])
async def test_the_request_keeps_its_own_organisation(broken):
    """L'espace commun ne dure que le temps de la clé : le reste de la requête — ses autres clés, sa base — reste dans son organisation, même quand le cache
    tombe."""
    cache, mark = Organisations(broken), _current_tenant_id.set("acme")
    closed = ClosedTokens(cache, access_minutes=10)
    try:
        for gesture in (closed.close("un-jeton"), closed.close_account("alice"), closed.refuses({"sub": "alice", "jti": "un-jeton", "iat": 0})):
            if broken:
                with pytest.raises(ConnectionError):  # jamais avalée : c'est au décodage de refuser le jeton
                    await gesture
            else:
                await gesture
            assert _current_tenant_id.get() == "acme"
    finally:
        _current_tenant_id.reset(mark)

    assert {organisation for _, organisation, _ in cache.seen} == {EVERYWHERE}
    assert [ttl for kind, _, ttl in cache.seen if kind == "set"] == [630, 630]  # la durée d'un jeton d'accès, et trente secondes


async def test_a_cache_that_fails_refuses_the_token(tmp_path, monkeypatch):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h, orgs=("acme",))

        async def down(key):
            raise ConnectionError("cache injoignable")

        monkeypatch.setattr(h.cache._cache, "get", down)

        assert (await sessions(h, mine["acme"]["access_token"])).status_code == 401
