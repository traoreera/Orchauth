"""Ce qu'xauth garde en cache parle d'un compte, d'un jeton ou d'une adresse : jamais d'une organisation.

Derrière le vrai `TenantMiddleware` et le vrai cache par organisation d'xcore, chaque clé se rangeait sous l'organisation de la requête en cours. Les
sessions fermées ont leur fichier (`test_closed_everywhere.py`) ; restaient le compteur de tentatives, qui repartait de zéro pour qui présentait le jeton
d'une autre organisation, et le lien de réinitialisation, introuvable dès qu'il était demandé et ouvert dans deux contextes différents.
"""

from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import update
from xcore.kernel.tenancy import _current_tenant_id
from xcore.kernel.tenancy.services import TenantAwareCache

from src.models import User
from src.utils.cache import EVERYWHERE, AccountWide, account_wide
from src.utils.rate_limit import RateLimiter, RateLimitPolicy
from tests.web import Cache, add_user, bearer, login, xcore_host

FOREVER = 100_000  # secondes : la fenêtre de comptage ne tourne pas pendant le test
NEW = "Neuf-Passw0rd!2"
MAILBOX = "alice@erp-acme.com"  # « mot de passe oublié » ne prend qu'une adresse qui pourrait exister : pas le `.test` des autres comptes d'essai


async def opened(h, orgs=("acme", "globex")):
    await add_user(h, "alice", tenants=orgs)
    mine = {org: (await login(h, "alice", tenant_id=org)).json()["access_token"] for org in orgs}
    h.client.cookies.clear()  # seul l'en-tête dit, ensuite, sous quelle organisation une requête se présente
    async with h.db.session() as s:
        await s.execute(update(User).where(User.id == "alice").values(email=MAILBOX))
    return mine


async def test_login_attempts_are_counted_per_address_whatever_token_is_shown(tmp_path):
    """Cinq essais par adresse : pas cinq par organisation dont on détient un jeton — on en crée autant qu'on veut."""
    async with xcore_host(tmp_path) as h:
        RateLimitPolicy.configure({"routes": {"login": [5, FOREVER]}})
        mine = await opened(h)  # deux connexions réussies : elles comptent aussi

        async def guess(token=None):
            answer = await h.client.post(f"{h.prefix}/login", json={"email": "bob@x.test", "password": "Faux-Passw0rd!9"}, headers=bearer(token) if token else {})
            h.client.cookies.clear()
            return answer.status_code

        assert [await guess(mine["acme"]) for _ in range(3)] == [401, 401, 401]
        assert await guess(mine["globex"]) == 429
        assert await guess() == 429
        assert await guess(mine["acme"]) == 429


async def test_a_reset_link_asked_with_a_session_open_works_without_it(tmp_path):
    async with xcore_host(tmp_path) as h:
        mine = await opened(h, orgs=("acme",))

        asked = await h.client.post(f"{h.prefix}/password/forgot", json={"email": MAILBOX}, headers=bearer(mine["acme"]))
        h.client.cookies.clear()
        done = await h.client.post(f"{h.prefix}/password/reset", json={"token": h.sent[-1]["reset_token"], "new_password": NEW})

        assert (asked.status_code, done.status_code) == (202, 200), done.text
        assert (await h.client.post(f"{h.prefix}/login", json={"email": MAILBOX, "password": NEW})).status_code == 200


async def test_a_reset_link_used_with_a_session_open_is_spent_for_everyone(tmp_path):
    """Demandé sans session, ouvert dans un navigateur où une autre session traîne : il sert, une fois, et ne ressert nulle part."""
    async with xcore_host(tmp_path) as h:
        mine = await opened(h)
        await h.client.post(f"{h.prefix}/password/forgot", json={"email": MAILBOX})
        link = h.sent[-1]["reset_token"]

        done = await h.client.post(f"{h.prefix}/password/reset", json={"token": link, "new_password": NEW}, headers=bearer(mine["acme"]))

        assert done.status_code == 200, done.text
        h.client.cookies.clear()
        again = [await h.client.post(f"{h.prefix}/password/reset", json={"token": link, "new_password": "Autre-Passw0rd!3"}, headers=headers) for headers in ({}, bearer(mine["globex"]))]
        assert [r.status_code for r in again] == [400, 400]


async def test_nothing_xauth_keeps_is_filed_under_an_organisation(tmp_path):
    async with xcore_host(tmp_path) as h:
        RateLimitPolicy.configure({"routes": {"login": [50, FOREVER]}})
        mine = await opened(h)

        await h.client.post(f"{h.prefix}/login", json={"email": "bob@x.test", "password": "Faux-Passw0rd!9"}, headers=bearer(mine["acme"]))
        await h.client.post(f"{h.prefix}/password/forgot", json={"email": MAILBOX}, headers=bearer(mine["globex"]))
        await h.client.delete(f"{h.prefix}/auth/sessions", headers=bearer(mine["acme"]))

        kept = {next(kind for kind in ("rl:login", "pwd_reset", "jti_bl", "valid_after") if kind in key) for key in h.stored}
        assert kept == {"rl:login", "pwd_reset", "jti_bl", "valid_after"}, sorted(h.stored)
        assert [key for key in h.stored if not key.startswith(f"{EVERYWHERE}:")] == []


async def test_a_limiter_handed_the_host_s_own_cache_still_counts_in_one_place():
    """La garde ne tient pas qu'au câblage du plugin : un compteur construit sur le cache brut de l'hôte compte quand même une adresse une seule fois."""
    limiter, was = RateLimiter(TenantAwareCache(Cache()), max_calls=2, period=FOREVER), (RateLimitPolicy.enabled, RateLimitPolicy.routes)
    RateLimitPolicy.configure(None)
    try:
        for organisation in ("acme", "globex"):
            mark = _current_tenant_id.set(organisation)
            try:
                await limiter._check("login", "203.0.113.7")
            finally:
                _current_tenant_id.reset(mark)
        with pytest.raises(HTTPException) as refused:
            await limiter._check("login", "203.0.113.7")
        assert refused.value.status_code == 429
        await limiter._check("login", "203.0.113.8")  # une autre adresse a son compte à elle
    finally:
        RateLimitPolicy.enabled, RateLimitPolicy.routes = was


class Organisations:
    """Le cache d'xcore réduit à ce qu'on observe : sous quelle organisation chaque geste arrive."""

    def __init__(self, broken=False):
        self.seen, self.broken = [], broken

    async def _note(self, gesture, *more):
        self.seen.append((gesture, _current_tenant_id.get(), *more))
        if self.broken:
            raise ConnectionError("cache injoignable")
        return "rendu"

    async def get(self, key):
        return await self._note("get", key)

    async def set(self, key, value, ttl=None):
        await self._note("set", key, value, ttl)

    async def delete(self, key):
        return await self._note("delete", key)


@pytest.mark.parametrize("broken", [False, True])
async def test_the_shared_place_lasts_one_gesture_and_the_request_keeps_its_organisation(broken):
    """Le reste de la requête — sa base, ce que d'autres plugins rangent — reste dans son organisation, même quand le cache tombe."""
    host, mark = Organisations(broken), _current_tenant_id.set("acme")
    cache = account_wide(host)
    try:
        for gesture in (cache.get("k"), cache.set("k", "v", ttl=30), cache.delete("k")):
            if broken:
                with pytest.raises(ConnectionError):  # jamais avalée : à chaque appelant de décider, comme avant
                    await gesture
            else:
                assert await gesture in ("rendu", None)
            assert _current_tenant_id.get() == "acme"
    finally:
        _current_tenant_id.reset(mark)

    assert host.seen == [("get", EVERYWHERE, "k"), ("set", EVERYWHERE, "k", "v", 30), ("delete", EVERYWHERE, "k")]


async def test_what_the_cache_answers_comes_back_as_it_is():
    cache = account_wide(Organisations())
    assert (await cache.get("k"), await cache.delete("k")) == ("rendu", "rendu")


def test_no_cache_stays_no_cache_and_a_shared_one_is_not_wrapped_twice():
    shared = account_wide(Cache())
    assert account_wide(None) is None  # xauth sait vivre sans cache : `if cache:` doit rester faux
    assert isinstance(shared, AccountWide) and account_wide(shared) is shared


def test_the_plugin_hands_every_part_the_shared_cache():
    """`on_load` ne demande le cache de l'hôte qu'une fois, et c'est le cache commun que reçoivent le décodage, les routes et les actions IPC."""
    source = (Path(__file__).parents[1] / "src" / "main.py").read_text(encoding="utf-8")
    assert source.count('get_service("cache")') == 1
    assert 'cache = account_wide(self.get_service("cache"))' in source
