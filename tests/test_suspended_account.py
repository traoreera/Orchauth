"""Un compte suspendu n'entre plus et ne renouvelle plus rien ; fermer toutes les sessions d'un compte coupe TOUS ses jetons d'accès."""

import time

import pyotp
import pytest
from sqlalchemy import select, update

from src.models import Session, User
from src.routes.admin import admin_router
from src.services.auth.session import SessionService
from tests.web import PASSWORD, add_user, bearer, disable, login, make_admin, web_host

NEW = "Le-Mien-2026x"


async def suspend(h, active=False):
    async with h.db.session() as s:
        await s.execute(update(User).where(User.id == "alice").values(is_active=active))


async def me(h, token):
    h.client.cookies.clear()
    return (await h.client.get("/app/auth/me", headers=bearer(token))).status_code


async def test_a_second_factor_challenge_does_not_outlive_the_suspension(tmp_path):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        h.app.include_router(admin_router(h.db, h.cache, h.tokens), prefix=h.prefix)
        await add_user(h, mfa_enabled=True, mfa_secret=secret)
        await add_user(h, "root")
        await make_admin(h, "root", "acme", grants=("user:update", "admin:*"))
        root = bearer((await login(h, "root")).json()["access_token"])
        challenge = (await login(h)).json()["mfa_token"]
        assert (await h.client.patch("/app/auth/admin/users/alice", headers=root, json={"is_active": False})).status_code == 200
        body = {"mfa_token": challenge, "code": pyotp.TOTP(secret).now()}
        assert (await h.client.post("/app/auth/auth/verify-mfa", json=body)).status_code == 401
        assert (await h.client.post("/app/auth/mfa/verify-login", json=body)).status_code == 400
        async with h.db.session() as s:
            assert (await s.execute(select(Session).where(Session.user_id == "alice"))).scalars().all() == []


async def test_a_second_factor_challenge_does_not_outlive_the_membership(tmp_path):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h, mfa_enabled=True, mfa_secret=secret)
        challenge = (await login(h)).json()["mfa_token"]
        await disable(h, "alice", "acme")
        r = await h.client.post("/app/auth/auth/verify-mfa", json={"mfa_token": challenge, "code": pyotp.TOTP(secret).now()})
        assert r.status_code == 401


@pytest.mark.parametrize(
    "route, body, code",
    [("refresh", {}, 401), ("select-tenant", {"tenant_id": "beta"}, 400), ("setup/create", {"name": "x", "slug": "x"}, 400)],
)
async def test_no_open_session_serves_a_suspended_account(tmp_path, route, body, code):
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=("acme", "beta"))
        body = {"refresh_token": (await login(h)).json()["refresh_token"], **body}
        await suspend(h)
        r = await h.client.post(f"/app/auth/{route}", json=body)
        assert r.status_code == code and "inactive" in r.json()["detail"]
        await suspend(h, active=True)
        # Le renouvellement refusé a fermé la session pour de bon ; les autres routes n'ont rien écrit.
        assert (await h.client.post(f"/app/auth/{route}", json=body)).status_code == (401 if route == "refresh" else 200)


async def test_an_access_token_dies_with_the_account(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        token = (await login(h)).json()["access_token"]
        assert await me(h, token) == 200
        await suspend(h)
        assert await me(h, token) == 401


async def test_changing_the_password_cuts_the_tokens_from_before_a_refresh_too(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        intruder = (await login(h)).json()
        h.client.cookies.clear()
        renewed = (await h.client.post("/app/auth/refresh", json={"refresh_token": intruder["refresh_token"]})).json()
        h.client.cookies.clear()
        mine = (await login(h)).json()["access_token"]
        assert [await me(h, t) for t in (intruder["access_token"], renewed["access_token"], mine)] == [200] * 3
        time.sleep(1.1)  # la date d'un jeton est en secondes entières
        r = await h.client.patch("/app/auth/account/password", headers=bearer(mine), json={"current_password": PASSWORD, "new_password": NEW})
        assert r.status_code == 200, r.text
        assert [await me(h, t) for t in (intruder["access_token"], renewed["access_token"], mine)] == [401] * 3
        again = (await h.client.post("/app/auth/login", json={"email": "alice@x.test", "password": NEW})).json()["access_token"]
        assert await me(h, again) == 200


async def test_the_cut_touches_only_that_account(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob")
        token = (await login(h, "bob")).json()["access_token"]
        time.sleep(1.1)
        async with h.db.session() as s:
            await SessionService(s, h.tokens, cache=h.cache).close_all("alice")
        assert await me(h, token) == 200


async def test_a_token_from_the_very_second_of_the_cut_stays_good(tmp_path):
    """Les dates sont en secondes entières : sans cela, se reconnecter juste après avoir changé son mot de passe rendait un jeton mort-né."""
    async with web_host(tmp_path) as h:
        await add_user(h)
        token = (await login(h)).json()["access_token"]
        issued = h.tokens.verify_access_token(token)["iat"]
        for cut, code in ((issued, 200), (issued + 1, 401)):
            await h.cache.set("xauth:valid_after:alice", str(cut))
            assert await me(h, token) == code
