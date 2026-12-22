"""Les cookies de session : leurs réglages, et le parcours d'un client web qui ne garde aucun jeton (tests/web.py : les vraies routes)."""

import pyotp
import pytest
from fastapi import Request

from src.repositories.session import SessionRepository
from src.utils.cookies import CookieSettings
from tests.web import PASSWORD, Bus, add_user, login, set_cookies, web_host

REFRESH = ("xauth_refresh", "/app/auth")
LEGACY = ("xauth_refresh", "/")
ACCESS = ("access_token", "/")
GONE = {"value": "", "max-age": 0, "secure": True, "samesite": "lax", "httponly": True}


# ── Réglages ──────────────────────────────────────────────────────────────────


def test_cookies_are_secure_when_nothing_is_said():
    for section in (None, {}, {"secure": None}):
        s = CookieSettings.read(section)
        assert (s.secure, s.samesite, s.path) == (True, "lax", None) and s.warnings() == []


def test_the_environment_wins_over_the_manifest_and_an_empty_variable_says_nothing():
    s = CookieSettings.read({"secure": True, "samesite": "lax"}, {"XAUTH_COOKIE_SECURE": "false", "XAUTH_COOKIE_SAMESITE": "Strict", "XAUTH_COOKIE_PATH": "/erp/app/auth"})
    assert (s.secure, s.samesite, s.path) == (False, "strict", "/erp/app/auth")
    assert CookieSettings.read({"secure": True}, {"XAUTH_COOKIE_SECURE": ""}).secure is True


def test_an_insecure_choice_is_said_at_startup():
    assert "secure = false" in CookieSettings.read({"secure": False}).warnings()[0]
    assert "samesite = none" in CookieSettings.read({"samesite": "none"}).warnings()[0]


@pytest.mark.parametrize("section, env, word", [
    ({"secure": "peut-être"}, {}, "cookies.secure"),
    ({"secure": 2}, {}, "cookies.secure"),
    ({}, {"XAUTH_COOKIE_SECURE": "oui"}, "XAUTH_COOKIE_SECURE"),
    ({"samesite": "relax"}, {}, "cookies.samesite"),
    ({"samesite": "none", "secure": False}, {}, "exige secure"),
    ({"samesite": "none"}, {"XAUTH_COOKIE_SECURE": "false"}, "exige secure"),
    ({"path": "app/auth"}, {}, "cookies.path"),
    ({"path": "/app; Domain=evil.test"}, {}, "cookies.path"),
    ({"samsite": "lax"}, {}, "samsite"),
    (["secure"], {}, "bloc de réglages"),
])
def test_a_wrong_setting_is_refused_by_name(section, env, word):
    with pytest.raises(ValueError, match=word):
        CookieSettings.read(section, env)


# ── Poser ─────────────────────────────────────────────────────────────────────


async def test_the_cookies_last_as_long_as_the_tokens_and_the_refresh_goes_to_the_auth_routes_only(tmp_path):
    async with web_host(tmp_path, access_minutes=10, refresh_days=3) as h:
        await add_user(h)
        r = await login(h)
        got = set_cookies(r)
        safe = {"secure": True, "samesite": "lax", "httponly": True}
        assert got[ACCESS] == {"value": r.json()["access_token"], "max-age": 600, **safe}
        assert got[REFRESH] == {"value": r.json()["refresh_token"], "max-age": 3 * 86400, **safe}  # à la connexion, le corps le porte aussi (clients natifs)
        assert got[LEGACY] == GONE  # l'ancien cookie, posé sur « / », s'efface
        assert set(got) == {ACCESS, REFRESH, LEGACY}


@pytest.mark.parametrize("host, path", [
    ({"prefix": "/plugin/auth"}, "/plugin/auth"),
    ({"prefix": ""}, "/"),                                            # monté à la racine
    ({"root_path": "/erp"}, "/erp/app/auth"),                         # derrière un proxy qui retire /erp et l'annonce
    ({"cookies": {"path": "/public/auth"}}, "/public/auth"),          # derrière un proxy qui ne l'annonce pas : réglé à la main
])
async def test_the_path_follows_the_host(tmp_path, host, path):
    async with web_host(tmp_path, **host) as h:
        await add_user(h)
        assert ("xauth_refresh", path) in set_cookies(await login(h))
        assert set_cookies(await h.client.post(f"{h.prefix}/logout"))["xauth_refresh", path]["max-age"] == 0


async def test_the_settings_reach_the_cookies_and_their_deletion(tmp_path):
    async with web_host(tmp_path, cookies={"secure": False, "samesite": "strict"}) as h:
        await add_user(h)
        for r in (await login(h), await h.client.post("/app/auth/logout")):
            assert {(c["secure"], c["samesite"]) for c in set_cookies(r).values()} == {(False, "strict")}


# ── Le parcours d'un client web ───────────────────────────────────────────────


async def test_a_web_client_refreshes_and_logs_out_with_its_cookie_alone(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        first = (await login(h)).json()["refresh_token"]
        assert (await h.client.get("/app/auth/me")).json()["id"] == "alice"  # le cookie access_token suffit

        r = await h.client.post("/app/auth/refresh")  # sans corps du tout
        assert r.status_code == 200, r.text
        cookie = set_cookies(r)[REFRESH]["value"]
        assert r.json()["access_token"] and r.json()["refresh_token"] == ""  # HttpOnly : le nouveau jeton n'est pas montré aux scripts
        assert cookie and cookie != first
        assert (await h.client.post("/app/auth/refresh", json={})).status_code == 200  # et le cookie renouvelé sert à son tour

        r = await h.client.post("/app/auth/logout")
        assert r.status_code == 204 and set_cookies(r) == {REFRESH: GONE, LEGACY: GONE, ACCESS: GONE}
        assert (await h.client.get("/app/auth/me")).status_code == 401
        assert (await h.client.post("/app/auth/refresh")).status_code == 401


async def test_the_refresh_cookie_does_not_leave_the_auth_routes(tmp_path):
    async with web_host(tmp_path) as h:
        seen = []

        @h.app.get("/app/xcore-doctype/meta")
        async def elsewhere(request: Request):
            seen.append(set(request.cookies))

        await add_user(h)
        await login(h)
        await h.client.get("/app/xcore-doctype/meta")
        assert seen == [{"access_token"}]


async def test_a_token_in_the_body_wins_and_is_answered_in_the_body(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob")
        alice = (await login(h)).json()
        bob = (await login(h, "bob")).json()  # le navigateur porte maintenant les cookies de Bob
        r = await h.client.post("/app/auth/refresh", json={"refresh_token": alice["refresh_token"]})
        assert r.json()["refresh_token"] == set_cookies(r)[REFRESH]["value"]
        me = await h.client.get("/app/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
        assert me.json()["id"] == "alice"
        assert (await h.client.post("/app/auth/refresh", json={"refresh_token": bob["refresh_token"]})).status_code == 200  # celle de Bob n'a pas servi


async def test_a_session_opened_before_the_path_changed_is_picked_up_and_its_old_cookie_removed(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        token = (await login(h)).json()["refresh_token"]
        h.client.cookies.clear()
        h.client.cookies.set("xauth_refresh", token, domain="erp.test", path="/")
        assert (await h.client.post("/app/auth/refresh")).status_code == 200
        assert [c.path for c in h.client.cookies.jar if c.name == "xauth_refresh"] == ["/app/auth"]


async def test_the_onboarding_and_the_choice_of_organisation_work_with_the_cookie(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=())
        await add_user(h, "bob", tenants=("acme", "beta"))
        assert (await login(h)).json()["onboarding_required"] is True
        r = await h.client.post("/app/auth/setup/create", json={"name": "Chez Alice", "slug": "chez-alice"})
        assert r.status_code == 200, r.text
        assert r.json()["tenant_id"] and r.json()["refresh_token"] == "" and set_cookies(r)[REFRESH]["value"]
        # Un code d'invitation inconnu : c'est LUI qui est refusé (400), pas l'absence de jeton (422).
        assert (await h.client.post("/app/auth/setup/join", json={"invite_token": "inconnu"})).status_code == 400

        pending = await login(h, "bob")
        assert set_cookies(pending)[ACCESS] == GONE  # le jeton d'Alice ne parle pas à la place de Bob, qui n'a pas encore choisi
        r = await h.client.post("/app/auth/select-tenant", json={"tenant_id": "beta"})
        assert r.status_code == 200 and r.json()["tenant_id"] == "beta" and r.json()["refresh_token"] == ""
        h.client.cookies.clear()
        for route, body in (("setup/create", {"name": "x", "slug": "x"}), ("setup/join", {"invite_token": "x"}), ("select-tenant", {"tenant_id": "beta"}), ("refresh", {})):
            assert (await h.client.post(f"/app/auth/{route}", json=body)).status_code == 401


@pytest.mark.parametrize("body", [None, {}, {"refresh_token": "inconnu"}, {"refresh_token": None}])
async def test_logging_out_without_a_known_session_is_still_a_204_that_clears_the_cookies(tmp_path, body):
    async with web_host(tmp_path) as h:
        r = await h.client.post("/app/auth/logout", json=body)
        assert r.status_code == 204 and set_cookies(r) == {REFRESH: GONE, LEGACY: GONE, ACCESS: GONE}


# ── Les autres routes qui ouvrent ou ferment une session ──────────────────────


@pytest.mark.parametrize("route, wrong_code, wrong_challenge", [("mfa/verify-login", 400, 401), ("auth/verify-mfa", 401, 401)])
async def test_the_second_factor_opens_the_same_session_by_both_routes(tmp_path, route, wrong_code, wrong_challenge):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob", mfa_enabled=True, mfa_secret=secret)
        await login(h)
        r = await login(h, "bob")
        assert r.json()["mfa_required"] is True and set_cookies(r) == {}  # rien ne s'est ouvert : la session d'Alice reste telle quelle
        challenge, url = r.json()["mfa_token"], f"/app/auth/{route}"
        assert (await h.client.post(url, json={"mfa_token": challenge, "code": "000000"})).status_code == wrong_code
        assert (await h.client.post(url, json={"mfa_token": "faux", "code": "000000"})).status_code == wrong_challenge
        r = await h.client.post(url, json={"mfa_token": challenge, "code": pyotp.TOTP(secret).now()})
        assert r.status_code == 200, r.text
        assert set_cookies(r)[REFRESH]["value"] == r.json()["refresh_token"] and set_cookies(r)[ACCESS]["max-age"] == 600
        assert h.tokens.verify_access_token(r.json()["access_token"])["email"] == "bob@x.test"  # le Desk affiche l'identité depuis ce claim
        assert (await h.client.get("/app/auth/me")).json()["id"] == "bob"


async def test_revoking_ones_own_session_clears_the_cookies_and_another_one_does_not(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await login(h)
        await login(h)  # le navigateur porte la seconde
        sessions = [s["id"] for s in (await h.client.get("/app/auth/auth/sessions")).json()]
        assert set_cookies(await h.client.delete(f"/app/auth/auth/sessions/{sessions[0]}")) == {}
        r = await h.client.delete(f"/app/auth/auth/sessions/{sessions[1]}")
        assert r.status_code == 204 and set_cookies(r) == {REFRESH: GONE, LEGACY: GONE, ACCESS: GONE}


async def test_leaving_every_device_closes_this_one_too(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        other = (await login(h)).json()
        await login(h)
        r = await h.client.delete("/app/auth/auth/sessions")
        assert r.status_code == 204 and set_cookies(r) == {REFRESH: GONE, LEGACY: GONE, ACCESS: GONE}
        assert (await h.client.get("/app/auth/me", headers={"Authorization": f"Bearer {other['access_token']}"})).status_code == 401


async def test_changing_the_password_closes_every_session_before_saying_so(tmp_path):
    class Watching(Bus):
        """Qui reçoit l'avis regarde la base : les sessions doivent déjà y être fermées, et validées."""

        async def emit(self, name, data=None, **kw):
            async with h.db.session() as s:
                self.events.append((name, data, len(await SessionRepository(s).get_active_sessions_for_user("alice"))))

    async with web_host(tmp_path, bus=Watching()) as h:
        await add_user(h)
        stolen = (await login(h)).json()
        await login(h)
        r = await h.client.patch("/app/auth/account/password", json={"current_password": PASSWORD, "new_password": "Neuf-Passw0rd!2"})
        assert r.status_code == 200, r.text
        assert set_cookies(r) == {REFRESH: GONE, LEGACY: GONE, ACCESS: GONE}
        assert h.bus.events == [("xauth.password.changed", {"user_id": "alice"}, 0)]
        assert (await h.client.post("/app/auth/refresh", json={"refresh_token": stolen["refresh_token"]})).status_code == 401
        assert (await h.client.get("/app/auth/me", headers={"Authorization": f"Bearer {stolen['access_token']}"})).status_code == 401
