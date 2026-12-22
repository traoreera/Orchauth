"""Ce qui prouve qu'un compte est le sien : l'adresse garantie par un fournisseur externe, le code du second facteur."""

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
import pytest
from sqlalchemy import select

from src.models import Session, User
from src.models.oauth import OAuthAccount
from src.providers.base import OAuthUserInfo
from src.providers.discord import DiscordProvider
from src.providers.github import GitHubProvider
from src.providers.google import GoogleProvider
from src.providers.microsoft import MicrosoftProvider
from src.routes.oauth import oauth_router
from tests.web import add_user, bearer, login, web_host

DESK = "https://desk.test"
BACK = f"{DESK}/desk/#/oauth"


class Provider:
    verified = False
    email = "alice@x.test"
    fails = False

    async def exchange_code(self, code):
        if self.fails:
            raise RuntimeError("le fournisseur ne répond pas")
        return {"access_token": "x"}

    async def get_user_info(self, token):
        return OAuthUserInfo(provider="p", provider_user_id="p1", email=self.email, email_verified=self.verified)

    def get_auth_url(self, state):
        return f"https://p.test/?state={state}"


def mount(h, provider):
    h.app.include_router(oauth_router(h.db, h.cache, h.tokens, {"p": provider}, web_redirect_origins=frozenset({DESK})), prefix="/app/auth")


async def come_back(h, headers=None, answer=None, **params):
    """L'aller puis le retour du fournisseur (`answer` : ce qu'il rend, un code par défaut) ; rend l'adresse finale et ce qu'elle porte."""
    r = await h.client.get("/app/auth/oauth/p/authorize", params={"redirect": BACK, "app_state": "nonce", **params}, headers=headers)
    assert r.status_code == 200, r.text
    state = parse_qs(urlsplit(r.json()["auth_url"]).query)["state"][0]
    r = await h.client.get("/app/auth/oauth/p/callback", params={**({"code": "c"} if answer is None else answer), "state": state})
    target, _, query = r.headers["location"].rpartition("?")
    return target, {k: v[0] for k, v in parse_qs(query).items()}


async def links(h):
    async with h.db.session() as s:
        return (await s.execute(select(OAuthAccount.user_id))).scalars().all()


async def test_an_address_the_provider_does_not_vouch_for_never_opens_someone_s_account(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        mount(h, Provider())
        target, got = await come_back(h)
        assert target == BACK and got == {"error": "oauth_account_exists", "app_state": "nonce"}
        assert await links(h) == []


async def test_a_vouched_address_opens_the_account_and_stays_linked(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        provider = Provider()
        provider.verified = True
        mount(h, provider)
        assert (await come_back(h))[1]["user_id"] == "alice"
        provider.verified = False  # déjà lié : c'est l'identifiant du fournisseur qui fait foi, plus l'adresse
        assert (await come_back(h))[1]["user_id"] == "alice"
        assert await links(h) == ["alice"]


async def test_one_links_an_unvouched_provider_from_one_s_own_session(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob")
        mount(h, Provider())
        bearer = {"Authorization": f"Bearer {(await login(h)).json()['access_token']}"}
        target, got = await come_back(h, headers=bearer, link_user_id="bob")  # le paramètre ne désigne personne : c'est la session
        assert target == BACK and got["success"] == "true"
        assert await links(h) == ["alice"]
        assert (await come_back(h))[1]["user_id"] == "alice"
        h.client.cookies.clear()
        assert (await h.client.get("/app/auth/oauth/p/authorize", params={"link_user_id": "bob"})).status_code == 401


async def test_an_unvouched_address_nobody_holds_still_creates_an_account(tmp_path):
    async with web_host(tmp_path) as h:
        mount(h, Provider())
        got = (await come_back(h))[1]
        assert got["onboarding"] == "true"
        # Un vrai jeton, sans organisation : le client refuse d'adopter une session vide, et l'accueil n'était jamais atteint.
        assert (await h.client.get("/app/auth/me", headers=bearer(got["access_token"]))).json()["email"] == "alice@x.test"
        assert "tenant_id" not in h.tokens.verify_access_token(got["access_token"])
        r = await h.client.post("/app/auth/setup/create", json={"refresh_token": got["refresh_token"], "name": "x", "slug": "x"})
        assert r.status_code == 200, r.text


async def test_logging_out_cuts_the_token_a_provider_login_gave(tmp_path):
    async with web_host(tmp_path) as h:
        mount(h, Provider())
        got = (await come_back(h))[1]
        await h.client.post("/app/auth/logout", json={"refresh_token": got["refresh_token"]})
        assert (await h.client.get("/app/auth/me", headers=bearer(got["access_token"]))).status_code == 401


@pytest.mark.parametrize("tenants", [(), ("acme",)])
async def test_a_provider_does_not_replace_the_second_factor(tmp_path, tenants):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=tenants, mfa_enabled=True, mfa_secret=secret)
        provider = Provider()
        provider.verified = True
        mount(h, provider)
        target, got = await come_back(h)
        assert target == BACK and got["mfa_required"] == "true" and got["app_state"] == "nonce"
        assert not {"access_token", "refresh_token", "onboarding"} & got.keys()  # vides : `parse_qs` ne les rend pas
        async with h.db.session() as s:
            assert (await s.execute(select(Session))).scalars().all() == []
        r = await h.client.post("/app/auth/auth/verify-mfa", json={"mfa_token": got["mfa_token"], "code": pyotp.TOTP(secret).now()})
        assert r.json()["access_token"] and r.json()["onboarding_required"] is (not tenants)


async def test_cancelling_at_the_provider_comes_back_and_says_so(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        mount(h, Provider())
        token = bearer((await login(h)).json()["access_token"])
        for error, code in (("access_denied", "oauth_cancelled"), ("server_error", "oauth_callback_failed"), (None, "oauth_callback_failed")):
            for start in ({}, {"headers": token, "link_user_id": "me"}):  # se connecter, ou lier depuis Mon compte
                target, got = await come_back(h, answer={"error": error} if error else {}, **start)
                assert target == BACK and got == {"error": code, "app_state": "nonce"}
        assert await links(h) == []
        r = await h.client.get("/app/auth/oauth/p/callback", params={"error": "access_denied"})  # sans state reconnu, personne à qui revenir
        assert r.headers["location"] == "erp://oauth-callback?error=oauth_callback_failed"


async def test_a_failure_comes_back_to_whoever_started_not_to_the_desktop(tmp_path):
    async with web_host(tmp_path) as h:
        provider = Provider()
        provider.fails = True
        mount(h, provider)
        target, got = await come_back(h)
        assert target == BACK and got == {"error": "oauth_callback_failed", "app_state": "nonce"}
        r = await h.client.get("/app/auth/oauth/p/callback", params={"code": "c", "state": "forgé"})
        assert r.headers["location"] == "erp://oauth-callback?error=oauth_callback_failed"


def answers(monkeypatch, replies):
    real = httpx.AsyncClient

    def reply(request):
        status, body = replies[str(request.url)]
        return httpx.Response(status, content=json.dumps(body))

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(reply)))


GITHUB, EMAILS = "https://api.github.com/user", "https://api.github.com/user/emails"


@pytest.mark.parametrize(
    "provider, replies, email, verified",
    [
        (GoogleProvider, {"https://www.googleapis.com/oauth2/v3/userinfo": (200, {"sub": "1", "email": "a@x", "email_verified": True})}, "a@x", True),
        (GoogleProvider, {"https://www.googleapis.com/oauth2/v3/userinfo": (200, {"sub": "1", "email": "a@x"})}, "a@x", False),
        (DiscordProvider, {"https://discord.com/api/users/@me": (200, {"id": "1", "email": "a@x", "verified": True})}, "a@x", True),
        (DiscordProvider, {"https://discord.com/api/users/@me": (200, {"id": "1", "email": "a@x", "verified": False})}, "a@x", False),
        (MicrosoftProvider, {"https://graph.microsoft.com/v1.0/me": (200, {"id": "1", "mail": "a@x"})}, "a@x", False),
        (GitHubProvider, {GITHUB: (200, {"id": 1, "email": "faux@x"}), EMAILS: (200, [{"email": "faux@x", "verified": False}, {"email": "b@x", "verified": True}, {"email": "a@x", "verified": True, "primary": True}])}, "a@x", True),
        (GitHubProvider, {GITHUB: (200, {"id": 1, "email": "b@x"}), EMAILS: (200, [{"email": "a@x", "verified": True, "primary": True}, {"email": "b@x", "verified": True}])}, "b@x", True),
    ],
)
async def test_each_provider_says_only_what_it_proved(monkeypatch, provider, replies, email, verified):
    answers(monkeypatch, replies)
    info = await provider("id", "secret", "https://erp.test/back").get_user_info("jeton")
    assert (info.email, info.email_verified) == (email, verified)


@pytest.mark.parametrize("emails", [(200, [{"email": "faux@x", "verified": False}]), (404, {})])
async def test_github_without_a_proved_address_is_refused(monkeypatch, emails):
    answers(monkeypatch, {GITHUB: (200, {"id": 1, "email": "faux@x"}), EMAILS: emails})
    with pytest.raises(ValueError):
        await GitHubProvider("id", "secret", "https://erp.test/back").get_user_info("jeton")


async def test_the_second_factor_is_not_replaced_without_its_code(tmp_path):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h)
        bearer = {"Authorization": f"Bearer {(await login(h)).json()['access_token']}"}
        assert (await h.client.post("/app/auth/mfa/setup", headers=bearer)).status_code == 200  # pas encore active : on (re)commence
        async with h.db.session() as s:
            user = await s.get(User, "alice")
            user.mfa_enabled, user.mfa_secret = True, secret
        r = await h.client.post("/app/auth/mfa/setup", headers=bearer)
        assert r.status_code == 409 and "code" in r.json()["detail"]
        async with h.db.session() as s:
            assert (await s.get(User, "alice")).mfa_secret == secret


async def reset(h, token, password="Pris-Par-Admin1"):
    return (await h.client.post("/app/auth/password/reset", json={"token": token, "new_password": password})).status_code


async def test_entering_by_a_provider_erases_the_temporary_password(tmp_path):
    """L'administrateur qui a créé le compte connaît ce mot de passe : il ne doit plus rien ouvrir, ni un jeton de changement pris avant."""
    async with web_host(tmp_path) as h:
        await add_user(h, must_change_password=True)
        provider = Provider()
        provider.verified = True
        mount(h, provider)
        taken = (await login(h)).json()["password_change_token"]
        got = (await come_back(h))[1]
        assert (await login(h)).status_code == 401
        assert await reset(h, taken) == 400
        r = await h.client.post("/app/auth/password/set", headers=bearer(got["access_token"]), json={"new_password": "Le-Mien-2026x"})
        assert r.status_code == 200, r.text
        assert (await h.client.post("/app/auth/login", json={"email": "alice@x.test", "password": "Le-Mien-2026x"})).json()["access_token"]
        assert await reset(h, taken) == 400  # maintenant qu'un mot de passe existe, pas davantage


async def test_an_ordinary_password_survives_a_provider_login(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        provider = Provider()
        provider.verified = True
        mount(h, provider)
        await come_back(h)
        assert (await login(h)).json()["access_token"]
