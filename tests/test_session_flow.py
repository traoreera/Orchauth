"""Le parcours de session, là où il laissait passer quelque chose (tests/web.py : les vraies routes)."""

import asyncio

import pyotp
from sqlalchemy import delete, select, update

from src.models import AuditLog, Session, TenantMember
from src.providers.base import OAuthUserInfo
from src.repositories.session import SessionRepository
from src.services.oauth import OAuthService
from tests.web import PASSWORD, add_user, login, web_host


async def test_resetting_the_password_works_and_closes_the_sessions_opened_with_the_old_one(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        intruder = (await login(h)).json()
        h.client.cookies.clear()
        await h.cache.set("xauth:pwd_reset:jeton", "alice")
        r = await h.client.post("/app/auth/password/reset", json={"token": "jeton", "new_password": "Neuf-Passw0rd!2"})
        assert r.status_code == 200, r.text
        assert h.sent[0]["to"] == "alice@x.test"
        assert (await h.client.post("/app/auth/refresh", json={"refresh_token": intruder["refresh_token"]})).status_code == 401
        assert (await h.client.get("/app/auth/me", headers={"Authorization": f"Bearer {intruder['access_token']}"})).status_code == 401
        assert (await login(h)).status_code == 401  # l'ancien mot de passe
        assert (await h.client.post("/app/auth/login", json={"email": "alice@x.test", "password": "Neuf-Passw0rd!2"})).status_code == 200
        assert (await h.client.post("/app/auth/password/reset", json={"token": "jeton", "new_password": PASSWORD})).status_code == 400  # un lien sert une fois


async def test_a_password_alone_never_gives_access_to_an_account_with_a_second_factor(tmp_path):
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=("acme", "beta"), mfa_enabled=True, mfa_secret=secret)
        pending = (await login(h)).json()  # plusieurs organisations : un jeton de rafraîchissement, le temps de choisir
        assert pending["access_token"] == "" and pending["tenants"]
        token = {"refresh_token": pending["refresh_token"]}
        for route, body, code in (("refresh", {}, 401), ("setup/create", {"name": "x", "slug": "x"}, 400), ("setup/join", {"invite_token": "x"}, 400)):
            r = await h.client.post(f"/app/auth/{route}", json={**token, **body})
            assert r.status_code == code and "authentification" in r.json()["detail"], (route, r.text)
        # Le chemin prévu, lui, marche toujours : choisir, prouver le second facteur, puis rafraîchir.
        challenge = (await h.client.post("/app/auth/select-tenant", json={**token, "tenant_id": "beta"})).json()
        done = (await h.client.post("/app/auth/auth/verify-mfa", json={"mfa_token": challenge["mfa_token"], "code": pyotp.TOTP(secret).now()})).json()
        assert (await h.client.post("/app/auth/refresh", json={"refresh_token": done["refresh_token"]})).status_code == 200


async def test_an_account_with_a_second_factor_and_no_organisation_can_still_create_one(tmp_path):
    """Son code d'abord : avec le seul mot de passe, il rejoignait ou créait une organisation sans qu'on le lui demande."""
    secret = pyotp.random_base32()
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=(), mfa_enabled=True, mfa_secret=secret)
        challenge = (await login(h)).json()
        assert challenge["mfa_required"] and (challenge["access_token"], challenge["refresh_token"]) == ("", "")
        assert (await h.client.post("/app/auth/refresh")).status_code == 401  # aucune session ne s'est ouverte
        done = (await h.client.post("/app/auth/auth/verify-mfa", json={"mfa_token": challenge["mfa_token"], "code": pyotp.TOTP(secret).now()})).json()
        assert done["onboarding_required"] is True and done["tenant_id"] is None and done["access_token"]
        assert (await h.client.post("/app/auth/refresh")).status_code == 200
        assert (await h.client.post("/app/auth/setup/create", json={"name": "x", "slug": "x"})).status_code == 200
        challenge = (await login(h)).json()  # il a maintenant son organisation : plus d'accueil après le code
        done = (await h.client.post("/app/auth/auth/verify-mfa", json={"mfa_token": challenge["mfa_token"], "code": pyotp.TOTP(secret).now()})).json()
        assert done["onboarding_required"] is False and done["tenant_id"]


async def test_a_pending_session_of_an_account_with_a_second_factor_never_passes_without_organisation(tmp_path):
    """Celles qu'un ancien serveur a laissées au retour d'un fournisseur (aucun jeton d'accès émis), et celles dont la dernière organisation a disparu."""
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=("acme", "beta"), mfa_enabled=True, mfa_secret=pyotp.random_base32())
        token = {"refresh_token": (await login(h)).json()["refresh_token"]}
        async with h.db.session() as s:
            await s.execute(delete(TenantMember))
        assert (await h.client.post("/app/auth/refresh", json=token)).status_code == 401
        assert (await h.client.post("/app/auth/setup/create", json={**token, "name": "x", "slug": "x"})).status_code == 400


async def test_a_refresh_token_opens_one_session_even_when_it_is_played_twice_at_once(tmp_path, monkeypatch):
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=("acme", "beta"))
        both_read = asyncio.Barrier(2)
        read = SessionRepository.get_by_refresh_token

        async def together(self, hashed):  # les deux requêtes lisent la session encore ouverte, puis seulement écrivent
            found = await read(self, hashed)
            await both_read.wait()
            return found

        first = (await login(h, tenant_id="acme")).json()["refresh_token"]
        pending = (await login(h)).json()["refresh_token"]
        monkeypatch.setattr(SessionRepository, "get_by_refresh_token", together)
        for route, body, refused in (("refresh", {"refresh_token": first}, 401), ("select-tenant", {"refresh_token": pending, "tenant_id": "beta"}, 400)):
            answers = await asyncio.gather(*(h.client.post(f"/app/auth/{route}", json=body) for _ in range(2)))
            assert sorted(r.status_code for r in answers) == [200, refused], route
        async with h.db.session() as s:
            assert len(await SessionRepository(s).get_active_sessions_for_user("alice")) == 2  # une par jeton, pas deux


async def test_a_member_disabled_in_an_organisation_does_not_enter_it_by_another_door(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob", tenants=("acme", "beta"))
        async with h.db.session() as s:
            await s.execute(update(TenantMember).where(TenantMember.tenant_id == "acme").values(user_tenant_status=False))
        assert (await login(h, tenant_id="acme")).status_code == 401  # le seul cas qui était vérifié
        assert (await login(h)).status_code == 401  # sa seule organisation : la connexion la choisit pour lui
        r = (await login(h, "bob")).json()
        assert r["tenant_id"] == "beta" and r["access_token"]  # il lui en reste une : il y entre directement
        async with h.db.session() as s:
            await s.execute(update(TenantMember).values(user_tenant_status=True))
        pending = (await login(h, "bob")).json()
        async with h.db.session() as s:
            await s.execute(update(TenantMember).where(TenantMember.tenant_id == "acme").values(user_tenant_status=False))
        body = {"refresh_token": pending["refresh_token"], "tenant_id": "acme"}
        assert (await h.client.post("/app/auth/select-tenant", json=body)).status_code == 400


async def test_a_refused_login_stays_in_the_audit_log(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        assert (await h.client.post("/app/auth/login", json={"email": "alice@x.test", "password": "faux"})).status_code == 401
        async with h.db.session() as s:
            assert (await s.execute(select(AuditLog.action))).scalars().all() == ["login.failed"]


class Provider:
    async def exchange_code(self, code):
        return {"access_token": "x"}

    async def get_user_info(self, token):
        return OAuthUserInfo(provider="google", provider_user_id="g1", email="alice@x.test", email_verified=True)

    def get_auth_url(self, state):
        return state


async def test_an_oauth_login_cannot_choose_an_organisation_it_does_not_belong_to(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob", tenants=("beta",))

        async def enter(tenant_id):
            async with h.db.session() as s:
                svc = OAuthService(s, h.tokens, h.cache, {"google": Provider()})
                return await svc.handle_callback("google", "code", await svc.get_auth_url("google", tenant_id=tenant_id))

        assert (await enter("acme"))["tenant_id"] == "acme"
        r = await enter("beta")  # `?tenant_id=` vient de l'adresse : n'importe qui l'écrit
        assert r["tenant_id"] == "acme" and h.tokens.verify_access_token(r["access_token"])["tenant_id"] == "acme"
        async with h.db.session() as s:
            assert set((await s.execute(select(Session.tenant_id))).scalars()) == {"acme"}
