"""Une adresse ne distingue pas la casse : une boîte, un compte. Et une base d'avant, qui en porte deux, doit continuer de répondre."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from src.models import Invite, User
from src.providers.base import OAuthUserInfo
from src.repositories.invite import InviteRepository
from src.repositories.user import UserRepository
from src.services.auth.registration import RegistrationService
from src.services.oauth import OAuthService
from tests.web import PASSWORD, add_user, bearer, login, web_host


async def store_as(h, user_id, address):
    """Écrit l'adresse telle quelle, comme l'a fait une ancienne version (le modèle, lui, la rangerait en minuscules)."""
    async with h.db.session() as s:
        await s.execute(update(User).where(User.id == user_id).values(email=address))


async def test_registering_again_with_another_case_is_refused(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await store_as(h, "alice", "Alice@X.test")
        for typed in ("alice@x.test", "ALICE@x.test", "Alice@X.test"):
            async with h.db.session() as s:
                with pytest.raises(ValueError, match="already registered"):
                    await RegistrationService(s, h.tokens).register(typed, PASSWORD)


async def test_an_address_is_stored_in_lower_case_whatever_the_door(tmp_path):
    async with web_host(tmp_path) as h:
        async with h.db.session() as s:
            assert (await RegistrationService(s, h.tokens).register("Bob@Corp.CI", PASSWORD)).email == "bob@corp.ci"
        await add_user(h)
        token = (await login(h)).json()["access_token"]
        body = {"new_email": "Alice.K@corp-demo.com", "password": PASSWORD}
        r = await h.client.patch("/app/auth/account/email", headers=bearer(token), json=body)
        assert r.status_code == 200 and r.json()["email"] == "alice.k@corp-demo.com"


async def test_a_provider_finds_the_account_whatever_the_case(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        info = OAuthUserInfo(provider="p", provider_user_id="42", email="Alice@X.test", name="A", avatar_url=None, email_verified=True)
        async with h.db.session() as s:
            assert (await OAuthService(s, h.tokens, h.cache, {})._find_or_create_user(info)).id == "alice"


async def test_the_reset_link_goes_to_the_address_of_the_account(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await store_as(h, "alice", "alice@corp-demo.com")
        assert (await h.client.post("/app/auth/password/forgot", json={"email": "ALICE@corp-demo.com"})).status_code == 202
        assert [(m["to"], m["username"]) for m in h.sent] == [("alice@corp-demo.com",) * 2]


async def test_an_invitation_written_with_capitals_is_seen(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        async with h.db.session() as s:
            later = datetime.now(tz=timezone.utc) + timedelta(hours=1)
            s.add(Invite(id="i", tenant_id="acme", invited_by="alice", email="Dg@X.test", token="t", expires_at=later))
        async with h.db.session() as s:
            assert [i.id for i in await InviteRepository(s).list_for_email("dg@x.test")] == ["i"]


async def test_two_accounts_that_differ_only_by_case_both_keep_answering(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h, "bob")
        await add_user(h, "alice")
        await store_as(h, "bob", "Duo@x.test")
        await store_as(h, "alice", "duo@x.test")
        async with h.db.session() as s:
            users = UserRepository(s)
            for find in (users.get_by_email, users.get_by_identifier):
                assert (await find("Duo@x.test")).id == "bob"  # l'écriture exacte d'abord
                assert (await find(" duo@x.test ")).id == "alice"
                assert (await find("DUO@X.TEST")).id == (await find("DUO@x.test")).id  # sinon toujours le même
            assert len((await s.execute(select(User))).scalars().all()) == 2
