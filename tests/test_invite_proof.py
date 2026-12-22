"""Le jeton d'une invitation est la preuve que l'adresse est la sienne : il ne va qu'à qui l'a créé, et à l'e-mail. L'inscription ne prouve rien."""

import json

import pytest

from src.models import Invite
from src.services.auth.registration import RegistrationService
from src.services.events import XAuthEvents
from src.services.iam import IamService
from tests.web import PASSWORD, add_user, bearer, login, make_admin, mount_organisation, web_host

INVITED = "dg@corp-demo.com"


async def invite(h, email=INVITED):
    """L'administrateur d'acme invite `email` ; rend la réponse de création et l'en-tête de l'administrateur."""
    mount_organisation(h, XAuthEvents(bus=h.bus))
    await add_user(h, "boss")
    await make_admin(h, "boss", "acme")
    boss = bearer((await login(h, "boss")).json()["access_token"])
    h.client.cookies.clear()
    r = await h.client.post("/app/auth/invites/", headers=boss, json={"tenant_id": "acme", "email": email, "role_id": "tenant_admin"})
    assert r.status_code == 201, r.text
    return r.json(), boss


async def register(h, email=INVITED):
    async with h.db.session() as s:
        await RegistrationService(s, h.tokens).register(email, PASSWORD)
    r = await h.client.post("/app/auth/login", json={"email": email, "password": PASSWORD})
    h.client.cookies.clear()
    return r.json()


async def test_registering_with_an_invited_address_does_not_give_the_invitation(tmp_path):
    async with web_host(tmp_path) as h:
        created, _ = await invite(h)
        mine = await register(h)
        r = await h.client.get("/app/auth/invites/me", headers=bearer(mine["access_token"]))
        assert [i["tenant_name"] for i in r.json()] == ["acme"]  # il sait qu'on l'attend, et où
        assert "token" not in r.json()[0] and created["token"] not in r.text
        r = await h.client.post("/app/auth/setup/join", json={"refresh_token": mine["refresh_token"], "invite_token": created["token"]})
        assert r.status_code == 200  # avec le lien reçu, rien ne change


async def test_the_live_message_to_the_invitee_does_not_carry_it(tmp_path):
    async with web_host(tmp_path) as h:
        await register(h)
        created, _ = await invite(h)
        sent = [data for name, data in h.bus.events if name == "ext.notification.publish"]
        assert [d["event"] for d in sent] == ["invite.created", "invite.received"]
        assert created["token"] not in json.dumps(sent)


async def test_reading_the_invitations_of_an_organisation_does_not_give_them(tmp_path):
    async with web_host(tmp_path) as h:
        created, boss = await invite(h)
        r = await h.client.get("/app/auth/invites/acme", headers=boss)
        assert [i["email"] for i in r.json()] == [INVITED] and "token" not in r.json()[0]
        # Qui a créé l'invitation, qui administre les accès et qui présente déjà le jeton le voient toujours.
        assert created["token"]
        async with h.db.session() as s:
            assert [i["token"] for i in await IamService(s).invites("acme", "boss")] == [created["token"]]
        assert (await h.client.get(f"/app/auth/invites/token/{created['token']}")).json()["token"] == created["token"]


@pytest.mark.parametrize("route", ["invites/accept", "setup/join"])
async def test_holding_someone_else_s_link_is_not_enough(tmp_path, route):
    async with web_host(tmp_path) as h:
        created, _ = await invite(h)
        other = await register(h, "mallory@corp-demo.com")
        body = {"token": created["token"], "invite_token": created["token"], "refresh_token": other["refresh_token"]}
        r = await h.client.post(f"/app/auth/{route}", headers=bearer(other["access_token"]), json=body)
        assert r.status_code == 400 and "pas destinée" in r.json()["detail"]
        async with h.db.session() as s:
            assert (await s.get(Invite, created["id"])).is_active  # la vraie personne peut encore s'en servir


async def test_the_invited_address_is_compared_without_its_case(tmp_path):
    async with web_host(tmp_path) as h:
        created, _ = await invite(h, "DG@corp-demo.com")
        mine = await register(h)
        r = await h.client.post("/app/auth/invites/accept", headers=bearer(mine["access_token"]), json={"token": created["token"]})
        assert r.status_code == 200, r.text
