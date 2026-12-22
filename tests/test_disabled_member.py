"""Un membre désactivé dans une organisation n'y garde rien : ni l'administration, ni ses droits, par aucune porte."""

from types import SimpleNamespace

import pytest
from sqlalchemy import update
from xcore.kernel.api.auth import get_auth_backend

from src.ipc import IPCCommands
from src.models import TenantMember
from src.routes.licenses import licenses_router
from src.services.iam import IamForbidden, IamService
from tests.web import add_user, bearer, disable, login, make_admin, mount_organisation, web_host


async def identity(token):
    p = await get_auth_backend().decode_token(token)
    return p["user"]["tenant_id"], p["permissions"], p["roles"]


@pytest.mark.parametrize("owner", [False, True])
async def test_he_does_not_administer_it_from_another_organisation(tmp_path, owner):
    async with web_host(tmp_path) as h:
        mount_organisation(h)
        h.app.include_router(licenses_router(h.db), prefix=h.prefix)
        await add_user(h, tenants=("acme", "mine"))
        for tenant in ("acme", "mine"):
            await make_admin(h, "alice", tenant)
        async with h.db.session() as s:
            await s.execute(update(TenantMember).values(is_owner=owner))
        token = bearer((await login(h, tenant_id="mine")).json()["access_token"])

        async def doors(tenant):
            return [
                (await h.client.post("/app/auth/invites/", headers=token, json={"tenant_id": tenant, "email": "autre@corp-demo.com", "role_id": "tenant_admin"})).status_code,
                (await h.client.get(f"/app/auth/invites/{tenant}", headers=token)).status_code,
                (await h.client.post(f"/app/auth/rbac/tenants/{tenant}/members/alice/roles", headers=token, json={"role_id": "tenant_admin"})).status_code,
                (await h.client.get(f"/app/auth/tenants/{tenant}/members", headers=token)).status_code,
                (await h.client.get(f"/app/auth/licenses/tenants/{tenant}", headers=token)).status_code,
            ]

        assert await doors("acme") == [201, 200, 200, 200, 200]
        await disable(h, "alice", "acme")
        assert await doors("acme") == [403] * 5
        assert await doors("mine") == [201, 200, 200, 200, 200]  # chez elle, rien ne change
        r = await IPCCommands._ipc_tenant_access(SimpleNamespace(_db=h.db), {"user_id": "alice", "tenant_id": "acme"})
        assert (r["has_access"], r["can_manage"]) == (False, False)


async def test_a_session_without_an_organisation_never_falls_back_on_it(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=("acme", "beta", "gamma"))
        for tenant in ("acme", "beta", "gamma"):
            await make_admin(h, "alice", tenant)
        await disable(h, "alice", "acme")
        pending = (await login(h)).json()  # deux organisations lui restent : au lieu de choisir, on rafraîchit
        r = await h.client.post("/app/auth/refresh", json={"refresh_token": pending["refresh_token"]})
        tenant, grants, _ = await identity(r.json()["access_token"])
        assert tenant == "beta" and "invites:write" in grants


async def test_a_session_opened_before_joining_gives_nothing_once_disabled(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h, tenants=())
        await add_user(h, "bob")
        token = (await login(h)).json()["access_token"]
        async with h.db.session() as s:
            s.add(TenantMember(user_id="alice", tenant_id="acme"))
        await make_admin(h, "alice", "acme")
        assert await identity(token) == ("acme", ["invites:read", "invites:write"], ["tenant_admin"])  # le repli dont dépend /invites/accept
        await disable(h, "alice", "acme")
        assert await identity(token) == (None, [], [])


async def test_a_token_that_names_the_organisation_loses_its_rights(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await make_admin(h, "alice", "acme")
        token = (await login(h)).json()["access_token"]
        assert (await identity(token))[2] == ["tenant_admin"]
        await disable(h, "alice", "acme")
        assert await identity(token) == ("acme", [], [])


async def test_disabling_through_ipc_forgets_the_cached_rights(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await make_admin(h, "alice", "acme")
        await h.cache.set("xauth:perms:alice:acme", '["invites:write"]')  # ce qu'une requête vient d'y laisser, pour 5 minutes
        plugin = SimpleNamespace(_db=h.db, _cache=h.cache)
        await IPCCommands._ipc_user_status(plugin, {"tenant_id": "acme", "user_id": "alice", "enabled": False})
        r = await IPCCommands._ipc_user_permissions(plugin, {"user_id": "alice", "tenant_id": "acme"})
        assert r["permissions"] == []


async def test_a_disabled_owner_manages_no_access_and_reads_no_directory(tmp_path):
    async with web_host(tmp_path) as h:
        await add_user(h)
        async with h.db.session() as s:
            await s.execute(update(TenantMember).values(is_owner=True))
        async with h.db.session() as s:
            assert len(await IamService(s).members("acme", "alice")) == 1
        await disable(h, "alice", "acme")
        async with h.db.session() as s:
            for refused in (IamService(s).members("acme", "alice"), IamService(s).invites("acme", "alice")):
                with pytest.raises(IamForbidden):
                    await refused
