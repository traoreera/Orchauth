"""Ce qu'xauth dit et fait des membres d'une organisation à la demande d'un autre plugin."""

from types import SimpleNamespace

import pytest
from sqlalchemy import select, update

from src.ipc import IPCCommands
from src.ipc_iam import IamCommands
from src.models import TenantMember, User
from src.models.notification import Notification
from tests.web import add_user, disable, web_host
from xcore.kernel.api.auth import _current_principal


async def notify(h, *users):
    return await IPCCommands._ipc_notify(SimpleNamespace(_db=h.db), {"tenant_id": "acme", "title": "Facture FA-1 à valider", "user_ids": list(users)})


async def staff(h):
    """alice travaille là ; bob en est parti ; carl est suspendu partout ; dora est d'une autre organisation."""
    for user in ("alice", "bob", "carl"):
        await add_user(h, user)
    await add_user(h, "dora", tenants=("beta",))
    await disable(h, "bob", "acme")
    async with h.db.session() as s:
        await s.execute(update(User).where(User.id == "carl").values(is_active=False))


async def test_only_active_members_are_notified(tmp_path):
    async with web_host(tmp_path) as h:
        await staff(h)
        assert (await notify(h, "alice", "bob", "carl", "dora"))["sent"] == 1
        async with h.db.session() as s:
            assert (await s.execute(select(Notification.user_id))).scalars().all() == ["alice"]


async def test_the_directory_says_who_is_active(tmp_path):
    async with web_host(tmp_path) as h:
        await staff(h)
        r = await IPCCommands._ipc_list_tenant_users(SimpleNamespace(_db=h.db), {"tenant_id": "acme"})
        assert {u["id"]: u["active"] for u in r["users"]} == {"alice": True, "bob": False, "carl": False}


@pytest.mark.parametrize(
    "principal, code",
    [({"sub": "alice"}, None), (None, None), ({"sub": "bob"}, "forbidden"), ({}, "forbidden")],
)
async def test_the_actor_is_the_identity_of_the_call_when_there_is_one(tmp_path, principal, code):
    async with web_host(tmp_path) as h:
        await add_user(h)
        await add_user(h, "bob")
        async with h.db.session() as s:
            await s.execute(update(TenantMember).where(TenantMember.user_id == "alice").values(is_owner=True))
        plugin = IamCommands()
        plugin._db, plugin._cache = h.db, h.cache
        held = _current_principal.set(principal)
        try:
            r = await plugin._iam_invites({"tenant_id": "acme", "actor_id": "alice"})
        finally:
            _current_principal.reset(held)
        assert r.get("code") == code and ("items" in r) is (code is None)
