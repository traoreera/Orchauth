"""Les invitations par les actions `xauth.iam.invite*` : sans SMTP, l'administrateur crée l'invitation, voit le jeton et
peut la révoquer ; un simple membre ne voit rien ; l'invité accepte avec le jeton."""

from datetime import datetime, timedelta, timezone

import pytest

from src.models import Invite, Role, Tenant, TenantMember, User
from src.services.iam import IamForbidden, IamInvalid, IamNotFound, IamService
from src.services.invite import InviteService
from src.services.seed import TENANT_ADMIN_ROLE


@pytest.fixture
async def org(session):
    """Une organisation « Alpha » : un propriétaire, un administrateur (rôle tenant_admin), un simple membre, un compte sans
    organisation, et une autre organisation « Beta » avec son propre administrateur."""
    admin_role = Role(id="r-admin", tenant_id=None, name=TENANT_ADMIN_ROLE)
    foreign_role = Role(id="r-foreign", tenant_id="t2", name="r-foreign")
    alpha, beta = Tenant(id="t1", name="Alpha", slug="alpha"), Tenant(id="t2", name="Beta", slug="beta")
    users = [User(id=u, email=f"{u}@x.test") for u in ("u-own", "u-adm", "u-mem", "u-other", "u-new")]
    session.add_all([admin_role, foreign_role, alpha, beta, *users])
    await session.flush()
    session.add_all([
        TenantMember(user_id="u-own", tenant_id="t1", is_owner=True),
        TenantMember(user_id="u-adm", tenant_id="t1", role_id="r-admin"),
        TenantMember(user_id="u-mem", tenant_id="t1"),
        TenantMember(user_id="u-other", tenant_id="t2", is_owner=True),
    ])
    await session.commit()
    return session


async def test_the_owner_invites_and_sees_the_token(org):
    invite = await IamService(org).invite_create("t1", "u-own", "  Nouveau@X.test ", None, 48)
    await org.commit()
    assert invite["email"] == "nouveau@x.test"
    assert invite["pending"] is True and invite["token"]
    listed = await IamService(org).invites("t1", "u-own")
    assert [i["token"] for i in listed] == [invite["token"]]


async def test_a_tenant_admin_invites_too(org):
    invite = await IamService(org).invite_create("t1", "u-adm", "nouveau@x.test", None, 24)
    await org.commit()
    assert invite["invited_by"] == "u-adm"


async def test_a_plain_member_cannot_invite_nor_read_the_tokens(org):
    with pytest.raises(IamForbidden):
        await IamService(org).invite_create("t1", "u-mem", "nouveau@x.test", None, 24)
    with pytest.raises(IamForbidden):
        await IamService(org).invites("t1", "u-mem")


async def test_the_role_must_belong_to_this_organisation(org):
    with pytest.raises(ValueError, match="n'appartient pas à ce tenant"):
        await IamService(org).invite_create("t1", "u-own", "nouveau@x.test", "r-foreign", 24)


@pytest.mark.parametrize("email", ["", "pas-une-adresse", "@x.test", "a@"])
async def test_a_bad_address_is_refused(org, email):
    with pytest.raises(IamInvalid):
        await IamService(org).invite_create("t1", "u-own", email, None, 24)


@pytest.mark.parametrize("hours", [0, 721, "24", True, None])
async def test_a_bad_duration_is_refused(org, hours):
    with pytest.raises(IamInvalid):
        await IamService(org).invite_create("t1", "u-own", "nouveau@x.test", None, hours)


async def test_the_invitee_accepts_with_the_token(org):
    invite = await IamService(org).invite_create("t1", "u-adm", "u-new@x.test", None, 24)
    await org.commit()
    membership = await InviteService(org).accept_invite(invite["token"], "u-new")
    await org.commit()
    assert membership.tenant_id == "t1"


async def test_an_expired_invite_is_not_pending(org):
    org.add(Invite(id="old", tenant_id="t1", invited_by="u-own", email="old@x.test", token="tok-old",
                   expires_at=datetime.now(tz=timezone.utc) - timedelta(hours=1)))
    await org.commit()
    (listed,) = [i for i in await IamService(org).invites("t1", "u-own") if i["id"] == "old"]
    assert listed["pending"] is False


async def test_another_admin_of_the_organisation_revokes(org):
    invite = await IamService(org).invite_create("t1", "u-own", "nouveau@x.test", None, 24)
    await org.commit()
    revoked = await IamService(org).invite_revoke("t1", "u-adm", invite["id"])
    await org.commit()
    assert revoked["pending"] is False


async def test_an_invitation_of_another_organisation_is_not_found(org):
    invite = await IamService(org).invite_create("t1", "u-own", "nouveau@x.test", None, 24)
    await org.commit()
    with pytest.raises(IamNotFound):
        await IamService(org).invite_revoke("t2", "u-other", invite["id"])
    with pytest.raises(IamNotFound):
        await IamService(org).invite_revoke("t1", "u-own", "inconnue")
