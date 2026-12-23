"""Les permissions d'un membre se calculent à CHAQUE requête : il faut donc que ce soit léger, et toujours exact.

Mesuré sur une vraie installation : le rôle d'administrateur d'un ERP porte plus de trois mille permissions, le jeton se décode
deux fois par requête, et chaque décodage construisait un objet par permission — 6 300 objets et 70 ms avant d'avoir lu quoi que
ce soit. Le cache de cinq minutes prévu pour l'éviter n'avait jamais servi (son écriture passait `ex=` au cache d'xcore, qui
attend `ttl=`) et n'aurait pas dû : rien ne le vidait quand un membre est désactivé ni quand un rôle global change.
"""

from sqlalchemy import delete, event, update

from src.models import Permission, Role, Tenant, TenantMember, User
from src.models.rbac import MemberPermission, MemberRole
from src.services.rbac.permissions import PermissionService
from src.services.rbac.roles import RoleService
from tests.web import Cache

MANY = 400


async def organisation(session):
    """Une organisation, un membre : un rôle principal aux nombreuses permissions (dont une inactive), un second rôle, un droit direct."""
    tenant, user = Tenant(name="acme", slug="acme"), User(email="alice@acme.test")
    main = Role(name="admin", permissions=[Permission(name=f"erp:type_{i:03d}:read") for i in range(MANY)] + [Permission(name="erp:retire:read", active=False)])
    extra = Role(name="caissier", tenant=tenant, permissions=[Permission(name="caisse:cash_sale:write"), Permission(name="caisse:cash_session:read")])
    direct = Permission(name="stock:item:read")
    session.add_all([tenant, user, main, extra, direct])
    await session.flush()
    session.add_all([
        TenantMember(user_id=user.id, tenant_id=tenant.id, role_id=main.id),
        MemberRole(user_id=user.id, tenant_id=tenant.id, role_id=extra.id),
        MemberPermission(user_id=user.id, tenant_id=tenant.id, permission_id=direct.id),
    ])
    await session.flush()
    session.expunge_all()  # comme une requête : rien n'est déjà en mémoire
    expected = sorted([f"erp:type_{i:03d}:read" for i in range(MANY)] + ["caisse:cash_sale:write", "caisse:cash_session:read", "stock:item:read"])
    return user.id, tenant.id, main.id, extra.id, expected


class Watch:
    """Ce qu'un calcul demande à la base : ses instructions, et les objets `Permission` qu'il fait construire."""

    def __init__(self, session):
        self.statements, self.objects, self._engine = [], 0, session.bind.sync_engine

    def __enter__(self):
        event.listen(self._engine, "before_cursor_execute", self._statement)
        event.listen(Permission, "load", self._object)
        return self

    def __exit__(self, *exc):
        event.remove(self._engine, "before_cursor_execute", self._statement)
        event.remove(Permission, "load", self._object)

    def _statement(self, conn, cursor, statement, *rest):
        self.statements.append(" ".join(statement.split()))

    def _object(self, target, context):
        self.objects += 1


async def test_the_names_are_read_in_one_statement_without_an_object_per_permission(session):
    uid, tid, *_, expected = await organisation(session)
    with Watch(session) as seen:
        assert await PermissionService(session).get_permissions_for_user(uid, tid) == expected  # l'inactive n'y est pas
    by_role = [s for s in seen.statements if "xauth_role_permissions" in s]
    assert len(by_role) == 1, by_role  # les deux rôles ensemble, pas une lecture par rôle
    assert by_role[0].startswith("SELECT DISTINCT xauth_permissions.name FROM")  # des noms, pas des lignes entières
    assert seen.objects == 1  # le seul droit direct du membre ; avant : un objet par permission de chaque rôle (403 ici, 3 000 en vrai)
    assert len(seen.statements) <= 6, seen.statements


async def test_what_a_deleted_role_left_behind_gives_nothing(session):
    """Un rôle supprimé dont il resterait des lignes d'association : comme avant, il ne donne rien."""
    uid, tid, _, extra, expected = await organisation(session)
    await session.execute(update(MemberRole).where(MemberRole.role_id == extra).values(role_id="parti"))
    assert await PermissionService(session).get_permissions_for_user(uid, tid) == [p for p in expected if not p.startswith("caisse:")]
    await session.execute(delete(Role).where(Role.id == extra))  # ses liens vers les permissions restent dans la table d'association
    await session.execute(update(MemberRole).where(MemberRole.role_id == "parti").values(role_id=extra))
    assert await PermissionService(session).get_permissions_for_user(uid, tid) == [p for p in expected if not p.startswith("caisse:")]


async def test_a_right_taken_away_is_gone_at_the_very_next_request(session):
    """Avec un cache qui fonctionne (la signature de celui d'xcore). Aucun de ces retraits ne vidait le cache par utilisateur :
    le « réparer » les aurait laissés agir cinq minutes."""
    uid, tid, main, _, expected = await organisation(session)
    cache = Cache()
    now = lambda: PermissionService(session, cache=cache).get_permissions_for_user(uid, tid)
    assert await now() == expected and await now() == expected
    assert not [key for key in cache.data if "perms" in key]  # rien ne se garde d'une requête à l'autre

    gone = next(p for p in (await RoleService(session, cache=cache).get_role(main)).permissions if p.name == "erp:type_007:read")
    await RoleService(session, cache=cache).remove_permission_from_role(main, gone.id)  # un rôle GLOBAL change
    session.expunge_all()
    assert "erp:type_007:read" not in await now()

    await session.execute(update(Permission).where(Permission.name == "erp:type_008:read").values(active=False))  # un plugin retire un droit
    assert "erp:type_008:read" not in await now()

    await session.execute(update(TenantMember).where(TenantMember.user_id == uid).values(user_tenant_status=False))  # le membre est désactivé
    assert await now() == []
