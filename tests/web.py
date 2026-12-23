"""Un hôte minuscule : les VRAIES routes de session d'xauth, montées sous `/app/auth` comme le fait xcore, une base SQLite jetable, un cache en mémoire.

Le client parle en https : un cookie `Secure` n'y revient que là (`httpx` applique la règle des navigateurs).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from xcore.kernel.api.auth import register_auth_backend, unregister_auth_backend

from src.backend import XAuthBackend
from src.models import Base, Permission, Role, Tenant, TenantMember, User
from src.routes import account_router, auth_router, invites_router, mfa_router, password_router, rbac_router, sessions_router, tenants_router
from src.services.auth import get_pwd_context
from src.services.token import TokenService
from src.utils.cache import account_wide
from src.utils.cookies import CookieSettings, SessionCookies
from src.utils.rate_limit import RateLimitPolicy

PASSWORD = "Alice-Passw0rd!1"
PREFIX = "/app/auth"


class Cache:
    def __init__(self):
        self.data = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ttl=None):
        self.data[key] = value

    async def delete(self, key):
        return self.data.pop(key, None) is not None


class Db:
    """Comme l'adaptateur d'xcore : ce qui sort par une exception n'est PAS validé."""

    def __init__(self, maker):
        self._maker = maker

    @asynccontextmanager
    async def session(self):
        async with self._maker() as s:
            try:
                yield s
                await s.commit()
            except Exception:
                await s.rollback()
                raise


class Events:
    async def user_login(self, **kw): ...
    async def user_login_failed(self, **kw): ...
    async def user_logout(self, **kw): ...
    async def session_refreshed(self, **kw): ...
    async def tenant_created(self, *a, **kw): ...


class Bus:
    def __init__(self):
        self.events = []

    async def emit(self, name, data=None, **kw):
        self.events.append((name, data))


def write_keys(folder):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (folder / "private.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (folder / "public.pem").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return str(folder / "private.pem"), str(folder / "public.pem")


@asynccontextmanager
async def web_host(tmp_path, *, cookies=None, bus=None, access_minutes=10, refresh_days=3, prefix=PREFIX, root_path="", cache=None):
    RateLimitPolicy.configure({"enabled": False})
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/xauth.db")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    db, cache = Db(async_sessionmaker(engine, expire_on_commit=False)), cache or Cache()
    cache = account_wide(cache)  # comme `main.py` : les pièces d'xauth reçoivent un cache commun à toutes les organisations
    tokens = TokenService(*write_keys(tmp_path), access_expire_minutes=access_minutes, refresh_expire_days=refresh_days)
    jar = SessionCookies(CookieSettings.read(cookies), tokens)
    register_auth_backend(XAuthBackend(tokens, db, cache))
    sent, bus = [], bus or Bus()

    async def reset(**kw):
        sent.append(kw)

    mail = SimpleNamespace(password=SimpleNamespace(queue=lambda **kw: sent.append(kw), reset=reset))
    plugin = APIRouter()
    plugin.include_router(auth_router(db, tokens, mail, jar, Events(), cache))
    plugin.include_router(mfa_router(db, tokens, cache=cache, cookies=jar))
    plugin.include_router(sessions_router(db, tokens, jar, cache=cache))
    plugin.include_router(password_router(db, cache, mail, None, tokens))
    plugin.include_router(account_router(db, tokens, jar, event_bus=bus, cache=cache))
    app = FastAPI(root_path=root_path)
    app.include_router(plugin, prefix=prefix)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="https://erp.test") as client:
            yield SimpleNamespace(client=client, db=db, cache=cache, tokens=tokens, bus=bus, sent=sent, prefix=prefix, app=app, engine=engine)
    finally:
        unregister_auth_backend()
        RateLimitPolicy.configure(None)
        await engine.dispose()


async def add_user(host, user_id="alice", tenants=("acme",), **fields):
    async with host.db.session() as s:
        s.add(User(id=user_id, email=f"{user_id}@x.test", hashed_password=get_pwd_context().hash(PASSWORD), is_active=True, **fields))
        for t in tenants:
            if await s.get(Tenant, t) is None:
                s.add(Tenant(id=t, name=t, slug=t))
        await s.flush()
        for t in tenants:
            s.add(TenantMember(user_id=user_id, tenant_id=t, joined_at=datetime.now(tz=timezone.utc)))
    return user_id


async def login(host, user_id="alice", **body):
    return await host.client.post(f"{host.prefix}/login", json={"email": f"{user_id}@x.test", "password": PASSWORD, **body})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


PUBLIC = ("/login", "/logout", "/refresh", "/password/forgot", "/password/reset")  # ce qu'un hôte déclare public pour xauth : on s'y présente sans jeton d'accès


@asynccontextmanager
async def xcore_host(tmp_path, **kw):
    """Le même hôte derrière les DEUX portes d'xcore, comme en production : son `TenantMiddleware`, qui décode le jeton avant qu'aucune organisation ne soit
    connue puis lie la requête à celle du jeton, et la route, qui le décode à son tour ; avec le cache qu'xcore remet à un plugin sous
    `tenancy.isolate_cache`, qui range chaque clé sous l'organisation de la requête en cours."""
    from xcore.configurations.sections import TenancyConfig
    from xcore.kernel.tenancy import TenantMiddleware
    from xcore.kernel.tenancy.services import TenantAwareCache

    plain = Cache()
    async with web_host(tmp_path, cache=TenantAwareCache(plain), **kw) as host:
        host.app.add_middleware(TenantMiddleware, config=TenancyConfig(enabled=True, tenant_claim="tenant_id", public_paths=tuple(host.prefix + p for p in PUBLIC)))
        host.stored = plain.data  # les clés telles qu'elles sont rangées, organisation comprise
        yield host


class Mute:
    """Un service d'envoi qui ne dit rien."""

    def __getattr__(self, name):
        async def nothing(*a, **kw): ...

        return nothing


def mount_organisation(host, events=None):
    """Les routes qui gèrent une organisation : invitations, membres, rôles."""
    for router in (invites_router(host.db, SimpleNamespace(invite=Mute()), events), tenants_router(host.db), rbac_router(host.db, cache=host.cache)):
        host.app.include_router(router, prefix=host.prefix)


async def make_admin(host, user_id, tenant, grants=("invites:write", "invites:read")):
    async with host.db.session() as s:
        if await s.get(Role, "tenant_admin") is None:
            s.add(Role(id="tenant_admin", name="tenant_admin", permissions=[Permission(name=g, active=True) for g in grants]))
            await s.flush()
        await s.execute(update(TenantMember).where(TenantMember.user_id == user_id, TenantMember.tenant_id == tenant).values(role_id="tenant_admin"))


async def disable(host, user_id, tenant):
    async with host.db.session() as s:
        await s.execute(update(TenantMember).where(TenantMember.user_id == user_id, TenantMember.tenant_id == tenant).values(user_tenant_status=False))


def set_cookies(response) -> dict[tuple[str, str], dict]:
    """Les cookies qu'une réponse pose ou efface : (nom, chemin) -> {value, max-age, secure, samesite, httponly}."""
    found = {}
    for line in response.headers.get_list("set-cookie"):
        for name, m in SimpleCookie(line).items():
            found[name, m["path"]] = {"value": m.value, "max-age": int(m["max-age"]), "secure": bool(m["secure"]), "samesite": m["samesite"], "httponly": bool(m["httponly"])}
    return found
