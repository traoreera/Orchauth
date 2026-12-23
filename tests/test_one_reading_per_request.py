"""Le compte, ses rôles et ses permissions se lisent UNE fois par requête, alors qu'xcore décode le jeton à ses deux portes.

Mesuré sur une vraie installation : les deux décodages faisaient à eux seuls 20 des 25 millisecondes d'une requête authentifiée. Ce que la première porte a
lu sert à la seconde — de la MÊME requête, et de celle-là seulement : rien ne passe d'une requête à la suivante, et la signature, l'expiration et la
fermeture du jeton restent vérifiées à chaque porte.
"""

from sqlalchemy import event, update
from starlette.requests import Request
from xcore.kernel.api.auth import get_auth_backend

import src.backend as backend_module
from src.models import User
from src.services.auth.closed import ClosedTokens
from tests.web import add_user, bearer, login, make_admin, web_host, xcore_host


class Readings:
    """Combien de fois le compte est relu en base : une fois par calcul de l'identité."""

    def __init__(self, host):
        self.accounts, self._engine = 0, host.engine.sync_engine

    def __enter__(self):
        event.listen(self._engine, "before_cursor_execute", self._statement)
        return self

    def __exit__(self, *exc):
        event.remove(self._engine, "before_cursor_execute", self._statement)

    def _statement(self, conn, cursor, statement, *rest):
        self.accounts += "FROM xauth_users" in " ".join(statement.split())


async def member(h, grants=("invites:write", "invites:read")):
    await add_user(h, "alice", tenants=("acme",))
    await make_admin(h, "alice", "acme", grants=grants)
    return (await login(h, "alice", tenant_id="acme")).json()["access_token"]


async def sessions(h, token):
    return await h.client.get(f"{h.prefix}/auth/sessions", headers=bearer(token))


def door(token, shared):
    """Une porte d'xcore sur une requête : chacune construit SON objet `Request`, sur le même `scope` — donc le même `state`."""
    return Request({"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": [(b"authorization", f"Bearer {token}".encode())], "state": shared})


async def through(token, shared):
    """Ce que fait xcore à chaque porte : extraire le jeton de la requête, puis le décoder."""
    backend, request = get_auth_backend(), door(token, shared)
    return await backend.decode_token(await backend.extract_token(request))


async def test_a_request_reads_the_account_once_behind_both_doors(tmp_path):
    async with xcore_host(tmp_path) as h:
        token = await member(h)

        with Readings(h) as read:
            answer = await sessions(h, token)

        assert answer.status_code == 200
        assert read.accounts == 1


async def test_the_next_request_reads_again_and_sees_what_changed(tmp_path):
    """Le client de test fait passer toutes ses requêtes dans la même tâche : si quoi que ce soit survivait à une requête, on le verrait ici."""
    async with xcore_host(tmp_path) as h:
        token = await member(h)
        with Readings(h) as read:
            assert [(await sessions(h, token)).status_code for _ in range(3)] == [200, 200, 200]
        assert read.accounts == 3

        async with h.db.session() as s:
            await s.execute(update(User).where(User.id == "alice").values(is_active=False))

        assert (await sessions(h, token)).status_code == 401


async def test_both_doors_receive_the_same_identity_each_its_own(tmp_path):
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}

        first = await through(token, shared)
        first["permissions"].append("admin:*")  # ce qu'une porte ferait de sa copie
        first["user"]["tenant_id"] = "globex"
        with Readings(h) as read:
            second = await through(token, shared)

        assert read.accounts == 0
        assert (second["sub"], second["roles"], sorted(second["permissions"]), second["user"]) == (
            "alice", ["tenant_admin"], ["invites:read", "invites:write"], {"email": "alice@x.test", "tenant_id": "acme"})
        second["permissions"].clear()
        assert sorted((await through(token, shared))["permissions"]) == ["invites:read", "invites:write"]


async def test_a_session_closed_meanwhile_is_refused_at_the_second_door(tmp_path):
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}
        assert await through(token, shared) is not None

        await ClosedTokens(h.cache, h.tokens.access_expire).close(h.tokens.verify_access_token(token)["jti"])

        assert await through(token, shared) is None


async def test_an_expired_or_forged_token_is_refused_at_the_second_door(tmp_path, monkeypatch):
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}
        assert await through(token, shared) is not None

        assert await through(token[:-4] + "AAAA", shared) is None  # même requête, signature fausse

        def expired(token):
            raise ValueError("Token expiré")

        monkeypatch.setattr(h.tokens, "verify_access_token", expired)  # le même jeton, qui expire entre les deux portes
        assert await through(token, shared) is None


async def test_another_token_on_the_same_request_gets_its_own_identity(tmp_path):
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}
        await add_user(h, "bob", tenants=("acme",))
        other = (await login(h, "bob", tenant_id="acme")).json()["access_token"]
        assert (await through(token, shared))["sub"] == "alice"

        seen = await through(other, shared)

        assert (seen["sub"], seen["permissions"]) == ("bob", [])


async def test_decoding_without_a_request_always_reads(tmp_path):
    """Un appel IPC, un travail différé : `decode_token` seul, sans requête où reprendre quoi que ce soit — même juste après une requête du même jeton."""
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}
        backend = get_auth_backend()
        assert await through(token, shared) is not None

        with Readings(h) as read:
            assert await backend.decode_token(token) is not None
            await backend.extract_token(door(token, shared))  # une extraction ne vaut que pour le décodage qui la suit
            assert await backend.decode_token(token) is not None
            assert await backend.decode_token(token) is not None

        assert read.accounts == 2


async def test_a_request_that_lasts_asks_again(tmp_path, monkeypatch):
    """Un flux ouvert des heures ne garde pas l'identité de son ouverture."""
    async with web_host(tmp_path) as h:
        token, shared = await member(h), {}
        clock = [1000.0]
        monkeypatch.setattr(backend_module.time, "monotonic", lambda: clock[0])
        assert await through(token, shared) is not None

        clock[0] += backend_module.SAME_REQUEST - 0.01
        with Readings(h) as read:
            assert await through(token, shared) is not None
        assert read.accounts == 0

        clock[0] += 0.02
        async with h.db.session() as s:
            await s.execute(update(User).where(User.id == "alice").values(is_active=False))
        assert await through(token, shared) is None


async def test_a_request_without_a_state_is_simply_read_again(tmp_path):
    """xcore passe aussi des requêtes d'un autre genre (un adaptateur) : sans `state`, chaque porte lit, comme avant."""

    class Bare:
        headers, cookies, query_params = {}, {}, {}

    async with web_host(tmp_path) as h:
        token, backend = await member(h), get_auth_backend()
        request = Bare()
        request.headers = {"authorization": f"Bearer {token}"}

        with Readings(h) as read:
            for _ in range(2):
                assert await backend.decode_token(await backend.extract_token(request)) is not None

        assert read.accounts == 2
