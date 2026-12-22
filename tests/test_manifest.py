"""Ce que le manifeste et les actions IPC promettent aux autres plugins."""

import logging
from pathlib import Path
from types import SimpleNamespace

import yaml

from src.ipc import IPCCommands
from src.utils.cookies import CookieSettings
from tests.web import add_user, web_host

MANIFEST = yaml.safe_load((Path(__file__).parents[1] / "plugin.yaml").read_text(encoding="utf-8"))


def test_the_plugins_that_ask_who_belongs_to_an_organisation_are_named():
    assert {"xcore-doctype", "iam", "hr", "xflow", "xlicense", "xpulse"} == set(MANIFEST["allowed_callers"])


def test_the_shipped_cookies_are_the_safe_ones():
    shipped = CookieSettings.read(MANIFEST["cookies"])
    assert shipped == CookieSettings() and shipped.secure is True


async def test_listing_the_members_leaves_no_trace_of_them_in_the_log(tmp_path, caplog, capsys, monkeypatch):
    lines = []
    monkeypatch.setattr("src.ipc.logger", SimpleNamespace(info=lambda *a, **k: lines.append((a, k)), warning=lambda *a, **k: lines.append((a, k)), exception=lambda *a, **k: lines.append((a, k))))
    async with web_host(tmp_path) as h:
        await add_user(h)
        with caplog.at_level(logging.DEBUG):
            r = await IPCCommands._ipc_list_tenant_users(SimpleNamespace(_db=h.db), {"tenant_id": "acme"})
    assert r["users"] == [{"id": "alice", "email": "alice@x.test", "active": True}]
    assert lines == []
