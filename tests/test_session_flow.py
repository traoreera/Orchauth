"""Le parcours de session, là où il laissait passer quelque chose (tests/web.py : les vraies routes)."""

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
