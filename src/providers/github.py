from __future__ import annotations

import httpx

from .base import OAuthProvider, OAuthUserInfo


class GitHubProvider(OAuthProvider):
    name = "github"
    auth_url = "https://github.com/login/oauth/authorize"
    token_url = "https://github.com/login/oauth/access_token"
    scopes = ["read:user", "user:email"]

    async def get_user_info(self, access_token: str) -> OAuthUserInfo:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient() as client:
            user_resp = await client.get(
                "https://api.github.com/user",
                headers=headers,
                timeout=10,
            )
            user_resp.raise_for_status()
            data = user_resp.json()

            # L'adresse du profil est ce que la personne affiche ; ce qu'elle a PROUVÉ est dans /user/emails.
            emails_resp = await client.get(
                "https://api.github.com/user/emails",
                headers=headers,
                timeout=10,
            )
            emails = emails_resp.json() if emails_resp.status_code == 200 else []

        proved = [e["email"] for e in emails if e.get("verified")]
        primary = next((e["email"] for e in emails if e.get("verified") and e.get("primary")), None)
        shown = data.get("email")
        email = shown if shown in proved else primary or next(iter(proved), None)
        if not email:
            raise ValueError("GitHub n'a pas retourné d'adresse email vérifiée.")

        return OAuthUserInfo(
            provider=self.name,
            provider_user_id=str(data["id"]),
            email=email,
            email_verified=True,
            name=data.get("name") or data.get("login"),
            avatar_url=data.get("avatar_url"),
            raw=data,
        )
