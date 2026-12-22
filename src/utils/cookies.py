"""Les cookies de session, à un seul endroit : les réglages (`cookies:` du manifeste) et la fabrique que toutes les routes emploient.

Deux cookies HttpOnly, pour un client WEB (un client natif garde ses jetons dans le corps et ignore les cookies) :
  - `access_token`  : le jeton d'accès, lu par `XAuthBackend.extract_token` sur TOUTES les routes de l'hôte, donc posé sur « / » ;
  - `xauth_refresh` : le jeton de rafraîchissement, que seules les routes d'auth lisent : il ne part donc que vers elles.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse

if TYPE_CHECKING:
    from ..services.token import TokenService

ACCESS_COOKIE = "access_token"
REFRESH_COOKIE = "xauth_refresh"

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off"}
_SAMESITE = ("lax", "strict", "none")
_KEYS = ("secure", "samesite", "path")
_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+=:@%/-]*")  # jamais « ; » ni « , » ni un blanc : ils termineraient l'attribut


@dataclass(frozen=True)
class CookieSettings:
    """Le bloc `cookies:` du manifeste, chaque valeur surchargeable par `XAUTH_COOKIE_<CLÉ>`. Sûrs par défaut ; une valeur invalide est refusée au chargement."""

    secure: bool = True
    samesite: str = "lax"
    path: str | None = None  # chemin du cookie de rafraîchissement ; None = déduit de la requête (voir `SessionCookies.refresh_path`)

    @classmethod
    def read(cls, section: Any, env: Mapping[str, str] | None = None) -> CookieSettings:
        if section is not None and not isinstance(section, dict):
            raise ValueError("[xauth] cookies : un bloc de réglages est attendu (secure, samesite, path)")
        section = section or {}
        unknown = sorted(str(k) for k in section if k not in _KEYS)
        if unknown:
            raise ValueError(f"[xauth] cookies : réglage inconnu {', '.join(unknown)} (connus : {', '.join(_KEYS)})")

        def pick(key: str) -> tuple[str, Any]:
            name = f"XAUTH_COOKIE_{key.upper()}"
            value = (env or {}).get(name)
            if value not in (None, ""):
                return name, value
            return f"cookies.{key}", section.get(key)

        where, raw = pick("secure")
        if raw is None:
            secure = True
        elif isinstance(raw, bool):
            secure = raw
        elif str(raw).strip().lower() in _TRUE | _FALSE:
            secure = str(raw).strip().lower() in _TRUE
        else:
            raise ValueError(f"[xauth] {where} : {raw!r} n'est ni true ni false")

        where, raw = pick("samesite")
        samesite = "lax" if raw is None else str(raw).strip().lower()
        if samesite not in _SAMESITE:
            raise ValueError(f"[xauth] {where} : {raw!r} n'est pas l'une des valeurs {', '.join(_SAMESITE)}")
        if samesite == "none" and not secure:
            raise ValueError(f"[xauth] {where} : samesite none exige secure true (les navigateurs refusent un tel cookie sans Secure)")

        where, raw = pick("path")
        path = None if raw is None else str(raw).strip()
        if path is not None and not _PATH.fullmatch(path):
            raise ValueError(f"[xauth] {where} : {raw!r} n'est pas un chemin (il commence par « / », sans blanc ni « ; »)")
        return cls(secure=secure, samesite=samesite, path=path)

    def warnings(self) -> list[str]:
        """Ce que l'opérateur doit savoir de SES réglages, dit une fois au démarrage."""
        found = []
        if not self.secure:
            found.append("cookies.secure = false : les jetons de session partent en CLAIR sur http. À réserver au développement sur une adresse du réseau local ; en production, servez l'hôte en https et remettez true.")
        if self.samesite == "none":
            found.append("cookies.samesite = none : les cookies de session accompagnent les requêtes de N'IMPORTE QUEL site. Rien d'autre ne protège alors d'une requête forgée (CSRF) : bornez CORS et préférez lax.")
        return found


class SessionCookies:
    """Ouvre et ferme une session côté navigateur. Une seule instance par plugin, partagée par toutes les routes."""

    def __init__(self, settings: CookieSettings, token_service: TokenService) -> None:
        self._settings = settings
        self._token = token_service

    # ── Lire ──────────────────────────────────────────────────────────────

    def refresh_token(self, request: Request, body_token: str | None) -> tuple[str, bool]:
        """Le jeton de rafraîchissement et s'il vient du COOKIE. Celui du corps a la priorité (clients natifs, Desk). Aucun des deux = 401."""
        token = (body_token or "").strip()
        if token:
            return token, False
        token = (request.cookies.get(REFRESH_COOKIE) or "").strip()
        if token:
            return token, True
        raise HTTPException(status_code=401, detail="Missing refresh token")

    # ── Écrire ────────────────────────────────────────────────────────────

    def refresh_path(self, request: Request, route: str) -> str:
        """Le chemin sous lequel le plugin est servi (`/app/auth`), déduit de la requête : l'adresse demandée moins `route`, le chemin de la route DANS le
        plugin. xcore ne dit pas à un plugin sous quel préfixe il le monte (`app.plugin_prefix`), mais l'adresse à laquelle le navigateur vient de
        l'atteindre est par définition la bonne. Un proxy qui retire un préfixe sans l'annoncer (`root_path`) fausserait la déduction : `cookies.path`
        le règle à la main."""
        if self._settings.path is not None:
            return self._settings.path
        path = request.scope.get("path") or ""
        root = (request.scope.get("root_path") or "").rstrip("/")
        if root and path != root and not path.startswith(root + "/"):
            path = root + path
        prefix = path[: -len(route)] if path.endswith(route) else ""
        return prefix if _PATH.fullmatch(prefix) else "/"  # pas de déduction sûre : le cookie marche partout, comme avant

    def opened(self, request: Request, route: str, result: dict[str, Any], *, by_cookie: bool = False) -> JSONResponse:
        """La réponse d'une route qui ouvre ou renouvelle une session : les jetons dans le corps ET dans les cookies.

        `by_cookie` : le client s'est présenté avec son cookie. Le nouveau jeton de rafraîchissement ne lui est alors PAS rendu dans le corps (`""`, comme
        pour un défi MFA) : un script de la page le lirait, et HttpOnly ne protégerait plus rien.
        """
        refresh, access = result.get("refresh_token"), result.get("access_token")
        response = JSONResponse(content={**result, "refresh_token": ""} if by_cookie else result)
        if not refresh:
            return response  # rien ne s'est ouvert (défi MFA) : une session déjà là n'est ni remplacée ni fermée
        path = self.refresh_path(request, route)
        self._set(response, REFRESH_COOKIE, refresh, path, self._token.refresh_expire * 24 * 3600)  # `refresh_expire` : des JOURS
        if path != "/":
            self._delete(response, REFRESH_COOKIE, "/")  # l'ancien cookie, posé sur « / » : il partirait encore vers toutes les routes, et masquerait celui-ci
        if access:
            self._set(response, ACCESS_COOKIE, access, "/", self._token.access_expire * 60)  # `access_expire` : des MINUTES
        else:
            self._delete(response, ACCESS_COOKIE, "/")  # organisation encore à choisir : le jeton d'une session précédente ne doit pas parler à sa place
        return response

    def closed(self, request: Request, route: str, response: Response) -> Response:
        """Efface les deux cookies, avec le chemin et les attributs de leur pose (un navigateur ignore sinon l'effacement)."""
        for path in dict.fromkeys((self.refresh_path(request, route), "/")):
            self._delete(response, REFRESH_COOKIE, path)
        self._delete(response, ACCESS_COOKIE, "/")
        return response

    def close_if_among(self, request: Request, route: str, response: Response, closed_sessions: set[str]) -> None:
        """Des sessions viennent d'être fermées (`closed_sessions` : leurs jetons hachés) : si celle de ce navigateur en est, ses cookies s'effacent."""
        token = (request.cookies.get(REFRESH_COOKIE) or "").strip()
        if token and self._token.hash_token(token) in closed_sessions:
            self.closed(request, route, response)

    def _set(self, response: Response, key: str, value: str, path: str, max_age: int) -> None:
        response.set_cookie(key=key, value=value, max_age=max_age, path=path, httponly=True, secure=self._settings.secure, samesite=self._settings.samesite)  # type: ignore[arg-type]

    def _delete(self, response: Response, key: str, path: str) -> None:
        response.delete_cookie(key=key, path=path, httponly=True, secure=self._settings.secure, samesite=self._settings.samesite)  # type: ignore[arg-type]
