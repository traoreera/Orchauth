from __future__ import annotations

from typing import Any, Optional, TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr
from xcore.kernel.api import AuthPayload, get_current_user

from ..repositories.user import UserRepository
from ..services.audit import AuditService
from ..services.auth.password import _check_password_policy, get_pwd_context
from ..services.auth.username import normalize_username
from ..services.mfa import MFAService

from ..services.events import XAuthEvents
from ..services.auth.session import SessionService

if TYPE_CHECKING:
    from ..services.token import TokenService
    from ..utils.cookies import SessionCookies
    from xcore.kernel.events import EventBus as EB

class ChangeUsernameRequest(BaseModel):
    username: str
    password: str
    opt_code: str | None = None


class ChangeEmailRequest(BaseModel):
    new_email: EmailStr
    password: str
    opt_code: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str
    opt_code: str | None = None


def account_router(
    db: Any, token_service: TokenService, cookies: SessionCookies, event_bus: Optional[EB] = None, cache: Any = None
) -> APIRouter:
    router = APIRouter(prefix="/account", tags=["account"])

    @router.patch("/username", status_code=status.HTTP_200_OK)
    async def change_username(
        body: ChangeUsernameRequest,
        user: AuthPayload = Depends(get_current_user),
    ) -> Any:
        """Choisit ou change son nom d'utilisateur (une seconde façon de se connecter). Mêmes garanties que le changement d'adresse : mot de passe, et code OTP si la MFA est active."""
        try:
            name = normalize_username(body.username)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        async with db.session() as session:
            repo = UserRepository(session)
            u = await repo.get(user["sub"])
            if not u:
                raise HTTPException(status_code=404, detail="Utilisateur introuvable")
            if u.mfa_enabled:
                if not body.opt_code:
                    raise HTTPException(status_code=400, detail="Code OTP requis pour changer le nom d'utilisateur")
                if not await MFAService(session).verify_totp(user_id=u.id, code=body.opt_code):
                    raise HTTPException(status_code=400, detail="Code OTP incorrect")
            if not u.hashed_password or not get_pwd_context().verify(body.password, u.hashed_password):
                raise HTTPException(status_code=400, detail="Mot de passe incorrect")
            taken = await repo.get_by_username(name)
            if taken and taken.id != u.id:
                raise HTTPException(status_code=409, detail="Ce nom d'utilisateur est déjà pris")
            if u.username != name:
                previous = u.username
                u.username = name
                await AuditService(session).log_event(
                    action="user.username_changed", user_id=u.id, resource="user", resource_id=u.id, metadata={"from": previous, "to": name}
                )
            await session.commit()
            return {"username": u.username}

    @router.patch("/email", status_code=status.HTTP_200_OK)
    async def change_email(
        body: ChangeEmailRequest,
        user: AuthPayload = Depends(get_current_user),
    ) -> Any:
        async with db.session() as session:
            repo = UserRepository(session)
            u = await repo.get(user["sub"])
            if not u:
                raise HTTPException(status_code=404, detail="Utilisateur introuvable")

            # verifie si l'utilisateur a activé la MFA, si oui, il faut vérifier le code OTP
            if u.mfa_enabled:
                if not body.opt_code:
                    raise HTTPException(status_code=400, detail="Code OTP requis pour changer l'email")

                mfa_service = MFAService(session)

                if not await mfa_service.verify_totp(user_id=u.id, code=body.opt_code):
                    raise HTTPException(status_code=400, detail="Code OTP incorrect")

            # Vérifie le mot de passe actuel
            if not u.hashed_password or not get_pwd_context().verify(body.password, u.hashed_password):
                raise HTTPException(status_code=400, detail="Mot de passe incorrect")

            # Vérifie que le nouvel email n'est pas déjà utilisé
            existing = await repo.get_by_email(str(body.new_email))
            if existing and existing.id != u.id:
                raise HTTPException(status_code=409, detail="Cette adresse e-mail est déjà utilisée")

            u.email = str(body.new_email)
            await session.commit()
            return {"email": u.email}

    @router.patch("/password", status_code=status.HTTP_200_OK)
    async def change_password(
        body: ChangePasswordRequest,
        request: Request,
        response: Response,
        user: AuthPayload = Depends(get_current_user),
    ) -> Any:
        async with db.session() as session:
            repo = UserRepository(session)
            u = await repo.get(user["sub"])
            if not u:
                raise HTTPException(status_code=404, detail="Utilisateur introuvable")
            if u.mfa_enabled:
                if not body.opt_code:
                    raise HTTPException(status_code=400, detail="Code OTP requis pour changer le mot de passe")

                mfa_service = MFAService(session)

                if not await mfa_service.verify_totp(user_id=u.id, code=body.opt_code):
                    raise HTTPException(status_code=400, detail="Code OTP incorrect")

            if not u.hashed_password or not get_pwd_context().verify(body.current_password, u.hashed_password):
                raise HTTPException(status_code=400, detail="Mot de passe actuel incorrect")

            try:
                _check_password_policy(body.new_password)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            u.hashed_password = get_pwd_context().hash(body.new_password)
            u.must_change_password = False  # il a choisi le sien : le provisoire n'existe plus
            await session.flush()
            # Le mot de passe et la fermeture des sessions se valident ENSEMBLE ; l'avis (`xauth.password.changed`, que xpulse relaie à l'utilisateur) ne
            # part qu'ensuite : s'il échoue, les sessions de celui dont on se protège sont déjà fermées.
            closed = await SessionService(session, token_service, cache=cache).close_all(user["sub"])
            await session.commit()
        cookies.close_if_among(request, "/account/password", response, closed)
        await XAuthEvents(bus=event_bus).password_changed(user_id=user["sub"])
        return {"ok": True}

    return router
