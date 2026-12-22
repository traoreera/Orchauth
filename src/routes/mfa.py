from __future__ import annotations

from typing import Any, Optional, TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from xcore.kernel.api import AuthPayload, get_current_user

from ..services.auth import AuthenticationService
from ..services.mfa import MFAAlreadyEnabled, MFAService
from ..utils.http import get_client_ip
from ..utils.rate_limit import RateLimiter

if TYPE_CHECKING:
    from ..services.token import TokenService
    from ..utils.cookies import SessionCookies


class VerifyMFARequest(BaseModel):
    code: str


class EnableMFARequest(BaseModel):
    code: str


class MfaVerifyLoginRequest(BaseModel):
    mfa_token: str
    code: str


class DisableMFARequest(BaseModel):
    code: str


def mfa_router(
    db: Any, token_service: Optional[TokenService] = None, cache: Any = None, cookies: Optional[SessionCookies] = None
) -> APIRouter:
    router = APIRouter(prefix="/mfa", tags=["mfa"])

    _rl_verify_login = RateLimiter(cache, max_calls=5, period=60).for_route("mfa-verify-login")
    _rl_setup        = RateLimiter(cache, max_calls=5, period=60).for_route("mfa-setup")
    _rl_enable       = RateLimiter(cache, max_calls=5, period=60).for_route("mfa-enable")
    _rl_verify       = RateLimiter(cache, max_calls=5, period=60).for_route("mfa-verify")
    _rl_disable      = RateLimiter(cache, max_calls=5, period=60).for_route("mfa-disable")

    @router.post("/verify-login")
    async def verify_mfa_login(body: MfaVerifyLoginRequest, request: Request, _rl: None = Depends(_rl_verify_login)) -> Any:
        """La même seconde étape que `POST /auth/verify-mfa`, par le même service ; seuls diffèrent les codes d'erreur, gardés pour ses clients :
        401 pour un défi invalide, 400 pour un mauvais code."""
        if token_service is None or cookies is None:
            raise HTTPException(status_code=503, detail="Service non configuré")
        try:
            token_service.verify_mfa_challenge_token(body.mfa_token)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc))

        async with db.session() as session:
            try:
                result = await AuthenticationService(session, token_service, cache=cache).verify_mfa_and_issue_token(
                    mfa_token=body.mfa_token, totp_code=body.code, ip_address=get_client_ip(request)
                )
            except ValueError:
                raise HTTPException(status_code=400, detail="Code TOTP invalide ou expiré")
            await session.commit()
        return cookies.opened(request, "/mfa/verify-login", result)

    @router.post("/setup")
    async def setup_totp(
        user: AuthPayload = Depends(get_current_user),
        _rl: None = Depends(_rl_setup),
    ) -> Any:
        async with db.session() as session:
            svc = MFAService(session)
            try:
                result = await svc.setup_totp(user["sub"])
                await session.commit()
                return result
            except MFAAlreadyEnabled as exc:
                raise HTTPException(status_code=409, detail=str(exc))
            except ValueError as exc:
                raise HTTPException(status_code=404, detail=str(exc))
            except RuntimeError as exc:
                raise HTTPException(status_code=500, detail=str(exc))

    @router.post("/enable")
    async def enable_mfa(
        body: EnableMFARequest,
        user: AuthPayload = Depends(get_current_user),
        _rl: None = Depends(_rl_enable),
    ) -> Any:
        async with db.session() as session:
            svc = MFAService(session)
            success = await svc.enable_mfa(user["sub"], body.code)
            if not success:
                raise HTTPException(status_code=400, detail="Invalid TOTP code")
            await session.commit()
            return {"mfa_enabled": True}

    @router.post("/verify")
    async def verify_totp(
        body: VerifyMFARequest,
        user: AuthPayload = Depends(get_current_user),
        _rl: None = Depends(_rl_verify),
    ) -> Any:
        async with db.session() as session:
            svc = MFAService(session)
            valid = await svc.verify_totp(user["sub"], body.code)
            return {"valid": valid}

    @router.delete("/", status_code=status.HTTP_204_NO_CONTENT)
    async def disable_mfa(
        body: DisableMFARequest,
        user: AuthPayload = Depends(get_current_user),
        _rl: None = Depends(_rl_disable),
    ) -> None:
        async with db.session() as session:
            svc = MFAService(session)
            if not await svc.verify_totp(user["sub"], code=body.code):
                raise HTTPException(status_code=400, detail="Code TOTP invalide ou expiré")
            await svc.disable_mfa(user["sub"])
            await session.commit()

    return router
