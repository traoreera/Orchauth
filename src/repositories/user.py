from __future__ import annotations

from typing import Optional

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import selectinload

from ..models.user import User, TenantMember
from .base import BaseRepository



class UserRepository(BaseRepository[User]):
    model = User

    async def get_by_email(self, email: str) -> Optional[User]:
        """Sans tenir compte de la casse : c'est la même boîte. Une base d'avant peut porter deux comptes qui ne diffèrent que par elle ; l'écriture
        exacte passe alors d'abord, puis le plus ancien, pour que la réponse soit toujours la même."""
        exact = email.strip()
        result = await self.session.execute(
            select(User)
            .where(or_(User.email == exact, func.lower(User.email) == exact.lower()))
            .order_by(case((User.email == exact, 0), else_=1), User.created_at, User.id)
            .limit(1)
        )
        return result.scalars().first()

    async def get_by_username(self, username: str) -> Optional[User]:
        result = await self.session.execute(
            select(User).where(User.username == username.strip().lower())
        )
        return result.scalar_one_or_none()

    async def get_by_identifier(self, identifier: str) -> Optional[User]:
        """Pour la connexion : ce qui contient `@` est une adresse, le reste un nom d'utilisateur."""
        ident = identifier.strip()
        if "@" in ident:
            return await self.get_by_email(ident)
        return await self.get_by_username(ident)

    async def get_with_memberships(self, user_id: str) -> Optional[User]:
        result = await self.session.execute(
            select(User)
            .options(selectinload(User.tenant_memberships))
            .where(User.id == user_id)
        )
        return result.scalar_one_or_none()

    async def list_all(self, limit: int = 50, offset: int = 0) -> list[User]:
        result = await self.session.execute(
            select(User).order_by(User.created_at.desc()).limit(limit).offset(offset)
        )
        return list(result.scalars().all())


class TenantMemberRepository(BaseRepository[TenantMember]):
    model = TenantMember

    async def get_membership(
        self, user_id: str, tenant_id: str
    ) -> Optional[TenantMember]:
        result = await self.session.execute(
            select(TenantMember)
            .where(TenantMember.user_id == user_id)
            .where(TenantMember.tenant_id == tenant_id)
        )
        return result.scalar_one_or_none()

    async def get_active_membership(self, user_id: str, tenant_id: str) -> Optional[TenantMember]:
        """L'appartenance qui DONNE des droits. Désactivée, elle ne vaut pas mieux qu'absente : tout ce qui juge un droit passe par ici ;
        `get_membership` sert à gérer la fiche elle-même."""
        membership = await self.get_membership(user_id, tenant_id)
        return membership if membership is not None and membership.user_tenant_status else None

    async def get_memberships_for_user(self, user_id: str) -> list[TenantMember]:
        result = await self.session.execute(
            select(TenantMember).where(TenantMember.user_id == user_id)
        )
        return list(result.scalars().all())

    async def get_active_memberships(self, user_id: str) -> list[TenantMember]:
        """Les organisations où ce compte peut ENTRER. Aucune : il n'en a pas (à lui d'en créer ou d'en rejoindre une) ; membre partout désactivé : refusé."""
        memberships = await self.get_memberships_for_user(user_id)
        active = [m for m in memberships if m.user_tenant_status]
        if memberships and not active:
            raise ValueError("Your account is desactivate on this organisation")
        return active

    async def get_members_of_tenant(self, tenant_id: str) -> list[TenantMember]:
        result = await self.session.execute(
            select(TenantMember)
            .options(selectinload(TenantMember.user))
            .where(TenantMember.tenant_id == tenant_id)
        )
        return list(result.scalars().all())

    async def user_tenant_status(self, tenant_id: str, user_id: str, status: bool) -> dict:
        # 1. Vérifier si l'utilisateur appartient bien au tenant
        has_membership = (await self.session.execute(
            select(TenantMember)
            .where(TenantMember.user_id == user_id)
            .where(TenantMember.tenant_id == tenant_id)
        )).scalar_one_or_none()

        if not has_membership:
            return {"error": "User not found in this tenant"}

        # 2. Mettre à jour le statut de l'utilisateur — scopé au tenant ET à l'utilisateur,
        # jamais l'un sans l'autre (sinon désactive l'utilisateur dans tous ses tenants).
        await self.session.execute(
            update(TenantMember)
            .where(TenantMember.user_id == user_id)
            .where(TenantMember.tenant_id == tenant_id)
            .values(user_tenant_status=status)
        )
        
        # 3. Valider la transaction
        await self.session.flush()

        return {
            "user_id": user_id,
            "status": status
        }