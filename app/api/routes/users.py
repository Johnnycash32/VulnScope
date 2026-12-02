from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.user import CertWatchKeyUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserOut)
def read_current_user(user: User = Depends(get_current_user)) -> User:
    return user


@router.patch("/me/certwatch-key", response_model=UserOut)
def update_certwatch_key(
    payload: CertWatchKeyUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    key = (payload.certwatch_api_key or "").strip() or None
    user.certwatch_api_key = key
    db.add(user)
    db.commit()
    db.refresh(user)
    return user