from __future__ import annotations

import json

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.user import CertWatchKeyUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])


class IntegrationUpdate(BaseModel):
    tool: str
    api_key: str | None = None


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


@router.post("/me/integrations")
def save_integration(
    payload: IntegrationUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    data: dict[str, str] = {}
    if user.integrations_json:
        try:
            data = json.loads(user.integrations_json)
        except json.JSONDecodeError:
            data = {}
    key = (payload.api_key or "").strip()
    if key:
        data[payload.tool] = key
    else:
        data.pop(payload.tool, None)
    user.integrations_json = json.dumps(data) if data else None
    if payload.tool.lower() == "certwatch":
        user.certwatch_api_key = key or None
    db.add(user)
    db.commit()
    return {"connected": list(data.keys())}


@router.get("/me/integrations")
def list_integrations(user: User = Depends(get_current_user)) -> dict:
    data: dict[str, str] = {}
    if user.integrations_json:
        try:
            data = json.loads(user.integrations_json)
        except json.JSONDecodeError:
            data = {}
    return {"connected": list(data.keys())}