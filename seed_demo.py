"""Seed demo data for the live VulnScope presentation.

Connects to the database via SessionLocal, promotes
johneludini@gmail.com to admin, sets their password to 'password123', and
creates two pre-verified demo targets so the token-upload step is bypassed.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime

from app.db.session import SessionLocal
from app.core.security import hash_password
from app.models.scan import Scan  # noqa: F401  (registers Scan for Target relationship forward-ref)
from app.models.target import Target
from app.models.user import User

DEMO_EMAIL = "johneludini@gmail.com"
DEMO_PASSWORD = "password123"
DEMO_TARGETS = [
    "https://testphp.vulnweb.com",
    "https://johnnycash32.github.io/john-eludini-portfolio/",
]


def main() -> None:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == DEMO_EMAIL).first()
        if user is None:
            print(f"ERROR: user {DEMO_EMAIL} not found in the database.")
            return

        user.role = "admin"
        user.hashed_password = hash_password(DEMO_PASSWORD)
        db.add(user)

        now = datetime.now(UTC)

        for url in DEMO_TARGETS:
            existing = (
                db.query(Target)
                .filter(Target.user_id == user.id, Target.url == url)
                .first()
            )
            if existing:
                existing.verification_method = "file"
                existing.verified_at = now
                db.add(existing)
                print(f"  Updated existing target: {url}")
                continue

            target = Target(
                user_id=user.id,
                url=url,
                verification_token=secrets.token_hex(32),
                verification_method="file",
                verified_at=now,
            )
            db.add(target)
            print(f"  Created target: {url}")

        db.commit()
        print(f"Seeded demo data for {DEMO_EMAIL} (role={user.role}, password='{DEMO_PASSWORD}')")
        for t in (
            db.query(Target).filter(Target.user_id == user.id).all()
        ):
            print(f"  Target: {t.url} | verified={t.verified_at} | method={t.verification_method}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
