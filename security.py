import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from pwdlib import PasswordHash

from models import UserSession


_password_hash = PasswordHash.recommended()

SESSION_COOKIE = "bloodconnect_session"
SESSION_LIFETIME = timedelta(hours=12)


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, saved_hash: str) -> bool:
    try:
        return _password_hash.verify(password, saved_hash)
    except Exception:
        return False


def _utc_now():
    # SQLite stores DateTime values without timezone information.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def create_session(db: Session, user_id=None):
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    session = UserSession(
        token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        user_id=user_id,
        csrf_token=csrf_token,
        expires_at=_utc_now() + SESSION_LIFETIME,
    )

    db.add(session)
    db.commit()
    db.refresh(session)

    return raw_token, session


def get_session(db: Session, raw_token):
    if not raw_token:
        return None

    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    session = (
        db.query(UserSession)
        .filter(UserSession.token_hash == token_hash)
        .first()
    )

    if session is None:
        return None

    if session.expires_at <= _utc_now():
        db.delete(session)
        db.commit()
        return None

    return session


def remove_session(db: Session, session):
    if session is not None:
        db.delete(session)
        db.commit()


def verify_csrf(session, submitted_token):
    if session is None or not submitted_token:
        return False

    return hmac.compare_digest(session.csrf_token, submitted_token)