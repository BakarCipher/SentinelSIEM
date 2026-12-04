from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import or_, select

from .auth import audit, hasher, valid_username
from .db import settings
from .events import lock_ingestion
from .models import User


def seed_admin(db):
    """Provision the initial administrator once under the shared database lock."""
    lock_ingestion(db)
    if db.scalar(select(User.id).where(User.role == "SUPER_ADMIN").limit(1)):
        return False
    password = settings.initial_admin_password.get_secret_value()
    if not password:
        return False
    username = settings.initial_admin_username.strip().lower()
    try:
        email = TypeAdapter(EmailStr).validate_python(settings.initial_admin_email).lower()
    except ValidationError:
        raise RuntimeError("Provide a valid INITIAL_ADMIN_EMAIL.") from None
    if not valid_username(username) or not 12 <= len(password) <= 128:
        raise RuntimeError("Provide a valid initial admin username and a password of 12 to 128 characters.")
    if db.scalar(select(User.id).where(or_(User.username == username, User.email == email))):
        raise RuntimeError("The initial administrator identity is already in use.")
    user = User(
        name="BakarCipher Administrator",
        username=username,
        email=email,
        password=hasher.hash(password),
        role="SUPER_ADMIN",
        verified=True,
        blocked=False,
        must_change=True,
    )
    db.add(user)
    db.flush()
    audit(db, "bootstrap", "account.bootstrap", user.id)
    return True
