"""
ID-Networkers – Mock In-Memory Database
Resets on every container restart (by design for a lab).
"""

from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ──────────────────────────────────────────────
#  In-memory user store
# ──────────────────────────────────────────────
USERS_DB: dict[int, dict] = {}
_next_id: int = 1


def _seed() -> None:
    """Pre-populate the database with lab accounts."""
    global _next_id
    seed_users = [
        {
            "username": "admin",
            "email": "admin@id-networkers.local",
            "password": "FederatedG4laxy!",
            "role": "admin",
            "is_admin": True,
            "bio": "System Administrator. Do not tamper.",
            "secret_note": "FLAG{B0LA_1D0R_US3R_D4T4_L34K}",
        },
        {
            "username": "john.doe",
            "email": "john@example.com",
            "password": "password123",
            "role": "user",
            "is_admin": False,
            "bio": "Just a regular user trying things out.",
            "secret_note": "I love pizza on Fridays.",
        },
        {
            "username": "jane.smith",
            "email": "jane@example.com",
            "password": "jane2024!",
            "role": "user",
            "is_admin": False,
            "bio": "Security enthusiast and CTF player.",
            "secret_note": "Reminder: renew SSL certs next month.",
        },
    ]
    for u in seed_users:
        USERS_DB[_next_id] = {
            "id": _next_id,
            "username": u["username"],
            "email": u["email"],
            "password_hash": pwd_context.hash(u["password"]),
            "role": u["role"],
            "is_admin": u["is_admin"],
            "bio": u["bio"],
            "secret_note": u["secret_note"],
        }
        _next_id += 1


_seed()


# ──────────────────────────────────────────────
#  CRUD helpers
# ──────────────────────────────────────────────
def get_user_by_id(user_id: int) -> dict | None:
    return USERS_DB.get(user_id)


def get_user_by_username(username: str) -> dict | None:
    for user in USERS_DB.values():
        if user["username"] == username:
            return user
    return None


def create_user(username: str, email: str, password: str) -> dict:
    global _next_id
    user = {
        "id": _next_id,
        "username": username,
        "email": email,
        "password_hash": pwd_context.hash(password),
        "role": "user",
        "is_admin": False,
        "bio": "",
        "secret_note": "No secrets yet.",
    }
    USERS_DB[_next_id] = user
    _next_id += 1
    return user


def update_user(user_id: int, data: dict) -> dict | None:
    if user_id not in USERS_DB:
        return None
    USERS_DB[user_id].update(data)
    return USERS_DB[user_id]


def get_all_users() -> list[dict]:
    return list(USERS_DB.values())


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)
