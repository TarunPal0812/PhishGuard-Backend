import asyncio
import os
import sys

from app.db import SessionLocal
from app.models import Role, User
from app.security import hash_password


async def main(email: str, password: str) -> None:
    """Seed an admin user in the database."""
    async with SessionLocal() as s:
        s.add(User(email=email.lower(), password_hash=hash_password(password), role=Role.admin))
        await s.commit()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], os.environ["ADMIN_PASSWORD"]))
