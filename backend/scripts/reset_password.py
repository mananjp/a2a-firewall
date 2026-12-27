"""Set a new password for a workspace owner who can no longer sign in.

Run it where DATABASE_URL points at the right database. Whoever can run it
already controls the database, so it does not ask for the old password.

Usage:
    cd backend && PYTHONPATH=src python scripts/reset_password.py owner@example.com
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from fastapi import HTTPException

from a2a_firewall.api.routes.auth import (
    _account_for_email,
    _hash_password,
    _validate_password,
    _workspace_for_email,
)
from a2a_firewall.db.database import AsyncSessionLocal, engine


async def reset(email: str, password: str) -> bool:
    """Store the new password. Returns False if nobody uses this email."""
    try:
        async with AsyncSessionLocal() as db:
            rows = [await _workspace_for_email(db, email), await _account_for_email(db, email)]
            found = [row for row in rows if row]
            for row in found:
                row.password_hash = _hash_password(password)
            await db.commit()
            return bool(found)
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("email")
    email = parser.parse_args().email

    password = getpass.getpass("New password: ")
    if password != getpass.getpass("Repeat it: "):
        print("The passwords do not match.", file=sys.stderr)
        return 1
    try:
        _validate_password(password)
    except HTTPException as exc:
        print(exc.detail, file=sys.stderr)
        return 1

    if not asyncio.run(reset(email, password)):
        print(f"No account uses {email}.", file=sys.stderr)
        return 1
    print("Password changed. You can sign in with it now.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
