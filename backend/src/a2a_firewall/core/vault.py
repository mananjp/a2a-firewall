# Copyright (c) 2026 Manan Jayeshkumar Panchal.
# Licensed under the Apache License, Version 2.0.
"""DLP token vault: puts tokens in the place of personal data and restores it later.

- A token is an HMAC-SHA256 of the value under a key of its workspace. The same value
  always gets the same token there, and the token says nothing about the value.
- The value is stored in ``dlp_tokens``, encrypted with **AES-256-GCM** and bound to its
  workspace and token, until it was not tokenized again for ``KEEP_FOR``.
- The keys come from a ``KeyProvider``: derived from a secret in the environment now,
  from a KMS in a future version.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.config import settings
from a2a_firewall.db.models import DlpToken

logger = logging.getLogger(__name__)

KEEP_FOR = timedelta(days=30)
# Hexadecimal, so that a token ends where it should, whatever text follows it
_TOKEN = re.compile(r"tok_[a-z0-9_]{1,30}?_[0-9a-f]{32}", re.IGNORECASE)


class KeyProvider(Protocol):
    """Provides the keys of a workspace."""

    def current(self, workspace_id: str) -> tuple[str, bytes]:
        """Return ``(key_id, 32-byte key)`` for values that are stored now."""
        ...

    def get(self, workspace_id: str, key_id: str) -> bytes:
        """Return the key with which a value was stored earlier."""
        ...

    def index_key(self, workspace_id: str) -> bytes:
        """Return a separate 32-byte key for the tokens."""
        ...


class EnvKeyProvider:
    """Derives the keys from one secret."""

    def __init__(self, master_secret: str) -> None:
        self._master = master_secret.encode("utf-8")

    def _derive(self, workspace_id: str, purpose: str) -> bytes:
        message = f"{workspace_id}:{purpose}".encode()
        return hmac.new(self._master, message, hashlib.sha256).digest()

    def current(self, workspace_id: str) -> tuple[str, bytes]:
        return "env-v1", self._derive(workspace_id, "data-key")

    def get(self, workspace_id: str, key_id: str) -> bytes:
        return self._derive(workspace_id, "data-key")

    def index_key(self, workspace_id: str) -> bytes:
        return self._derive(workspace_id, "index-key")


def _configured_keys() -> KeyProvider:
    secret = settings.DLP_VAULT_SECRET
    # "change-this..." is the public placeholder of earlier .env.example files
    return EnvKeyProvider(
        settings.SECRET_KEY if not secret or secret.startswith("change-") else secret
    )


class TokenVault:
    """The tokens of one workspace. New ones only work after ``save``."""

    def __init__(self, workspace_id: uuid.UUID, keys: KeyProvider | None = None) -> None:
        self.workspace_id = workspace_id
        self._keys = keys or _configured_keys()
        self._new: dict[str, dict[str, Any]] = {}

    def _bound_to(self, token: str) -> bytes:
        return f"{self.workspace_id}|{token}".encode()

    def _digest(self, text: str) -> str:
        index_key = self._keys.index_key(str(self.workspace_id))
        return hmac.new(index_key, text.encode(), hashlib.sha256).hexdigest()

    def hash(self, value: str) -> str:
        """Return what stands for ``value`` for good: it cannot be restored or guessed.

        A plain SHA-256 could be: there are not that many card numbers.
        """
        return self._digest(f"hash:{value}")

    def tokenize(self, value: str, kind: str) -> str:
        """Return the token for ``value``. ``kind`` is the readable part of it."""
        name = re.sub(r"[^a-z0-9]+", "_", kind.lower())[:30].strip("_") or "pii"
        token = f"tok_{name}_{self._digest(f'{name}:{value}')[:32]}"
        if token not in self._new:
            key_id, key = self._keys.current(str(self.workspace_id))
            nonce = os.urandom(12)
            self._new[token] = {
                "workspace_id": self.workspace_id,
                "token": token,
                "key_id": key_id,
                "nonce": nonce,
                "ciphertext": AESGCM(key).encrypt(nonce, value.encode(), self._bound_to(token)),
            }
        return token

    async def save(self, db: AsyncSession) -> None:
        """Store the tokens made so far, or keep known ones for longer. The caller commits."""
        if not self._new:
            return
        statement = insert(DlpToken)
        statement = statement.on_conflict_do_update(
            index_elements=[DlpToken.workspace_id, DlpToken.token],
            set_={
                name: statement.excluded[name]
                for name in ("key_id", "nonce", "ciphertext", "expires_at")
            },
        )
        expires_at = datetime.now(UTC) + KEEP_FOR
        # In a fixed order, so that two requests with the same values cannot block each other
        rows = [{**self._new[token], "expires_at": expires_at} for token in sorted(self._new)]
        await db.execute(statement, rows)
        self._new.clear()

    async def restore(self, db: AsyncSession, text: str) -> tuple[str, int, int]:
        """Put the values back. Returns the text, and how many tokens were restored and found.

        Tokens that are unknown or expired stay in the text.
        """
        found = [match.lower() for match in _TOKEN.findall(text)]
        if not found:
            return text, 0, 0
        rows = await db.scalars(
            select(DlpToken).where(
                DlpToken.workspace_id == self.workspace_id,
                DlpToken.token.in_(set(found)),
                DlpToken.expires_at > datetime.now(UTC),
            )
        )
        values: dict[str, str] = {}
        for row in rows:
            key = self._keys.get(str(self.workspace_id), row.key_id)
            try:
                value = AESGCM(key).decrypt(row.nonce, row.ciphertext, self._bound_to(row.token))
            except InvalidTag:
                logger.warning("A DLP token cannot be decrypted: was DLP_VAULT_SECRET changed?")
                continue
            values[row.token] = value.decode()
        restored = _TOKEN.sub(lambda m: values.get(m[0].lower(), m[0]), text)
        return restored, sum(token in values for token in found), len(found)


async def delete_expired_tokens(db: AsyncSession) -> None:
    """Forget the values nobody tokenized for a while. The caller commits."""
    await db.execute(delete(DlpToken).where(DlpToken.expires_at < datetime.now(UTC)))
