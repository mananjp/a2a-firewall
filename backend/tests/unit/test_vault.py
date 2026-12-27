# Copyright (c) 2026 Manan Jayeshkumar Panchal.
# Licensed under the Apache License, Version 2.0.
"""Unit tests for the tokens the DLP vault makes. See ``tests/integration/test_dlp_vault.py``
for storing and restoring the values."""

from __future__ import annotations

import hashlib
import re
import uuid

import pytest

from a2a_firewall.core import vault as vault_module
from a2a_firewall.core.config import settings
from a2a_firewall.core.vault import _TOKEN, EnvKeyProvider, TokenVault
from a2a_firewall.detection.pii_patterns import scan_all_pii

KEYS = EnvKeyProvider("test-master-secret")
CARD = "4111 1111 1111 1111"


def _vault() -> TokenVault:
    return TokenVault(uuid.uuid4(), KEYS)


def test_the_same_value_gets_the_same_token() -> None:
    one = _vault()
    again = TokenVault(one.workspace_id, KEYS)  # another request, or after a restart
    assert one.tokenize(CARD, "card") == again.tokenize(CARD, "card")
    assert one.tokenize(CARD, "card") != one.tokenize("4111 1111 1111 1112", "card")
    assert one.tokenize(CARD, "card") != _vault().tokenize(CARD, "card")


@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("credit_card", "credit_card"),
        ("Credit Card", "credit_card"),
        ("kind-of/data", "kind_of_data"),
        ("", "pii"),
        ("कार्ड", "pii"),
        ("_x" * 50, "x_" * 14 + "x"),
    ],
)
@pytest.mark.parametrize("after", ["", " and more", "abc", "_1", "-0f", "0f" * 40])
def test_a_token_is_found_again_in_any_text(kind: str, name: str, after: str) -> None:
    token = _vault().tokenize(CARD, kind)
    assert re.fullmatch(rf"tok_{name}_[0-9a-f]{{32}}", token)
    assert _TOKEN.findall(f"Card:{token}{after}") == [token]
    assert _TOKEN.findall(f"CARD:{token.upper()}{after}") == [token.upper()]


def test_tokens_are_not_taken_for_personal_data_themselves() -> None:
    vault = _vault()
    for kind in ("pii", "financial", "identity", "health", "contact", "sensitive"):
        for i in range(200):
            assert scan_all_pii(f"Paid with {vault.tokenize(str(i), kind)}, thanks") == []


def test_a_hash_cannot_be_guessed_without_the_key() -> None:
    vault = _vault()
    assert vault.hash(CARD) == vault.hash(CARD)
    assert vault.hash(CARD) not in (_vault().hash(CARD), hashlib.sha256(CARD.encode()).hexdigest())
    assert vault.hash(CARD)[:32] not in vault.tokenize(CARD, "card")


def test_values_are_encrypted_and_bound_to_their_token() -> None:
    vault = _vault()
    token = vault.tokenize(CARD, "card")
    stored = vault._new[token]
    assert CARD.encode() not in stored["ciphertext"]
    key = KEYS.get(str(vault.workspace_id), stored["key_id"])
    cipher = vault_module.AESGCM(key)
    bound_to = vault._bound_to(token)
    assert cipher.decrypt(stored["nonce"], stored["ciphertext"], bound_to).decode() == CARD
    for other in (vault._bound_to("tok_card_" + "0" * 32), _vault()._bound_to(token)):
        with pytest.raises(vault_module.InvalidTag):
            cipher.decrypt(stored["nonce"], stored["ciphertext"], other)


def test_which_secret_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = uuid.uuid4()

    def token(secret: str) -> str:
        monkeypatch.setattr(settings, "DLP_VAULT_SECRET", secret)
        return TokenVault(workspace).tokenize(CARD, "card")

    fallback = TokenVault(workspace, EnvKeyProvider(settings.SECRET_KEY)).tokenize(CARD, "card")
    assert token("") == fallback
    # The public placeholder of earlier .env.example files protects nothing
    assert token("change-this-vault-secret-to-a-256-bit-random-string") == fallback
    assert token("own-secret") == TokenVault(workspace, EnvKeyProvider("own-secret")).tokenize(
        CARD, "card"
    )
