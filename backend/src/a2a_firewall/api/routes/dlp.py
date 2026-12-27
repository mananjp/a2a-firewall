"""DLP routes.

Exposes tenant DLP policy management plus an inspect/classify API backed by
``core/dlp_engine.DLPEngine`` and the persisted ``dlp_policies`` table, and the
token vault (``core/vault``). Agents may use everything that hides personal data,
but not change the rules or restore the data: see ``_AGENT_ROUTES`` in ``api/deps``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace_flexible
from a2a_firewall.core.audit_logger import add_audit_entry, changes
from a2a_firewall.core.dlp_engine import DLPEngine, DlpRule
from a2a_firewall.core.dlp_tokenizer import PIIOccurrence, replace_spans
from a2a_firewall.core.vault import TokenVault
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import DlpPolicy, Workspace
from a2a_firewall.detection.pii_patterns import scan_all_pii

VALID_ACTIONS = {"allow", "redact", "tokenize", "hash", "block"}
VALID_CLASSES = {"financial", "identity", "health", "contact", "sensitive"}

router = APIRouter()


class DlpRuleIn(BaseModel):
    """A rule payload for GET/PUT policy."""

    data_class: str
    destination: str
    action: str
    allowed_purposes: list[str] | None = None
    enabled: bool = True


class PolicyResponse(BaseModel):
    """A persisted rule as returned to the client."""

    data_class: str
    destination: str
    action: str
    allowed_purposes: list[str] | None = None
    enabled: bool = True


class InspectRequest(BaseModel):
    """A payload to DLP-inspect before it flows to a destination."""

    text: str
    destination: str = "internal"
    purpose: str | None = None
    tokenize: bool = False


class InspectResponse(BaseModel):
    """Outcome of a DLP inspection."""

    action: str
    blocked: bool
    transformed_text: str | None = None
    derived: bool = False
    source_digest: str | None = None
    findings: list[dict[str, Any]] = []


def _to_rule(policy: DlpPolicy) -> DlpRule:
    return DlpRule(
        data_class=policy.data_class,
        destination=policy.destination,
        action=policy.action,
        allowed_purposes=policy.allowed_purposes or None,
        enabled=policy.enabled,
    )


async def _load_engine(db: AsyncSession, ws: Workspace, tokenize_mode: bool = False) -> DLPEngine:
    result = await db.execute(
        select(DlpPolicy).where(
            DlpPolicy.workspace_id == ws.id,
            DlpPolicy.enabled.is_(True),
        )
    )
    rules = [_to_rule(p) for p in result.scalars().all()]
    return DLPEngine(rules, TokenVault(ws.id), tokenize_mode=tokenize_mode)


@router.post("/inspect", response_model=InspectResponse)
async def inspect_payload(
    body: InspectRequest,
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> InspectResponse:
    """Classify and transform ``text`` for ``destination`` under tenant DLP rules."""
    engine = await _load_engine(db, ws, tokenize_mode=body.tokenize)
    decision = engine.inspect(
        body.text,
        destination=body.destination,
        purpose=body.purpose,
    )
    await engine.vault.save(db)
    await db.commit()
    return InspectResponse(
        action=decision.action,
        blocked=decision.blocked,
        transformed_text=decision.transformed_text,
        derived=decision.derived,
        source_digest=decision.source_digest,
        findings=decision.findings,
    )


@router.post("/classify", response_model=InspectResponse)
async def classify_payload(
    body: InspectRequest,
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> InspectResponse:
    """Report how PII would be handled for a destination WITHOUT transforming.

    Mirrors ``inspect`` but returns the would-be action and findings while
    leaving the source text untouched for safe preview/audit.
    """
    engine = await _load_engine(db, ws, tokenize_mode=False)
    decision = engine.inspect(
        body.text,
        destination=body.destination,
        purpose=body.purpose,
    )
    return InspectResponse(
        action=decision.action,
        blocked=decision.blocked,
        transformed_text=body.text,
        derived=decision.derived,
        source_digest=decision.source_digest,
        findings=decision.findings,
    )


@router.get("/policy", response_model=list[PolicyResponse])
async def get_policy(
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> list[PolicyResponse]:
    """List the tenant's current DLP policy rules."""
    return await _policy(db, ws)


async def _policy(db: AsyncSession, ws: Workspace) -> list[PolicyResponse]:
    result = await db.execute(select(DlpPolicy).where(DlpPolicy.workspace_id == ws.id))
    return [
        PolicyResponse(
            data_class=p.data_class,
            destination=p.destination,
            action=p.action,
            allowed_purposes=p.allowed_purposes or None,
            enabled=p.enabled,
        )
        for p in result.scalars().all()
    ]


def _recorded_rules(rules: list[PolicyResponse]) -> dict[str, Any]:
    """The rules in a fixed order, so that saving them unchanged is not a change."""
    ordered = sorted(rules, key=lambda r: (r.data_class, r.destination, r.action))
    return {"rules": [rule.model_dump() for rule in ordered]}


@router.put("/policy", response_model=list[PolicyResponse])
async def put_policy(
    body: list[DlpRuleIn],
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> list[PolicyResponse]:
    """Replace the tenant's DLP policy (idempotent full-write)."""
    for rule in body:
        if rule.action not in VALID_ACTIONS:
            raise HTTPException(status_code=422, detail=f"Invalid action: {rule.action}")
        if rule.data_class not in VALID_CLASSES:
            raise HTTPException(status_code=422, detail=f"Invalid data class: {rule.data_class}")

    before = await _policy(db, ws)
    await db.execute(delete(DlpPolicy).where(DlpPolicy.workspace_id == ws.id))
    for rule in body:
        db.add(
            DlpPolicy(
                workspace_id=ws.id,
                data_class=rule.data_class,
                destination=rule.destination,
                action=rule.action,
                allowed_purposes=rule.allowed_purposes,
                enabled=rule.enabled,
            )
        )
    await db.flush()
    after = await _policy(db, ws)
    diff = changes(_recorded_rules(before), _recorded_rules(after))
    if diff:
        add_audit_entry(
            db,
            ws,
            "dlp.policy_updated",
            "dlp_policy",
            description=f"Replaced the data protection rules ({len(before)} before, {len(after)} now)",
            diff=diff,
        )
    await db.commit()
    return after


# ---------------------------------------------------------------------------
# Token vault
# ---------------------------------------------------------------------------


class TokenizeRequest(BaseModel):
    """Request to tokenize sensitive text."""

    text: str
    destination: str | None = None
    entity_type: str = "pii"


class TokenizeResponse(BaseModel):
    """Result of tokenization."""

    tokenized_text: str


class DetokenizeRequest(BaseModel):
    """Request to detokenize previously tokenized text."""

    text: str
    purpose: str


class DetokenizeResponse(BaseModel):
    """Result of detokenization."""

    text: str


@router.post("/tokenize", response_model=TokenizeResponse)
async def tokenize_text(
    body: TokenizeRequest,
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> TokenizeResponse:
    """Replace the personal data in ``text`` by tokens, whatever the DLP rules say."""
    found = [
        PIIOccurrence(value=body.text[m.start : m.end], start=m.start, end=m.end)
        for m in scan_all_pii(body.text)
    ]
    vault = TokenVault(ws.id)
    tokenized = replace_spans(body.text, found, lambda o: vault.tokenize(o.value, body.entity_type))
    await vault.save(db)
    await db.commit()
    return TokenizeResponse(tokenized_text=tokenized)


@router.post("/detokenize", response_model=DetokenizeResponse)
async def detokenize_text(
    body: DetokenizeRequest,
    ws: Workspace = Depends(get_current_workspace_flexible),
    db: AsyncSession = Depends(get_db),
) -> DetokenizeResponse:
    """Restore the original values of the tokens in ``text``.

    This reveals personal data, so agent keys cannot do it, and the audit log records who
    asked, how many tokens they restored and the ``purpose`` they gave, but never the values.
    """
    text, restored, found = await TokenVault(ws.id).restore(db, body.text)
    if found:
        add_audit_entry(
            db,
            ws,
            "dlp.detokenized",
            "dlp_token",
            description=f"Restored {restored} of {found} tokens to their original values",
            diff={"purpose": body.purpose},
        )
        await db.commit()
    return DetokenizeResponse(text=text)
