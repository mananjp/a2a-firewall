"""A2A Firewall Python SDK — full identity, delegation, and signing integration.

Usage:
    from a2a_firewall import A2AFirewall, FirewallConfig

    config = FirewallConfig(
        firewall_url="http://localhost:8000",
        workspace_id="ws-uuid",
        agent_id="agent-uuid",
        agent_api_key="agt_xxx",
        agent_private_key="ed25519-hex",        # for signing messages
        workspace_root_pubkey="ed25519-hex",     # for verifying cards
        fail_mode="closed",
    )
    firewall = A2AFirewall(config)

    response = firewall.send(
        receiver_agent_id="target-uuid",
        task_type="research",
        payload={"query": "What is fraud?"},
    )
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Optional

import httpx

_sdk_logger = logging.getLogger("a2a_firewall.sdk")

try:
    from opentelemetry import trace
    from opentelemetry.trace import SpanKind, Status, StatusCode

    _OTEL_AVAILABLE = True
except ImportError:
    _OTEL_AVAILABLE = False


# ---------------------------------------------------------------------------
# Proxy auto-detection helpers
# ---------------------------------------------------------------------------


def _detect_proxy() -> str | None:
    """Detect transparent proxy URL from environment variables."""
    for key in (
        "A2A_PROXY_URL",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ):
        val = os.environ.get(key)
        if val:
            return val
    return None


def _detect_ca_cert() -> str | None:
    """Detect custom CA certificate path from environment variables."""
    for key in ("A2A_CA_CERT", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        val = os.environ.get(key)
        if val and os.path.exists(val):
            return val
    return None


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass
class FirewallConfig:
    firewall_url: str
    agent_api_key: str
    workspace_id: str = ""
    agent_id: str = ""
    agent_private_key: str = ""
    workspace_root_pubkey: str = ""
    timeout_seconds: float = 5.0
    fail_mode: str = "closed"
    review_poll_interval: float = 2.0
    review_max_wait: float = 60.0


# ---------------------------------------------------------------------------
# Response & Error types
# ---------------------------------------------------------------------------


@dataclass
class FirewallResponse:
    task_id: str
    decision: str  # "allow" | "block" | "review"
    allowed: bool
    risk_score: float
    violations: list[dict[str, Any]]
    review_token: Optional[str] = None
    block_reason: Optional[str] = None
    latency_ms: int = 0
    trace_id: Optional[str] = None
    evidence_id: Optional[str] = None
    # In log-only mode: what the firewall would have decided, and why. The message passed.
    log_only: Optional[dict[str, Any]] = None


class FirewallBlockedError(Exception):
    def __init__(
        self,
        task_id: str,
        reason: str,
        risk_score: float,
        violations: list[dict[str, Any]],
    ):
        self.task_id = task_id
        self.reason = reason
        self.risk_score = risk_score
        self.violations = violations
        super().__init__(f"Task {task_id} blocked: {reason}")


# ---------------------------------------------------------------------------
# Crypto helpers (self-contained, no backend dependency)
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_message_hash(
    payload: dict[str, Any], sender_id: str, receiver_id: str, timestamp: float
) -> str:
    canonical = json.dumps(
        {
            "payload": payload,
            "sender": sender_id,
            "receiver": receiver_id,
            "ts": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return _sha256_hex(canonical)


def _compute_chain_hash(parent_chain_hash: str | None, message_hash: str) -> str:
    parent = parent_chain_hash or _sha256_hex(b"\x00" * 32)
    return _sha256_hex(bytes.fromhex(parent) + bytes.fromhex(message_hash))


def _ed25519_sign(private_key_hex: str, message: bytes) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = bytes.fromhex(private_key_hex)
    key = Ed25519PrivateKey.from_private_bytes(raw)
    return key.sign(message).hex()


def _ed25519_verify(public_key_hex: str, signature_hex: str, message: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), message)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Delegation token (compact serialization)
# ---------------------------------------------------------------------------


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _mint_delegation_token(
    root_key_hex: str, location: str, agent_id: str, caveats: list[str]
) -> dict[str, Any]:
    root_key = (
        bytes.fromhex(root_key_hex)
        if len(root_key_hex) == 64
        else root_key_hex.encode()[:32]
    )
    msg = f"{location}\n{agent_id}\n".encode() + "\n".join(caveats).encode()
    sig = _hmac_sha256(root_key, msg).hex()
    return {
        "location": location,
        "identifier": agent_id,
        "caveats": caveats,
        "signature": sig,
    }


def _attenuate_token(
    token: dict[str, Any], root_key_hex: str, new_caveats: list[str]
) -> dict[str, Any]:
    root_key = (
        bytes.fromhex(root_key_hex)
        if len(root_key_hex) == 64
        else root_key_hex.encode()[:32]
    )
    all_caveats = token["caveats"] + new_caveats
    msg = (
        f"{token['location']}\n{token['identifier']}\n".encode()
        + "\n".join(all_caveats).encode()
    )
    sig = _hmac_sha256(root_key, msg).hex()
    return {
        "location": token["location"],
        "identifier": token["identifier"],
        "caveats": all_caveats,
        "signature": sig,
    }


def _token_to_compact(token: dict[str, Any]) -> str:
    return json.dumps(token, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Main SDK class
# ---------------------------------------------------------------------------


class A2AFirewall:
    def __init__(self, config: FirewallConfig):
        self.config = config
        self._ctx: dict[str, Any] = {}

        # ── Transparent proxy auto-detection ──
        self._proxy_url = _detect_proxy()
        self._ca_cert_path = _detect_ca_cert()

        http_kwargs: dict[str, Any] = {
            "base_url": config.firewall_url,
            "headers": {"Authorization": f"Bearer {config.agent_api_key}"},
            "timeout": config.timeout_seconds,
        }

        if self._proxy_url:
            http_kwargs["proxy"] = self._proxy_url
            _sdk_logger.info(
                f"[A2A SDK] Transparent proxy detected at {self._proxy_url}"
            )

        if self._ca_cert_path:
            http_kwargs["verify"] = self._ca_cert_path
            _sdk_logger.info(
                f"[A2A SDK] Using custom CA certificate: {self._ca_cert_path}"
            )

        self._http = httpx.Client(**http_kwargs)
        self._chain_hash: str | None = None
        self._delegation_token: dict[str, Any] | None = None
        self._delegation_chain: list[str] = []

    @property
    def proxy_detected(self) -> bool:
        """Whether a transparent proxy was auto-detected from the environment."""
        return self._proxy_url is not None

    # -- Context management --

    def set_context(
        self,
        task_id: str,
        root_task_id: str,
        trace_id: str | None = None,
        span_id: str | None = None,
        chain_hash: str | None = None,
        delegation_token: str | None = None,
    ) -> None:
        """Set lineage context for the next send (called when processing a received task)."""
        self._ctx = {
            "current_task_id": task_id,
            "root_task_id": root_task_id,
            "trace_id": trace_id,
            "span_id": span_id,
        }
        if chain_hash:
            self._chain_hash = chain_hash
        if delegation_token:
            self._delegation_token = json.loads(delegation_token)

    # -- Signing --

    def _sign_payload(
        self, payload: dict[str, Any], receiver_id: str
    ) -> tuple[str, str, str, float]:
        """Sign a payload and compute chain hash.

        Returns (message_hash, chain_hash, signature, timestamp).
        """
        now = time.time()
        msg_hash = _compute_message_hash(
            payload, self.config.agent_id, receiver_id, now
        )
        chain_hash = _compute_chain_hash(self._chain_hash, msg_hash)

        signature = ""
        if self.config.agent_private_key:
            signature = _ed25519_sign(
                self.config.agent_private_key, bytes.fromhex(msg_hash)
            )

        self._chain_hash = chain_hash
        return msg_hash, chain_hash, signature, now

    # -- Delegation --

    def create_delegation_token(
        self,
        root_key_hex: str,
        receiver_agent_id: str,
        task_type: str | None = None,
        max_risk: float | None = None,
    ) -> str:
        """Create a delegation token for forwarding to another agent."""
        caveats = [f"receiver={receiver_agent_id}"]
        if task_type:
            caveats.append(f"task_type={task_type}")
        if max_risk is not None:
            caveats.append(f"max_risk={max_risk}")

        if self._delegation_token:
            token = _attenuate_token(self._delegation_token, root_key_hex, caveats)
        else:
            token = _mint_delegation_token(
                root_key_hex, self.config.workspace_id, self.config.agent_id, caveats
            )

        self._delegation_token = token
        self._delegation_chain.append(receiver_agent_id)
        return _token_to_compact(token)

    # ---------------------------------------------------------------------------
    # OTel helpers
    # ---------------------------------------------------------------------------

    # -- Core send --

    def send(
        self,
        receiver_agent_id: str,
        task_type: str,
        payload: dict[str, Any],
        resource_type: str | None = None,
        resource_id: str | None = None,
        action: str | None = None,
        parent_task_id: str | None = None,
        root_task_id: str | None = None,
        declared_intent: str | None = None,
        raise_on_block: bool = True,
        schema_version: str = "v1",
        depth: int = 0,
    ) -> FirewallResponse:
        """Send a message through the firewall with automatic signing and delegation."""
        task_id = str(uuid.uuid4())
        msg_hash, chain_hash, signature, timestamp = self._sign_payload(
            payload, receiver_agent_id
        )

        body: dict[str, Any] = {
            "task_id": task_id,
            "parent_task_id": parent_task_id or self._ctx.get("current_task_id"),
            "root_task_id": root_task_id or self._ctx.get("root_task_id") or task_id,
            "receiver_agent_id": receiver_agent_id,
            "task_type": task_type,
            "schema_version": schema_version,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "action": action,
            "payload": payload,
            "declared_intent": declared_intent,
            "trace_id": self._ctx.get("trace_id"),
            "parent_span_id": self._ctx.get("span_id"),
            "sdk_version": "0.5.2",
            "depth": depth,
            "sender_signature": signature,
            "message_hash": msg_hash,
            "timestamp": timestamp,
        }

        # Include delegation token if active
        if self._delegation_token:
            body["delegation_token"] = _token_to_compact(self._delegation_token)

        # ── OTel (auto when opentelemetry-api installed) ──
        span = None
        if _OTEL_AVAILABLE:
            span = trace.get_tracer("a2a-firewall-sdk", "0.5.2").start_span(
                "firewall.inspect",
                kind=SpanKind.CLIENT,
                attributes={
                    "task_type": task_type,
                    "receiver_agent_id": receiver_agent_id,
                },
            )
            sc = span.get_span_context()
            if sc.is_valid:
                body["trace_id"] = format(sc.trace_id, "032x")
                body["parent_span_id"] = format(sc.span_id, "016x")

        try:
            resp = self._http.post("/v1/firewall/inspect", json=body)
            resp.raise_for_status()
            data = resp.json()
            fw = FirewallResponse(
                task_id=data["task_id"],
                decision=data["decision"],
                allowed=data["allowed_to_proceed"],
                risk_score=data["risk_score"],
                violations=data.get("violations", []),
                review_token=data.get("review_token"),
                block_reason=data.get("block_reason"),
                latency_ms=data.get("latency_ms", 0),
                trace_id=data.get("trace_id"),
                evidence_id=data.get("evidence_id"),
                log_only=data.get("log_only"),
            )
            if span:
                span.set_attribute("decision", fw.decision)
                span.set_attribute("risk_score", fw.risk_score)
                span.set_status(Status(StatusCode.OK))
        except httpx.TransportError as e:  # a timeout, or no connection at all
            if span:
                span.set_status(Status(StatusCode.ERROR, "unreachable"))
                span.record_exception(e)
            if self.config.fail_mode == "closed":
                raise FirewallBlockedError(
                    task_id, "firewall_unreachable", 1.0, []
                ) from e
            return self._passed_unchecked(task_id, type(e).__name__)
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            if span:
                span.set_status(Status(StatusCode.ERROR, f"HTTP {status}"))
                span.record_exception(e)
            # These say that the firewall can't check anything now. Every other status is
            # about this request, such as a wrong key, and must not go unnoticed.
            if self.config.fail_mode == "open" and (status == 429 or status >= 500):
                return self._passed_unchecked(task_id, f"HTTP {status}")
            raise RuntimeError(f"Firewall HTTP error: {status}") from e
        finally:
            if span:
                span.end()

        if fw.decision == "review":
            fw = self._wait_for_review(fw)

        if not fw.allowed and raise_on_block:
            raise FirewallBlockedError(
                fw.task_id, fw.block_reason or "unknown", fw.risk_score, fw.violations
            )

        return fw

    @staticmethod
    def _passed_unchecked(task_id: str, problem: str) -> FirewallResponse:
        """The answer when the firewall can't check a message and fail_mode is "open"."""
        _sdk_logger.warning(
            "Message %s was not checked, because the firewall is unavailable (%s)",
            task_id,
            problem,
        )
        return FirewallResponse(
            task_id=task_id,
            decision="allow",
            allowed=True,
            risk_score=0.0,
            violations=[],
            latency_ms=-1,
        )

    # -- Review polling --

    def _wait_for_review(self, fw: FirewallResponse) -> FirewallResponse:
        deadline = time.monotonic() + self.config.review_max_wait
        while time.monotonic() < deadline:
            time.sleep(self.config.review_poll_interval)
            try:
                r = self._http.get(f"/v1/review/{fw.review_token}/status")
                s = r.json()
                if s["status"] == "approved":
                    fw.decision = "allow"
                    fw.allowed = True
                    return fw
                if s["status"] == "rejected":
                    fw.decision = "block"
                    fw.allowed = False
                    fw.block_reason = f"Rejected: {s.get('reviewer_notes', '')}"
                    return fw
            except Exception:
                pass
        fw.decision = "block"
        fw.allowed = False
        fw.block_reason = "review_timeout"
        return fw

    # -- Verify incoming --

    def verify_message(
        self,
        sender_public_key: str,
        message_hash: str,
        signature: str,
        expected_parent_chain_hash: str | None = None,
    ) -> dict[str, Any]:
        """Verify an incoming message's Ed25519 signature and chain hash."""
        sig_valid = _ed25519_verify(
            sender_public_key, signature, bytes.fromhex(message_hash)
        )

        chain_valid = True
        if expected_parent_chain_hash:
            expected_chain = _compute_chain_hash(
                expected_parent_chain_hash, message_hash
            )
            chain_valid = expected_chain == self._chain_hash

        return {"signature_valid": sig_valid, "chain_valid": chain_valid}

    # -- Fabric Extensions (v0.4.0) --

    def inspect_response(
        self,
        response_body: Any,
        context: str = "tool_result",
        redact_pii: bool = True,
    ) -> dict[str, Any]:
        """Inspect upstream LLM response or tool execution result for indirect prompt injection or PII."""
        resp = self._http.post(
            "/v1/firewall/inspect-response",
            json={
                "response_body": response_body,
                "context": context,
                "redact_pii": redact_pii,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def inspect_memory(self, chunk: str, redact_pii: bool = True) -> dict[str, Any]:
        """Inspect a candidate memory write before it is stored in a vector DB or episodic store."""
        resp = self._http.post(
            "/v1/memory/inspect",
            json={"chunk": chunk, "redact_pii": redact_pii},
        )
        resp.raise_for_status()
        return resp.json()

    def store_memory(
        self,
        chunk: str,
        metadata: dict[str, Any] | None = None,
        redact_pii: bool = True,
        persist_only_if_clean: bool = True,
    ) -> dict[str, Any]:
        """Inspect and persist a memory chunk in the workspace memory firewall."""
        resp = self._http.post(
            "/v1/memory/store",
            json={
                "chunk": chunk,
                "metadata": metadata or {},
                "redact_pii": redact_pii,
                "persist_only_if_clean": persist_only_if_clean,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def search_memory(self, query: str, top_k: int = 5) -> dict[str, Any]:
        """Screen retrieval query and search verified memory chunks."""
        resp = self._http.post(
            "/v1/memory/search",
            json={"query": query, "top_k": top_k},
        )
        resp.raise_for_status()
        return resp.json()

    def inspect_dlp(
        self,
        text: str,
        destination: str = "internal",
        purpose: str | None = None,
        tokenize: bool = False,
    ) -> dict[str, Any]:
        """Evaluate text under tenant DLP policies for a target destination."""
        resp = self._http.post(
            "/v1/dlp/inspect",
            json={
                "text": text,
                "destination": destination,
                "purpose": purpose,
                "tokenize": tokenize,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def tokenize(
        self,
        text: str,
        destination: str = "external",
        entity_type: str = "pii",
    ) -> dict[str, Any]:
        """Reversibly tokenize sensitive entities in text using the cryptographic vault."""
        resp = self._http.post(
            "/v1/dlp/tokenize",
            json={
                "text": text,
                "destination": destination,
                "entity_type": entity_type,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def detokenize(self, text: str, purpose: str) -> dict[str, Any]:
        """Safely detokenize previously vaulted surrogate tokens (requires business purpose)."""
        resp = self._http.post(
            "/v1/dlp/detokenize",
            json={"text": text, "purpose": purpose},
        )
        resp.raise_for_status()
        return resp.json()

    def get_evidence(self, decision_id: str) -> dict[str, Any]:
        """Fetch signed decision evidence envelope by decision ID."""
        resp = self._http.get(f"/v1/evidence/{decision_id}")
        resp.raise_for_status()
        return resp.json()

    def verify_evidence(self, decision_id: str) -> dict[str, Any]:
        """Verify an evidence envelope's Ed25519 signature."""
        resp = self._http.get(f"/v1/evidence/{decision_id}/verify")
        resp.raise_for_status()
        return resp.json()

    # -- STIX / TAXII 2.1 Threat Intelligence --

    def get_taxii_discovery(self) -> dict[str, Any]:
        """Fetch TAXII 2.1 Server Discovery details."""
        resp = self._http.get("/v1/taxii/discovery")
        resp.raise_for_status()
        return resp.json()

    def get_taxii_api_root(self) -> dict[str, Any]:
        """Fetch TAXII 2.1 API Root information."""
        resp = self._http.get("/v1/taxii/api-root")
        resp.raise_for_status()
        return resp.json()

    def list_taxii_collections(self) -> list[dict[str, Any]]:
        """List TAXII 2.1 collections in the current workspace."""
        resp = self._http.get("/v1/taxii/collections")
        resp.raise_for_status()
        data = resp.json()
        return data.get("collections", []) if isinstance(data, dict) else []

    def get_taxii_collection(self, collection_id: str) -> dict[str, Any]:
        """Get TAXII 2.1 collection metadata by ID."""
        resp = self._http.get(f"/v1/taxii/collections/{collection_id}")
        resp.raise_for_status()
        return resp.json()

    def get_taxii_objects(
        self,
        collection_id: str,
        stix_type: str | None = None,
        added_after: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query STIX 2.1 objects from a TAXII collection."""
        params: dict[str, Any] = {"limit": limit}
        if stix_type:
            params["match[type]"] = stix_type
        if added_after:
            params["added_after"] = added_after
        resp = self._http.get(
            f"/v1/taxii/collections/{collection_id}/objects", params=params
        )
        resp.raise_for_status()
        return resp.json()

    def add_taxii_objects(
        self,
        collection_id: str,
        objects: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Post a STIX 2.1 bundle of objects to a TAXII collection."""
        resp = self._http.post(
            f"/v1/taxii/collections/{collection_id}/objects",
            json={"objects": objects},
        )
        resp.raise_for_status()
        return resp.json()

    def export_stix_violations(
        self,
        limit: int = 50,
        severity: str | None = None,
    ) -> dict[str, Any]:
        """Export firewall security violations formatted as a STIX 2.1 Bundle."""
        params: dict[str, Any] = {"limit": limit}
        if severity:
            params["severity"] = severity
        resp = self._http.get("/v1/taxii/export/violations", params=params)
        resp.raise_for_status()
        return resp.json()

    def export_stix_ips_signatures(self) -> dict[str, Any]:
        """Export active IPS signatures formatted as a STIX 2.1 Bundle."""
        resp = self._http.get("/v1/taxii/export/ips-signatures")
        resp.raise_for_status()
        return resp.json()

    def export_stix_soc_alerts(
        self,
        limit: int = 50,
        severity: str | None = None,
    ) -> dict[str, Any]:
        """Export SOC alerts formatted as a STIX 2.1 Bundle."""
        params: dict[str, Any] = {"limit": limit}
        if severity:
            params["severity"] = severity
        resp = self._http.get("/v1/taxii/export/soc-alerts", params=params)
        resp.raise_for_status()
        return resp.json()

    def get_threat_intel_status(self) -> dict[str, Any]:
        """Fetch threat intelligence feeds synchronization status."""
        resp = self._http.get("/v1/taxii/status")
        resp.raise_for_status()
        return resp.json()

    # -- Utility --

    def get_delegation_chain(self) -> list[str]:
        return list(self._delegation_chain)

    def get_chain_hash(self) -> str | None:
        return self._chain_hash

    def close(self) -> None:
        self._http.close()
