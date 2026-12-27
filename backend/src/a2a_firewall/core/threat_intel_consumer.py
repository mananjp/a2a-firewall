"""Fetches the TAXII 2.1 threat feeds that workspaces connected.

A feed is fetched when its interval has passed, or when someone asks for it. The
indicators that can be checked are kept with the workspace, see ``detection/indicators``.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urljoin

import httpx
from cryptography.fernet import InvalidToken
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.actor import FIREWALL, Actor
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.byok_crypto import decrypt_api_key
from a2a_firewall.core.config import settings
from a2a_firewall.core.network_security import outbound_transport, validate_outbound_url
from a2a_firewall.core.taxii_server import TAXII_CONTENT_TYPE, add_objects
from a2a_firewall.db.database import AsyncSessionLocal
from a2a_firewall.db.models import STIXObject, ThreatFeed, Workspace
from a2a_firewall.detection.indicators import MAX_INDICATORS, feed_source, forget, usable

logger = logging.getLogger(__name__)

MIN_POLL_MINUTES = 15
# A bigger feed is fetched in several goes, a minute apart
MAX_OBJECTS = 10_000
MAX_FETCH_SECONDS = 60
MAX_PAGE_SECONDS = 30
PARTIAL = "partial"


class FeedError(Exception):
    """Why a feed cannot be fetched, in words for the person who set it up."""


def objects_url(taxii_url: str, api_root: str, collection_id: str) -> str:
    """Where a collection's objects are. The API root is a full URL, or relative to the server."""
    try:
        root = urljoin(f"{taxii_url.strip().rstrip('/')}/", api_root.strip()).rstrip("/")
    except ValueError as exc:
        raise FeedError(f"The URL is not valid: {exc}") from exc
    url = f"{root}/collections/{quote(collection_id.strip(), safe='')}/objects/"
    is_valid, reason = validate_outbound_url(url)
    if not is_valid:
        raise FeedError(str(reason))
    return url


def _headers(feed: ThreatFeed) -> dict[str, str]:
    headers = {"Accept": TAXII_CONTENT_TYPE}
    try:
        secret = decrypt_api_key(feed.auth_credentials or "")
    except InvalidToken:
        raise FeedError("The stored credentials cannot be read. Add the feed again") from None
    if feed.auth_type == "basic":
        headers["Authorization"] = f"Basic {base64.b64encode(secret.encode()).decode()}"
    elif feed.auth_type == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    return headers


async def _get_page(
    client: httpx.AsyncClient, url: str, params: dict[str, str]
) -> tuple[dict[str, Any], int, str | None]:
    """One answer of the server, its size, and when its last object was added there."""
    body = bytearray()
    async with (
        asyncio.timeout(MAX_PAGE_SECONDS),  # httpx only limits the time between two bytes
        client.stream("GET", url, params=params) as response,
    ):
        if response.status_code != 200:
            raise FeedError(f"The server answered {response.status_code}")
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > settings.TAXII_MAX_CONTENT_LENGTH:
                raise FeedError("The server sent too much at once")
    try:
        page = json.loads(body)
    except (ValueError, RecursionError):
        page = None
    if not isinstance(page, dict):
        raise FeedError("The answer is not in the TAXII 2.1 format")
    return page, len(body), response.headers.get("X-TAXII-Date-Added-Last")


async def fetch_objects(feed: ThreatFeed) -> tuple[list[dict[str, Any]], str, bool]:
    """What the feed added since the last time, when to go on from, and whether it was all."""
    url = objects_url(feed.taxii_url, feed.api_root, feed.collection_id)
    # In case the clocks differ. Getting an object twice does no harm.
    go_on_from = (datetime.now(UTC) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    params = {"match[type]": "indicator", "limit": "500"}
    if feed.added_after:
        params["added_after"] = feed.added_after
    objects: list[dict[str, Any]] = []
    size = 0
    stop_at = time.monotonic() + MAX_FETCH_SECONDS
    try:
        async with httpx.AsyncClient(
            headers=_headers(feed), timeout=20, transport=outbound_transport()
        ) as client:
            while True:
                page, page_size, last_added = await _get_page(client, url, params)
                found = page.get("objects")
                objects += [o for o in found or [] if isinstance(o, dict)]
                go_on_from = last_added or go_on_from
                if not found or not page.get("more"):
                    return objects, go_on_from, True
                size += page_size
                enough = (
                    len(objects) >= MAX_OBJECTS
                    or size > settings.TAXII_MAX_CONTENT_LENGTH
                    or time.monotonic() > stop_at
                )
                if page.get("next") and not enough:
                    params["next"] = str(page["next"])
                elif last_added and not enough:
                    params.pop("next", None)
                    params["added_after"] = last_added
                elif last_added:
                    # The same date again would mean that the server ignores it
                    return objects, last_added, last_added == feed.added_after
                else:
                    raise FeedError("The server does not say how to get the rest")
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as exc:
        reason = str(exc) or type(exc).__name__
        raise FeedError(f"The server cannot be reached ({reason})") from exc


async def poll_feed(
    db: AsyncSession, workspace: Workspace, feed: ThreatFeed, actor: Actor | None = None
) -> dict[str, Any]:
    """Fetch a feed and keep what can be checked. FeedError if that is not possible."""
    feed.last_polled_at = datetime.now(UTC)
    await db.commit()  # frees the connection while waiting for the server
    try:
        objects, go_on_from, complete = await fetch_objects(feed)
    except FeedError as exc:
        feed.last_poll_status = f"error: {exc}"[:200]
        await db.commit()
        raise
    received = {str(o.get("id")): o for o in objects if o.get("type") == "indicator"}
    kept = [stix for stix, _ in await asyncio.to_thread(usable, list(received.values()))]

    # One after the other, and not if the feed was removed in the meantime
    this_feed = select(ThreatFeed.id).where(ThreatFeed.id == feed.id).with_for_update()
    if await db.scalar(this_feed) is None:
        raise FeedError("The feed was removed")
    source = feed_source(feed.id)
    mine = (STIXObject.workspace_id == workspace.id, STIXObject.source == source)
    # A new version replaces the old one, also if it says that the indicator is revoked
    await db.execute(delete(STIXObject).where(*mine, STIXObject.stix_id.in_(list(received))))
    if kept:
        await add_objects(
            workspace.id, "threat-intel", kept[-MAX_INDICATORS:], db, source=source, commit=False
        )
        newest = select(STIXObject.id).where(*mine).order_by(STIXObject.created_at.desc())
        await db.execute(
            delete(STIXObject).where(*mine, STIXObject.id.not_in(newest.limit(MAX_INDICATORS)))
        )
    feed.added_after = go_on_from
    feed.last_poll_status = PARTIAL if not complete else "success" if objects else "empty"
    feed.objects_received = (feed.objects_received or 0) + len(objects)
    if objects or actor is None:  # nothing new on a scheduled fetch is not worth an entry
        add_audit_entry(
            db,
            workspace,
            "threat_feed.polled",
            "threat_feed",
            feed.id,
            f"Fetched {len(objects)} objects from threat feed '{feed.name}'",
            {"signatures_created": len(kept)},
            actor=actor,
        )
    await db.commit()
    forget(workspace.id)
    return {
        "feed_id": str(feed.id),
        "feed_name": feed.name,
        "status": feed.last_poll_status,
        "objects_received": len(objects),
        "indicators_found": len(received),
        "signatures_created": len(kept),
        "polled_at": feed.last_polled_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Fetching them regularly
# ---------------------------------------------------------------------------

# Like the daily clean-up. More often would keep a database awake that sleeps when unused.
FIRST_CHECK_AFTER = timedelta(minutes=5)
CHECK_AT_LEAST_EVERY = timedelta(hours=1)
# The page fetches a new feed itself, to show how it went
SETTLE_SECONDS = 10

_changed: asyncio.Event | None = None  # while the server is running


def feeds_changed(workspace_id: uuid.UUID) -> None:
    """A feed was added, changed, fetched or removed: apply that now."""
    forget(workspace_id)
    if _changed:
        _changed.set()


async def _poll_in_background(feed_id: uuid.UUID, last_polled_at: datetime | None) -> None:
    try:
        async with AsyncSessionLocal() as db:
            # Another server may be at it; whoever gets the lock does the work
            feed = await db.scalar(
                select(ThreatFeed)
                .where(
                    ThreatFeed.id == feed_id,
                    ThreatFeed.last_polled_at.is_not_distinct_from(last_polled_at),
                )
                .with_for_update(skip_locked=True)
            )
            workspace = await db.get(Workspace, feed.workspace_id) if feed else None
            if feed and workspace:
                await poll_feed(db, workspace, feed, actor=FIREWALL)
    except FeedError as exc:
        logger.info("Threat feed %s was not fetched: %s", feed_id, exc)
    except Exception:
        logger.exception("Fetching threat feed %s failed", feed_id)


async def poll_due_feeds() -> timedelta:
    """Fetch every feed whose time has come. Returns when to look again."""
    async with AsyncSessionLocal() as db:
        feeds = (
            await db.execute(
                select(
                    ThreatFeed.id,
                    ThreatFeed.last_polled_at,
                    ThreatFeed.last_poll_status,
                    ThreatFeed.poll_interval_minutes,
                )
                .where(ThreatFeed.enabled)
                .order_by(ThreatFeed.last_polled_at.nulls_first())
            )
        ).all()
    now = datetime.now(UTC)
    due = []
    wait = CHECK_AT_LEAST_EVERY
    for feed_id, last_polled_at, status, minutes in feeds:
        interval = timedelta(minutes=1 if status == PARTIAL else max(minutes, MIN_POLL_MINUTES))
        remaining = last_polled_at + interval - now if last_polled_at else timedelta(0)
        if remaining <= timedelta(0):
            due.append(_poll_in_background(feed_id, last_polled_at))
            remaining = timedelta(minutes=1)
        wait = min(wait, remaining)
    # A few at once, so that one slow server does not hold up everybody's
    for i in range(0, len(due), 3):
        await asyncio.gather(*due[i : i + 3])
    return wait


async def run_feed_polling() -> None:
    """Runs next to the API for as long as the server is up."""
    global _changed
    _changed = asyncio.Event()
    wait = FIRST_CHECK_AFTER
    while True:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(_changed.wait(), wait.total_seconds())
            await asyncio.sleep(SETTLE_SECONDS)
        _changed.clear()
        wait = CHECK_AT_LEAST_EVERY
        try:
            wait = await poll_due_feeds()
        except Exception:
            logger.exception("Could not look up which threat feeds are due")
