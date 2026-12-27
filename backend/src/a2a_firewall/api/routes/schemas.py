from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import TaskSchema, Workspace
from a2a_firewall.detection.layer1_schema import schema_problem

router = APIRouter()


class SchemaCreate(BaseModel):
    task_type: str
    version: str = "v1"
    json_schema: dict[str, Any]


@router.post("")
async def register_schema(
    body: SchemaCreate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    problem = await asyncio.to_thread(schema_problem, body.json_schema)
    if problem:
        raise HTTPException(400, f"json_schema: {problem}")
    # Registering a version again replaces it
    await db.execute(
        update(TaskSchema)
        .where(
            TaskSchema.workspace_id == ws.id,
            TaskSchema.task_type == body.task_type,
            TaskSchema.version == body.version,
        )
        .values(is_active=False)
    )
    ts = TaskSchema(
        workspace_id=ws.id,
        task_type=body.task_type,
        version=body.version,
        json_schema=body.json_schema,
    )
    db.add(ts)
    await db.flush()
    add_audit_entry(
        db,
        ws,
        "schema.registered",
        "schema",
        ts.id,
        f"Registered schema {ts.version} for '{ts.task_type}' tasks",
        {"json_schema": ts.json_schema},
    )
    await db.commit()
    return {"id": str(ts.id), "task_type": ts.task_type, "version": ts.version}


@router.get("")
async def list_schemas(
    ws: Workspace = Depends(get_current_workspace), db: AsyncSession = Depends(get_db)
) -> list[dict[str, Any]]:
    result = await db.execute(
        select(TaskSchema).where(TaskSchema.workspace_id == ws.id, TaskSchema.is_active.is_(True))
    )
    schemas = result.scalars().all()
    return [{"id": str(s.id), "task_type": s.task_type, "version": s.version} for s in schemas]
