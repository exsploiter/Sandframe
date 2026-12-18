"""Postgres access (Supabase, through the transaction pooler — no prepared statements)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from sandframe import settings


@asynccontextmanager
async def connect() -> AsyncIterator[psycopg.AsyncConnection]:
    if not settings.DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    conn = await psycopg.AsyncConnection.connect(settings.DATABASE_URL, prepare_threshold=None, row_factory=dict_row,
                                                 autocommit=True, connect_timeout=10)
    try:
        yield conn
    finally:
        await conn.close()


async def fetch(sql: str, *args: Any) -> list[dict[str, Any]]:
    async with connect() as c:
        cur = await c.execute(sql, args)
        return await cur.fetchall() if cur.description else []


async def fetchone(sql: str, *args: Any) -> dict[str, Any] | None:
    rows = await fetch(sql, *args)
    return rows[0] if rows else None


async def execute(sql: str, *args: Any) -> int:
    async with connect() as c:
        cur = await c.execute(sql, args)
        return cur.rowcount


def jsonb(value: Any) -> Jsonb:
    return Jsonb(value, dumps=lambda v: json.dumps(v, default=str))


# ── intel cache adapters for the engine ─────────────────────────────────────

async def cache_get(source: str, key: str) -> dict | None:
    row = await fetchone("select data from public.intel_cache where source = %s and key = %s "
                         "and fetched_at > now() - interval '24 hours'", source, key.lower())
    return row["data"] if row else None


async def cache_set(source: str, key: str, data: dict) -> None:
    await execute("insert into public.intel_cache (source, key, data) values (%s, %s, %s) "
                  "on conflict (source, key) do update set data = excluded.data, fetched_at = now()",
                  source, key.lower(), jsonb(data))
