# klab — accès Postgres (asyncpg) + application des migrations
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Toutes les requêtes sont PARAMÉTRÉES ($1, $2, …) — jamais de concaténation SQL.
from __future__ import annotations

import pathlib

import asyncpg

from .config import settings

_pool: asyncpg.Pool | None = None

MIGRATIONS_DIR = pathlib.Path(settings.BASE_DIR.parent / "migrations")


async def connect() -> asyncpg.Pool:
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(
            dsn=settings.database_dsn,
            min_size=1,
            max_size=10,
            command_timeout=30,
        )
    return _pool


async def disconnect() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


def pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("DB pool non initialisé — appeler connect() d'abord")
    return _pool


async def apply_migrations() -> list[str]:
    """Applique les fichiers migrations/*.sql non encore appliqués (idempotent)."""
    p = await connect()
    applied: list[str] = []
    async with p.acquire() as con:
        await con.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                filename   text PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT now()
            )
            """
        )
        done = {r["filename"] for r in await con.fetch("SELECT filename FROM schema_migrations")}
        for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
            if sql_file.name in done:
                continue
            sql = sql_file.read_text(encoding="utf-8")
            async with con.transaction():
                await con.execute(sql)
                await con.execute(
                    "INSERT INTO schema_migrations(filename) VALUES ($1)", sql_file.name
                )
            applied.append(sql_file.name)
    return applied
