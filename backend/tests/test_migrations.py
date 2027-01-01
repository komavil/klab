# SPDX-License-Identifier: AGPL-3.0-or-later
"""Migrations lancées par le portail et le worker en même temps, sur un vrai PostgreSQL et une base vide."""
import asyncio
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import asyncpg
import pytest

from app import db

PG = next((str(x) for x in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True) if (x / "initdb").exists()), "")


@pytest.fixture(scope="module")
def serveur():
    if not PG or os.geteuid() == 0:
        pytest.skip("PostgreSQL absent, ou essai lancé en root (refusé par initdb)")
    d = tempfile.mkdtemp(prefix="pg-", dir="/tmp")           # chemin court : socket Unix
    try:
        subprocess.run([f"{PG}/initdb", "-D", f"{d}/b", "-U", "postgres", "-A", "trust", "-E", "UTF8", "--locale=C.UTF-8", "-N"], check=True,
                       capture_output=True, timeout=120)
        subprocess.run([f"{PG}/pg_ctl", "-D", f"{d}/b", "-w", "-l", f"{d}/journal", "-o", f"-k {d} -c listen_addresses= -F", "start"],
                       check=True, stdout=subprocess.DEVNULL, timeout=60)
        yield d
    finally:
        subprocess.run([f"{PG}/pg_ctl", "-D", f"{d}/b", "-m", "immediate", "stop"], capture_output=True, timeout=60)
        shutil.rmtree(d, ignore_errors=True)


async def _ensemble(d, base, n, monkeypatch):
    con = await asyncpg.connect(host=d, user="postgres", database="postgres")
    await con.execute(f"CREATE DATABASE {base}")
    await con.close()
    reserves = [await asyncpg.create_pool(host=d, user="postgres", database=base, min_size=1, max_size=1) for _ in range(n)]
    suite = iter(reserves)

    async def connect():
        return next(suite)
    monkeypatch.setattr(db, "connect", connect)
    faits = await asyncio.gather(*(db.apply_migrations() for _ in range(n)), return_exceptions=True)
    libres = await reserves[0].fetchval("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")
    for r in reserves:
        await r.close()
    return faits, libres


def test_portail_et_worker_ensemble_sur_une_base_vide(serveur, monkeypatch):
    fichiers = sorted(f.name for f in db.MIGRATIONS_DIR.glob("*.sql"))
    for i in range(5):
        faits, libres = asyncio.run(_ensemble(serveur, f"b{i}", 4, monkeypatch))
        assert not [x for x in faits if isinstance(x, Exception)], faits
        assert sorted(faits, key=len) == [[], [], [], fichiers] and libres == 0
