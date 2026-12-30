# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pause posée par le moteur root pendant la mise en service d'une mise à jour (KLAB_PAUSE) : le worker ne commence ni
déploiement ni destruction, le portail n'ouvre pas de bureau et ne lance pas d'opération sur une vApp ; tout reprend après.
Base simulée : les requêtes du worker sont reconnues à leur texte."""
import asyncio
import contextlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from ksocle.appliance import travaux

from app import auth, main, worker

XRW = {"X-Requested-With": "klab"}


class Base:
    """Ce que le worker demande à asyncpg, sur une liste de sessions."""

    def __init__(self, *lignes):
        self.s = {i: {"id": i, "status": st} for i, st in lignes}
        self.apres_annonce = lambda: None

    def pool(self):
        return self

    @contextlib.asynccontextmanager
    async def acquire(self):
        yield self

    async def fetch(self, q, *a):
        assert "'destroying'" in q
        return [r for r in self.s.values() if r["status"] == "destroying"]

    async def fetchrow(self, q, *a):
        if q.lstrip().startswith("UPDATE"):
            self.s[a[0]]["status"] = "deploying"
            self.apres_annonce()
            return self.s[a[0]]
        return next((r for r in self.s.values() if r["status"] == "queued"), None)


@pytest.fixture
def banc(tmp_path, monkeypatch):
    pause = tmp_path / "pause.json"
    monkeypatch.setenv("KLAB_PAUSE", str(pause))
    travaux.demarrer(tmp_path, "klab")
    lances = []

    async def capacite(con):
        return True

    async def poser(con, sid, **champs):
        con.s[sid].update(champs)

    def lancer(coro):
        lances.append(coro.cr_code.co_name)
        coro.close()
    monkeypatch.setattr(worker, "_capacity_free", capacite)
    monkeypatch.setattr(worker, "_set", poser)
    monkeypatch.setattr(worker, "_spawn", lancer)
    monkeypatch.setattr(worker, "_destroying", set())

    def suspendre(duree=60):
        pause.write_text(json.dumps({"voie": "services", "fin": time.clock_gettime(time.CLOCK_BOOTTIME) + duree}))
    yield monkeypatch, lances, suspendre, pause, tmp_path / "travaux"
    travaux._pause, travaux._dossier = "", None


def test_worker_ne_commence_rien_pendant_la_pause(banc):
    mp, lances, suspendre, pause, _ = banc
    b = Base((1, "destroying"), (2, "queued"))
    mp.setattr(worker.db, "pool", b.pool)
    suspendre()
    asyncio.run(worker.tick())
    assert lances == [] and b.s[2]["status"] == "queued"
    pause.unlink()
    asyncio.run(worker.tick())
    assert lances == ["destroy_session", "deploy_session"] and b.s[2]["status"] == "deploying"


def test_pause_posee_juste_apres_l_annonce(banc):
    """Le moteur a lu la base avant l'annonce, le worker lit la pause après : le lab retourne dans la file."""
    mp, lances, suspendre, _, _ = banc
    b = Base((2, "queued"))
    b.apres_annonce = suspendre
    mp.setattr(worker.db, "pool", b.pool)
    asyncio.run(worker.tick())
    assert lances == [] and b.s[2]["status"] == "queued"


def test_pause_expiree_ou_illisible_sans_effet(banc):
    _, _, suspendre, pause, _ = banc
    suspendre(-1)
    assert not travaux.en_pause()
    pause.write_text("{")
    assert not travaux.en_pause()


def test_portail_ni_bureau_ni_operation_pendant_la_pause(banc):
    mp, _, suspendre, pause, annonces = banc
    main.app.dependency_overrides[auth.current_user] = lambda: auth.User("u@essai.lab")
    vus = []

    async def action(sid, user, quoi, desc=""):
        vus.append((quoi, len(list(annonces.iterdir()))))
        return {"ok": True}
    mp.setattr(main, "_run_snapshot_action", action)
    try:
        c = TestClient(main.app, base_url="http://klab.test", headers=XRW)
        assert c.post("/api/sessions/s1/snapshot", json={}).status_code == 200
        assert vus == [("create", 1)] and list(annonces.iterdir()) == []
        suspendre()
        for r in (c.post("/api/sessions/s1/snapshot", json={}), c.post("/api/sessions/s1/snapshot/revert"),
                  c.post("/api/sessions/s1/snapshot/delete"), c.get("/api/sessions/s1/guac-token")):
            assert r.status_code == 503 and "réessayer" in r.json()["detail"] and r.headers["retry-after"] == "120", r.text
        assert len(vus) == 1 and list(annonces.iterdir()) == []
    finally:
        main.app.dependency_overrides.clear()


def test_operations_longues_toutes_annoncees():
    longues = {f"/api/sessions/{{sid}}/{x}" for x in ("snapshot", "snapshot/revert", "snapshot/delete", "capture", "update-windows")}
    assert longues == {r.path for r in main.app.routes
                       if any(d.dependency is main.travail_vapp for d in getattr(r, "dependencies", []))}
