# SPDX-License-Identifier: AGPL-3.0-or-later
"""Anti-CSRF du portail (app.main) : une écriture vers /api/ sans l'en-tête X-Requested-With est refusée (403) avant
toute authentification ; avec l'en-tête, la requête passe le filtre (elle est ensuite jugée par l'authentification).
Le TestClient est utilisé sans bloc `with` : le cycle de vie (connexion PostgreSQL) ne démarre pas, inutile ici."""
from fastapi.testclient import TestClient

from app import main

REFUS = {"detail": "en-tête X-Requested-With manquant"}
XRW = {"X-Requested-With": "klab"}


def client():
    return TestClient(main.app, base_url="http://klab.test", follow_redirects=False)


def test_ecriture_sans_en_tete_refusee():
    c = client()
    for methode, chemin in (("POST", "/api/sessions"), ("DELETE", "/api/sessions/abc"),
                            ("PUT", "/api/admin/labs/lab-exemple"), ("PATCH", "/api/sessions/abc"),
                            ("POST", "/api/sessions/abc/thumbnail")):
        r = c.request(methode, chemin, json={})
        assert r.status_code == 403, (methode, chemin, r.status_code)
        assert r.json() == REFUS


def test_ecriture_avec_en_tete_passe_le_filtre():
    c = client()
    r = c.post("/api/sessions", json={"lab_id": "lab-exemple"}, headers=XRW)
    assert r.json() != REFUS          # refus éventuel de l'authentification (401), jamais celui de l'anti-CSRF
    r = c.delete("/api/sessions/abc", headers=XRW)
    assert r.json() != REFUS


def test_lectures_et_auth_non_soumises():
    c = client()
    assert "X-Requested-With" not in c.get("/api/me").text          # lecture : jamais le refus anti-CSRF
    assert "X-Requested-With" not in c.post("/auth/logout").text    # /auth/* : hors du filtre
