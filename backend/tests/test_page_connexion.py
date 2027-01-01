# SPDX-License-Identifier: AGPL-3.0-or-later
"""/auth/login sans fournisseur réglé, ou injoignable : une page, jamais du JSON brut."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import auth, connexion, main


@pytest.fixture
def ouvrir(monkeypatch):
    def faire(appliance=True, emetteur="", hote="klab.test", langue="fr", panne=None):
        vrai = connexion.cfg()
        monkeypatch.setattr(connexion, "cfg", lambda: {**vrai, "emetteur": emetteur, "client_id": "klab"})
        monkeypatch.setattr(main, "APPLIANCE", appliance)
        if panne:
            def refus(*a):
                raise HTTPException(503, panne)
            monkeypatch.setattr(auth, "build_authorize_url", refus)
        c = TestClient(main.app, base_url="http://klab.test", follow_redirects=False)
        return c.get("/auth/login?next=/", headers={"Host": hote, "Accept-Language": langue})
    return faire


@pytest.mark.parametrize("langue,titre", [("fr", "Portail pas encore réglé"), ("en", "Portal not set up yet")])
def test_pas_encore_regle_renvoie_vers_l_administration(ouvrir, langue, titre):
    r = ouvrir(langue=langue)
    assert r.status_code == 503 and r.headers["content-type"].startswith("text/html") and r.headers["cache-control"] == "no-store"
    assert titre in r.text and f'<html lang="{langue}"' in r.text and 'href="https://klab.test:5480/#/access"' in r.text


def test_conteneur_sans_lien_vers_une_administration_absente(ouvrir):
    r = ouvrir(appliance=False)
    assert r.status_code == 503 and ":5480" not in r.text and "KLAB_OIDC_" in r.text


def test_hote_du_navigateur_controle(ouvrir):
    assert 'href="https://[fd00::1]:5480/#/access"' in ouvrir(hote="[fd00::1]").text
    r = ouvrir(hote='x"><script>alert(1)</script>')
    assert "alert(1)" not in r.text


def test_fournisseur_injoignable(ouvrir):
    r = ouvrir(emetteur="https://idp.exemple.test", panne="fournisseur OIDC : <b>HTTP 500</b>")
    assert r.status_code == 502 and "Connexion indisponible" in r.text and "&lt;b&gt;HTTP 500" in r.text and ":5480" not in r.text


def test_appliance_reconnue_a_la_valeur_qu_elle_pose():
    """La valeur lue est celle que l'appliance écrit dans l'environnement du portail (appliance/klab_socle/portail.py)."""
    racine = Path(main.__file__).resolve().parents[2]
    pose = re.search(r"'KLAB_EDITION': '(\w+)'", (racine / "appliance" / "klab_socle" / "portail.py").read_text(encoding="utf-8"))[1]
    for valeur, attendu in ((pose, "True"), ("conteneur", "False")):
        p = subprocess.run([sys.executable, "-c", "from app import main; print(main.APPLIANCE)"], cwd=racine / "backend",
                           env={**os.environ, "KLAB_EDITION": valeur}, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0 and p.stdout.split()[-1] == attendu, p.stderr[-1500:]
