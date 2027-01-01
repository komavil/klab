# SPDX-License-Identifier: AGPL-3.0-or-later
"""/auth/login sans fournisseur réglé, ou injoignable : une page, jamais du JSON brut."""
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import auth, connexion, main


@pytest.fixture
def ouvrir(monkeypatch):
    def faire(edition="appliance", emetteur="", hote="klab.test", langue="fr", panne=None):
        vrai = connexion.cfg()
        monkeypatch.setattr(connexion, "cfg", lambda: {**vrai, "emetteur": emetteur, "client_id": "klab"})
        monkeypatch.setattr(main, "EDITION", edition)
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
    r = ouvrir(edition="conteneur")
    assert r.status_code == 503 and ":5480" not in r.text and "KLAB_OIDC_" in r.text


def test_hote_du_navigateur_controle(ouvrir):
    assert 'href="https://[fd00::1]:5480/#/access"' in ouvrir(hote="[fd00::1]").text
    r = ouvrir(hote='x"><script>alert(1)</script>')
    assert "alert(1)" not in r.text


def test_fournisseur_injoignable(ouvrir):
    r = ouvrir(emetteur="https://idp.exemple.test", panne="fournisseur OIDC : <b>HTTP 500</b>")
    assert r.status_code == 502 and "Connexion indisponible" in r.text and "&lt;b&gt;HTTP 500" in r.text and ":5480" not in r.text
