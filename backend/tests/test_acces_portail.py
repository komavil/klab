# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès au portail réglés dans l'administration : groupes séparés dans les deux sens, réglages donnés au portail à chaque
changement, connexion fermée au moindre doute, reprise d'une sauvegarde sans jamais remplacer un accès en service."""
import json
import os

import pytest
from fastapi import HTTPException
from ksocle.admin import Refus, Socle
from ksocle.admin.acces import role_oidc

from app import admin_ctl, auth, connexion
from app.acces_portail import CLE, AccesPortail

OIDC = {"actif": True, "emetteur": "https://idp.example/realm", "client_id": "klab", "secret": "s3cret-du-client",
        "url_publique": "https://klab.example:5480",
        "groupes_admin": ["admins-de-l-appliance"], "groupes_operateur": [], "groupes_lecture": ["lecteurs-de-l-appliance"]}
PORTAIL = {"groupes_admin": ["admins-du-portail"], "groupes_lecture": ["lecteurs-du-portail"], "prefixe_labs": "lab-"}


@pytest.fixture
def portail(tmp_path, monkeypatch):
    monkeypatch.setenv("KLAB_DONNEES", str(tmp_path / "admin"))
    monkeypatch.setenv("KLAB_CONNEXION", str(tmp_path / "connexion.json"))
    monkeypatch.setattr(connexion, "_vue", None)
    return AccesPortail(Socle(admin_ctl.appli(), {}))


def _roles(*groupes):
    """(administrateur du portail, admis sur le portail) pour un utilisateur de ces groupes."""
    u = auth._user_from_claims({"preferred_username": "alice", "groups": list(groupes)})
    try:
        auth._ensure_site_access(u)
        return u.is_admin, True
    except HTTPException as e:
        assert e.status_code == 403
        return u.is_admin, False


def test_groupes_separes_dans_les_deux_sens(portail):
    portail.socle.acces.poser_oidc(OIDC)
    portail.poser(PORTAIL)
    cfg = portail.socle.acces.oidc_cfg()
    for g in OIDC["groupes_admin"] + OIDC["groupes_lecture"]:
        assert role_oidc([g], cfg) and _roles(g) == (False, False), g
    for g, attendu in (("admins-du-portail", (True, True)), ("lecteurs-du-portail", (False, True))):
        assert role_oidc([g], cfg) is None and _roles(g) == attendu, g


def test_changement_transmis_au_portail(portail):
    portail.socle.acces.poser_oidc(OIDC)
    portail.poser(PORTAIL)
    f = connexion.chemin()
    assert os.stat(f).st_mode & 0o777 == 0o640
    c = connexion.cfg()
    assert c["emetteur"] == OIDC["emetteur"] and c["secret"] == OIDC["secret"] and c["prefixe_labs"] == "lab-"
    portail.poser({"groupes_admin": []})                         # accès retiré : en service sans relancer le portail
    assert _roles("admins-du-portail") == (False, False)
    portail.socle.acces.poser_oidc({"client_id": "autre"})       # page Accès : vu au tour suivant
    portail.publier()
    assert connexion.cfg()["client_id"] == "autre"


@pytest.mark.parametrize("genre,cle", [("connexions", "oidc"), ("reglages", CLE)])
def test_acces_non_conformes_connexion_fermee(portail, genre, cle):
    portail.socle.acces.poser_oidc(OIDC)
    portail.poser(PORTAIL)

    class Garde:
        def conforme(self, g, c):
            return (g, c) != (genre, cle)
    portail.socle.garde = Garde()
    portail.publier()
    assert connexion.cfg() == connexion.FERMEE
    with pytest.raises(HTTPException) as e:
        auth.build_authorize_url()
    assert e.value.status_code == 503


@pytest.mark.parametrize("contenu", ["", "{", "[]", json.dumps({**connexion.FERMEE, "groupes_admin": "tous"})])
def test_fichier_illisible_connexion_fermee(portail, contenu):
    portail.socle.acces.poser_oidc(OIDC)
    portail.poser(PORTAIL)
    assert _roles("admins-du-portail")[0]
    with open(connexion.chemin(), "w", encoding="utf-8") as f:
        f.write(contenu)
    assert connexion.cfg() == connexion.FERMEE and not _roles("admins-du-portail")[0]


@pytest.mark.parametrize("corps", [{"prefixe_labs": ""}, {"prefixe_labs": "a b"}, {"groupes_admin": "x"},
                                   {"groupes_admin": ["a,b"]}, {"groupes_lecture": [""]}, {"groupes_admin": ["x"] * 51}])
def test_reglages_refuses(portail, corps):
    """Préfixe vide : chaque groupe de l'utilisateur ouvrirait des labs."""
    with pytest.raises(Refus):
        portail.poser(corps)
    assert portail.lire() == {"groupes_admin": [], "groupes_lecture": [], "prefixe_labs": "dl-"}


def test_reprise_d_une_sauvegarde(portail):
    portail.socle.acces.poser_oidc(OIDC)
    portail.poser(PORTAIL)
    sauve = portail.calculer()
    assert portail.reprendre({**sauve, "emetteur": "https://autre.example"}) is False      # un accès en service reste
    assert connexion.cfg()["emetteur"] == OIDC["emetteur"]


def test_reprise_sur_une_machine_neuve(portail):
    d = {**connexion.FERMEE, "emetteur": "https://idp.example", "client_id": "klab", "secret": "s3cret", "type_client": "confidentiel",
         "auth_client": "auto", "portees": "openid", "claim_groupes": "groups", "claim_utilisateur": "preferred_username", **PORTAIL}
    assert portail.reprendre({}) is False and portail.reprendre(d) is True
    c = connexion.cfg()
    assert c["secret"] == "s3cret" and c["groupes_admin"] == PORTAIL["groupes_admin"]
    # l'administration n'est ouverte à personne par une restauration
    assert role_oidc(PORTAIL["groupes_admin"], portail.socle.acces.oidc_cfg()) is None


def test_groupes_du_portail_scelles():
    assert CLE in admin_ctl.appli().reglages_scelles
