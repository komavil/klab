"""Administration de l'appliance (app.admin_main, ksocle profil « local ») avec un moteur root simulé : compte créé depuis le
fichier de l'OVF, rôles, confirmation transmise au moteur, groupes du portail séparés de ceux de l'administration, réglages de
connexion donnés au portail, restauration commune refusée, sauvegardes, alertes, Ports. La page « Système immuable » et son API
sont celles de ksocle, essayées là-bas."""
import importlib
import json
import os
import re
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

XRW = {"X-Requested-With": "klab"}
MDP = "mot-de-passe-de-test-long"
MDP_APPLIANCE = "appliance-secret-de-test"
MACHINE = "klab-01"
CONNEXION = {"emetteur": "https://idp.example", "client_id": "klab", "secret": "s3cret-du-client", "type_client": "confidentiel",
             "auth_client": "auto", "portees": "openid", "claim_groupes": "groups", "claim_utilisateur": "preferred_username",
             "ca_pem": "", "groupes_admin": ["admins-du-portail"], "groupes_lecture": [], "prefixe_labs": "dl-"}


class Moteur:
    """Moteur root simulé : mêmes actions et mêmes refus que klab_socle pour ce que l'administration appelle."""

    def __init__(self, sauvegardes: Path):
        self.appels: list[tuple[str, dict]] = []
        self.sauvegardes = sauvegardes
        self.injoignable = False
        self.conf = {"n": 3, "identite": {"hostname": MACHINE, "ntp": ["ntp.example"], "dns": ["192.0.2.53"]}, "syslog": "journal.example:514",
                     "portail": {}, "vcd": {}, "vcenter": {}, "rebond": {}, "quotas": {}, "secrets": {}, "labs": {}}

    def __call__(self, action, **args):
        self.appels.append((action, args))
        if self.injoignable:
            raise HTTPException(503, "moteur du système immuable injoignable : absent")
        c = args.get("confirmation")
        if c is not None and c != {"machine": MACHINE, "utilisateur": "klab-admin", "secret": MDP_APPLIANCE}:
            raise HTTPException(409, "confirmation refusée")
        if action == "config_courante":
            return {"n": self.conf["n"], "etat": "valable", "config": {k: v for k, v in self.conf.items() if k != "n"}}
        if action == "alertes":
            return {"integrite-ko": {"niveau": "danger", "titre": "Intégrité", "titre_en": "Integrity",
                                     "message": "écart"}, "klab-a-configurer": {"niveau": "info"},
                    "Code Invalide!": {"niveau": "info"}}
        if action == "sauvegarde_planifiee":
            nom = "klab-klab-01-20261228-030000-v0.0.1-alpha.kbak"
            (self.sauvegardes / nom).write_bytes(b"KBAK")
            return {"nom": nom, "entete": {"app": "klab", "version": "0.0.1-alpha", "sha256": "0" * 64}}
        if action == "sauvegarde_restaurer":
            return {"restaure": True, "connexion": dict(CONNEXION) if args["portee"] == "tout" else {}}
        return {"ok": True, "action": action}


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("admin")
    f = d / "admin-password"
    f.write_text(MDP + "\n")
    valeurs = {"KLAB_DONNEES": str(d / "admin"), "KLAB_ADMIN_PASSWORD_FILE": str(f), "KLAB_ADMIN_USER": "klab-admin",
               "KLAB_ADMIN_TOTP": "false", "KLAB_DEPOT_MAJ": "", "KLAB_CONNEXION": str(d / "connexion.json")}
    anciens = {k: os.environ.get(k) for k in valeurs}
    os.environ.update(valeurs)
    from app import admin_main
    importlib.reload(admin_main)
    m = Moteur(admin_main.SAUVEGARDES)
    admin_main.immuable.appeler = m
    try:
        # sans « with » : les boucles de fond (mises à jour, CVE, planification) ne démarrent pas
        yield TestClient(admin_main.app, base_url="https://klab.test"), admin_main, m, d
    finally:
        for k, v in anciens.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture(scope="module")
def admin(env):
    c, main, m, d = env
    r = c.post("/api/v1/auth/login", json={"username": "klab-admin", "password": MDP}, headers=XRW)
    assert r.status_code == 200 and r.json()["role"] == "admin", r.text
    return env


def conf(**extra):
    return dict({"confirm": MACHINE, "password": MDP_APPLIANCE}, **extra)


def donnee(d) -> dict:
    """Ce que le portail lit."""
    return json.loads((d / "connexion.json").read_text())


def test_public_sans_session(env):
    c, main, m, d = env
    assert c.get("/api/v1/health").json() == {"status": "ok", "ok": True, "version": main.VERSION}
    a = c.get("/api/v1/about").json()
    assert a["nom"] == "klab" and a["licence"] == "AGPL-3.0-or-later" and a["ksocle"] == "0.6.0"
    assert "Gregory Roche" in json.dumps(a["auteurs"], ensure_ascii=False)
    assert a["slogan"]["fr"] and a["slogan"]["en"]
    s = c.get("/api/v1/setup/status").json()
    assert s["needs_enrollment"] is False and s["restore"] is False
    assert s["enrolment_hint"] == "klab-ctl enroll-code (console)"


def test_menu_aide_vers_le_site(env):
    """Les quatre entrées, en français et en anglais, aux adresses par défaut de ksocle."""
    from ksocle.aide import ENTREES, liens_aide_langues
    c, *_ = env
    for url in ("/api/v1/about", "/api/v1/auth/methods"):
        r = c.get(url)
        assert r.status_code == 200, url
        aide = r.json()["aide"]
        assert aide == liens_aide_langues("klab") and [list(aide[x]) for x in ("fr", "en")] == [list(ENTREES)] * 2, url


def test_routes_klab_fermees_sans_session(env):
    c, *_ = env
    for meth, url in (("GET", "/api/v1/immuable"), ("GET", "/api/v1/klab/portal"),
                      ("GET", "/api/v1/klab/backups"), ("PUT", "/api/v1/klab/portal/access")):
        assert c.request(meth, url, headers=XRW).status_code == 401, url


def test_csrf_exige(admin):
    c, *_ = admin
    assert c.put("/api/v1/klab/portal", json=conf()).status_code == 403


def test_portail_lu_dans_la_reponse_du_moteur(admin, monkeypatch):
    """Le moteur rend {n, etat, config} (contrat essayé par appliance/tests/test_klab.py) : page, alerte et assistant lisent `config`."""
    c, main, m, _ = admin
    monkeypatch.setitem(m.conf, "portail", {"url_publique": "https://labs.example"})
    monkeypatch.setitem(m.conf, "vcd", {"url": "https://vcd.example"})
    d = c.get("/api/v1/klab/portal").json()
    assert d["n"] == 3 and d["portail"]["url_publique"] == "https://labs.example" and d["vcd"]["url"] == "https://vcd.example"
    assert set(main.SECTIONS) | {"n", "labs", "acces", "oidc"} == set(d)
    assert main._identite()["ntp"] == ["ntp.example"]
    monkeypatch.setattr(main.portail, "pret", lambda: True)
    monkeypatch.setattr(main.certificats, "probleme", lambda c: None)
    assert "klab.portail" not in {x["cle"] for x in main._problemes()}


def test_page_et_statiques(env):
    c, *_ = env
    r = c.get("/")
    assert r.status_code == 200 and "<html" in r.text.lower()
    assert c.get("/static/socle/socle.js").status_code == 200
    assert c.get("/static/socle/aide.js").status_code == 200
    assert c.get("/static/charte/charte.css").status_code == 200
    assert c.get("/static/ports-view.js").status_code == 200


def test_ports(admin):
    c, *_ = admin
    p = c.get("/api/v1/ports").json()
    assert p["id"] == "klab" and p["fr"] and p["en"]
    texte = json.dumps(p["fr"], ensure_ascii=False)
    assert all(x in texte for x in ("443", "5480", "3389"))


def test_confirmation_transmise_au_moteur(admin):
    c, main, m, d = admin
    r = c.put("/api/v1/klab/portal", json=conf(vcd={"url": "https://vcd.example"}), headers=XRW)
    assert r.status_code == 200, r.text
    action, args = m.appels[-1]
    assert action == "config_ecrire" and args["modif"] == {"vcd": {"url": "https://vcd.example"}}
    assert args["confirmation"] == {"machine": MACHINE, "utilisateur": "klab-admin", "secret": MDP_APPLIANCE}
    r = c.put("/api/v1/klab/portal", json=conf(password="faux-mot-de-passe"), headers=XRW)
    assert r.status_code == 409 and "confirmation refusée" in r.json()["detail"]
    assert c.put("/api/v1/klab/portal", json={"vcd": {}}, headers=XRW).status_code == 400
    assert c.put("/api/v1/klab/portal", json=conf(inconnue={}), headers=XRW).status_code == 400


def test_essais_de_confirmation_bornes(admin):
    c, main, m, d = admin
    main._confirmations.clear()
    for _ in range(main.CONFIRMATIONS_MAX):
        c.post("/api/v1/klab/backups", json=conf(phrase="phrase-de-test-longue", password="faux-mot-de-passe"), headers=XRW)
    r = c.post("/api/v1/klab/backups", json=conf(phrase="phrase-de-test-longue"), headers=XRW)
    assert r.status_code == 429
    main._confirmations.clear()
    assert c.post("/api/v1/klab/backups", json=conf(phrase="phrase-de-test-longue"), headers=XRW).status_code == 200


def test_restauration_commune_refusee(admin):
    c, *_ = admin
    for u in ("/api/v1/appbackup/restore/apply", "/api/v1/setup/restore/apply", "/api/v1/setup/restore/upload"):
        assert c.post(u, json={}, headers=XRW).status_code == 409, u


def test_restauration_par_le_moteur(admin):
    c, main, m, d = admin
    (main.SAUVEGARDES / "klab-prod-20261201-030000-v0.0.1-alpha.kbak").write_bytes(b"KBAK")
    assert c.post("/api/v1/klab/backups/klab-prod-20261201-030000-v0.0.1-alpha.kbak/restore", json=conf(portee="autre"),
                  headers=XRW).status_code == 400
    r = c.post("/api/v1/klab/backups/klab-prod-20261201-030000-v0.0.1-alpha.kbak/restore",
               json=conf(portee="donnees", phrase="phrase-de-test-longue"), headers=XRW)
    assert r.status_code == 200
    action, args = m.appels[-1]
    assert action == "sauvegarde_restaurer" and args["portee"] == "donnees"
    assert args["nom"] == "klab-prod-20261201-030000-v0.0.1-alpha.kbak"
    assert r.json()["connexion_reprise"] is False and "connexion" not in r.json()
    liste = c.get("/api/v1/klab/backups").json()["fichiers"]
    assert "klab-prod-20261201-030000-v0.0.1-alpha.kbak" in {f["nom"] for f in liste}


def test_noms_de_sauvegarde_refuses(admin):
    c, *_ = admin
    for nom in ("../x.kbak", "x.tar", ".kbak/../../etc"):
        r = c.post(f"/api/v1/klab/backups/{nom}/restore", json=conf(portee="tout"), headers=XRW)
        assert r.status_code in (400, 404), nom


def test_sauvegarde_planifiee_par_le_moteur(admin):
    c, main, m, d = admin
    chemin, entete = main._creer(phrase="phrase-choisie-par-l-appelant")
    assert chemin == main.SAUVEGARDES / "klab-klab-01-20261228-030000-v0.0.1-alpha.kbak" and chemin.is_file()
    assert entete["app"] == "klab"
    action, args = m.appels[-1]
    # la phrase de l'appelant n'est jamais transmise : root chiffre avec la sienne (revue, A1 / S2-1)
    assert action == "sauvegarde_planifiee" and "phrase" not in args and "confirmation" not in args
    autre = d / "ailleurs"
    chemin, _ = main._creer(dossier=autre)
    assert chemin.parent == autre and chemin.is_file()


def test_phrase_des_sauvegardes_detenue_par_root(admin):
    c, main, m, d = admin
    # création avec une phrase choisie par la route commune : refusée
    r = c.post("/api/v1/appbackup/create", json={"passphrase": "phrase-de-l-attaquant"}, headers=XRW)
    assert r.status_code == 409
    # phrase réglée dans la page commune : refusée
    r = c.put("/api/v1/appbackup", json={"reauth_password": MDP, "phrase": "phrase-de-l-attaquant"}, headers=XRW)
    assert r.status_code == 409 and r.json()["key"] == "appbackup.phrase_root"
    # phrase posée chez root, avec confirmation
    assert c.put("/api/v1/klab/backups/phrase", json={"phrase": "phrase-root-longue"}, headers=XRW).status_code == 400
    r = c.put("/api/v1/klab/backups/phrase", json=conf(phrase="phrase-root-longue", password="faux-mot-de-passe"),
              headers=XRW)
    assert r.status_code == 409
    r = c.put("/api/v1/klab/backups/phrase", json=conf(phrase="phrase-root-longue"), headers=XRW)
    assert r.status_code == 200, r.text
    action, args = m.appels[-1]
    assert action == "sauvegarde_phrase_definir" and args["phrase"] == "phrase-root-longue"
    assert main.socle.sauvegarde._desceller("appbackup-phrase") == main.MARQUEUR_PHRASE
    assert c.get("/api/v1/klab/backups").json()["phrase_definie"] is True


def test_alertes(admin, monkeypatch):
    c, main, m, d = admin
    monkeypatch.setattr(main.immuable, "chemin", "moteur.sock")
    main.socle.alertes.tour()
    p = main.socle.alertes.problemes()
    moteur = [x for x in p if x["code"] == "immuable"]
    assert [(x["niveau"], x["params"]["titre_en"]) for x in moteur] == [("crit", "Integrity")]     # une seule fois, l'information reste à sa page
    assert "klab.portail" in {x["cle"] for x in p}      # Keycloak et VCD pas encore réglés
    m.injoignable = True
    try:
        main.socle.alertes.tour()
        main.socle.alertes.tour()                       # muet deux fois de suite : signalé, les dernières alertes connues restent
        assert {x["code"] for x in main.socle.alertes.problemes() if x["niveau"] == "crit"} == {"immuable", "immuable.moteur"}
        assert c.get("/api/v1/klab/portal").status_code == 503
    finally:
        m.injoignable = False


def test_certificat_a_approuver(admin, monkeypatch):
    c, main, m, d = admin
    lu = {"hote": "vc.example.org", "port": 443, "empreinte": "AB:CD", "verifie": False, "raison": "self-signed", "approuve": False,
          "sujet": "CN=vc", "emetteur": "CN=vc", "debut": 1, "fin": 2}
    lectures = []
    monkeypatch.setattr(main.certificats, "lire", lambda *a: lectures.append(a) or lu)
    monkeypatch.setitem(m.conf, "vcenter", {"host": "vc.example.org", "empreinte": "", "ca_pem": ""})
    p = {x["cle"]: x for x in main._problemes()}["klab.cert.vcenter.a_approuver"]
    assert p["niveau"] == "crit" and p["params"] == {"s": "vCenter", "h": "vc.example.org", "e": "AB:CD"}
    assert all("AB:CD" in g.format(**p["params"]) for g in main.TITRES_ALERTES[p["code"]])
    main._problemes()
    assert len(lectures) == 1                           # une lecture par dizaine de minutes, pas une par tour
    monkeypatch.setitem(m.conf, "vcenter", {"host": "vc.example.org", "empreinte": "abcd", "ca_pem": ""})
    assert "klab.cert.vcenter.change" in {x["cle"] for x in main._problemes()}     # configuration changée : relue tout de suite
    url = "/api/v1/klab/portal/certificate"
    assert c.post(url, json={"adresse": "vc.example.org"}, headers=XRW).json()["empreinte"] == "AB:CD"
    assert lectures[-1] == ("vc.example.org", "")
    assert c.post(url, json={"adresse": ""}, headers=XRW).status_code == 400
    assert TestClient(main.app).post(url, json={"adresse": "vc.example.org"}, headers=XRW).status_code == 401


def test_page_securite_voit_les_paquets_des_deux_images():
    """L'inventaire Debian passe par dpkg-query : interdit d'exécution, il rendrait zéro paquet sans rien dire et les
    failles du socle disparaîtraient de la page."""
    u = (Path(__file__).resolve().parents[2] / "backend/app/_vendor/ksocle/systeme/service.in").read_text()
    exec_ = " ".join(x.split("=", 1)[1] for x in u.splitlines() if x.startswith("ExecPaths="))
    assert "/usr/bin/dpkg-query" in exec_.split()


def test_envoi_de_sauvegarde_sans_ecrasement(admin):
    c, main, m, d = admin
    r = c.put("/api/v1/klab/backups/upload/envoi-test.kbak", content=b"KBAK1", headers=XRW)
    assert r.status_code == 200 and (main.SAUVEGARDES / "envoi-test.kbak").read_bytes() == b"KBAK1"
    r = c.put("/api/v1/klab/backups/upload/envoi-test.kbak", content=b"KBAK2", headers=XRW)
    assert r.status_code == 409 and (main.SAUVEGARDES / "envoi-test.kbak").read_bytes() == b"KBAK1"
    assert c.put("/api/v1/klab/backups/upload/x.tar", content=b"x", headers=XRW).status_code == 400
    # plus de 1 Mio, limite des requêtes ordinaires : reçu en entier, avec ou sans taille annoncée
    gros = b"KBAK" + os.urandom(3 << 20)
    for nom, corps in (("gros-1.kbak", gros), ("gros-2.kbak", iter([gros[:1 << 20], gros[1 << 20:]]))):
        r = c.put(f"/api/v1/klab/backups/upload/{nom}", content=corps, headers=XRW)
        assert r.status_code == 200 and (main.SAUVEGARDES / nom).read_bytes() == gros, r.text


def test_roles(admin):
    c, main, m, d = admin
    main.socle.acces.creer_local("operateur", "mot-de-passe-operateur", "operator", False)
    main.socle.acces.creer_local("lecteur", "mot-de-passe-lecteur", "reader", False)
    (main.SAUVEGARDES / "klab-x.kbak").write_bytes(b"KBAK")
    op = TestClient(main.app, base_url="https://klab.test")
    assert op.post("/api/v1/auth/login", json={"username": "operateur", "password": "mot-de-passe-operateur"},
                   headers=XRW).status_code == 200
    assert op.get("/api/v1/immuable").status_code == 403
    assert op.get("/api/v1/klab/backups").status_code == 200
    assert op.get("/api/v1/klab/backups/klab-x.kbak").status_code == 403       # .kbak : administrateur
    assert op.get("/api/v1/klab/portal").status_code == 403
    assert op.post("/api/v1/klab/backups", json=conf(), headers=XRW).status_code == 403
    lec = TestClient(main.app, base_url="https://klab.test")
    assert lec.post("/api/v1/auth/login", json={"username": "lecteur", "password": "mot-de-passe-lecteur"},
                    headers=XRW).status_code == 200
    assert lec.get("/api/v1/klab/backups").status_code == 403
    assert c.get("/api/v1/klab/backups/klab-x.kbak").status_code == 200


def test_cache_et_taille(admin):
    c, *_ = admin
    assert c.get("/api/v1/klab/portal").headers.get("cache-control") == "no-store"
    r = c.put("/api/v1/klab/portal", content=b"{" + b" " * (2 << 20) + b"}",
              headers=dict(XRW, **{"Content-Type": "application/json"}))
    assert r.status_code == 413
    for corps in (b" " * ((1 << 20) + 1), iter([b" " * (1 << 20), b" "])):       # avant toute connexion
        r = c.post("/api/v1/auth/login", content=corps, headers=XRW)
        assert r.status_code == 413 and r.json()["key"] == "corps.trop_grand"


def test_assistant_sauvegarde_phrase_remise_a_root(admin, monkeypatch):
    """Étape Sauvegarde de l'assistant : la phrase part chez root par l'action confirmée, ksocle reçoit le marqueur."""
    c, main, m, d = admin
    corps = {"session": "s-assistant", "planif": {"actif": True, "heure": "02:00"}, "retention": 14}
    # session d'assistant invalide : refus de ksocle, rien chez root
    n = len(m.appels)
    r = c.put("/api/v1/setup/appbackup", json=dict(corps, phrase="phrase-assistant-1"), headers=XRW)
    assert r.status_code == 400 and len(m.appels) == n
    from app._vendor.ksocle.admin.acces import Identite
    monkeypatch.setattr(main.socle.acces, "setup_identite",
                        lambda s: Identite("klab-admin", "admin", "local") if s == "s-assistant" else None)
    # phrase sans confirmation, trop courte ou mal recopiée : refusée
    assert c.put("/api/v1/setup/appbackup", json=dict(corps, phrase="phrase-assistant-1"),
                 headers=XRW).status_code == 400
    assert c.put("/api/v1/setup/appbackup", json=conf(**corps, phrase="court"), headers=XRW).status_code == 400
    assert c.put("/api/v1/setup/appbackup", json=conf(**corps, phrase="phrase-assistant-1",
                                                      phrase_confirmation="autre-phrase-12"),
                 headers=XRW).status_code == 400
    r = c.put("/api/v1/setup/appbackup", json=conf(**corps, phrase="phrase-assistant-1", password="faux-mdp"),
              headers=XRW)
    assert r.status_code == 409 and main.socle.sauvegarde.cfg()["planif"]["actif"] is False
    # confirmée : phrase chez root, marqueur chez ksocle, planification réglée
    r = c.put("/api/v1/setup/appbackup", json=conf(**corps, phrase="phrase-assistant-1",
                                                   phrase_confirmation="phrase-assistant-1"), headers=XRW)
    assert r.status_code == 200, r.text
    action, args = m.appels[-1]
    assert action == "sauvegarde_phrase_definir" and args["phrase"] == "phrase-assistant-1"
    assert args["auteur"] == "setup:klab-admin" and args["confirmation"]["secret"] == MDP_APPLIANCE
    assert main.socle.sauvegarde._desceller("appbackup-phrase") == main.MARQUEUR_PHRASE
    assert main.socle.sauvegarde.cfg()["planif"]["actif"] is True and r.json()["retention"] == 14
    # sans phrase : planification seule, rien chez root
    n = len(m.appels)
    r = c.put("/api/v1/setup/appbackup", json={"session": "s-assistant", "planif": {"actif": False}}, headers=XRW)
    assert r.status_code == 200 and len(m.appels) == n


def test_identite_redemandee_pour_la_configuration(admin):
    """Session volée : la configuration avec ses secrets ne sort pas sans le mot de passe du compte (Appli.confirmer_acces) ;
    les actions root restent confirmées par le seul mot de passe de l'appliance."""
    c, main, m, d = admin
    assert main.socle.appli.confirmer_acces and not main.socle.appli.confiance
    corps = {"passphrase": "phrase-de-remplacement"}
    r = c.post("/api/v1/config/export", json=corps, headers=XRW)
    assert r.status_code == 401 and r.json()["key"] == "auth.reauth", r.text
    r = c.post("/api/v1/config/export", json=corps | {"reauth_password": MDP}, headers=XRW)
    assert r.status_code == 200, r.text



def test_groupes_du_portail_identite_redemandee(admin):
    """Ils ouvrent un accès : une session volée ne suffit pas. La lecture ne rend jamais le secret du client."""
    c, main, m, d = admin
    url, groupes = "/api/v1/klab/portal/access", {"groupes_admin": ["admins-du-portail"]}
    assert c.put(url, json=groupes, headers=XRW).status_code == 401
    r = c.put(url, json={**groupes, "reauth_password": MDP}, headers=XRW)
    assert r.status_code == 200, r.text
    assert donnee(d)["groupes_admin"] == ["admins-du-portail"]
    assert c.get("/api/v1/klab/portal").json()["acces"]["groupes_admin"] == ["admins-du-portail"]
    c.put(url, json={"groupes_admin": [], "reauth_password": MDP}, headers=XRW)


def test_restauration_complete_reprend_la_connexion(admin):
    """Dernier essai du fichier : il règle le fournisseur. Le secret passe du moteur root à la base, jamais au navigateur."""
    c, main, m, d = admin
    r = c.post("/api/v1/klab/backups/klab-x.kbak/restore", json=conf(portee="tout", phrase="phrase-de-test-longue"), headers=XRW)
    assert r.status_code == 200 and r.json()["connexion_reprise"] is True, r.text
    assert CONNEXION["secret"] not in r.text and donnee(d)["secret"] == CONNEXION["secret"]
    assert CONNEXION["secret"] not in c.get("/api/v1/klab/portal").text
    r = c.post("/api/v1/klab/backups/klab-x.kbak/restore", json=conf(portee="tout", phrase="phrase-de-test-longue"), headers=XRW)
    assert r.json()["connexion_reprise"] is False                       # un fournisseur est réglé : il reste


def test_assistant_lit_la_configuration_signee(env):
    """Étapes vérifiées avec le vrai format de la configuration (syslog : texte « hôte[:port] »)."""
    c, main, m, d = env
    assert isinstance(m.conf["syslog"], str) and m.conf["syslog"]
    etapes = {e.id: e for e in main._communes.values()}
    assert etapes["syslog"].verifier() and etapes["heure"].verifier() and etapes["dns"].verifier()
    for i, menu in (("reseau", "Réseau"), ("heure", "Heure et fuseau horaire"), ("dns", "Réseau")):        # la page Système immuable n'y règle rien
        assert etapes[i].route == "" and f"console de la machine : menu « {menu} »" in etapes[i].aide["fr"]
    # « Syslog » et « Mises à jour » mènent à la page Système immuable : ksocle n'y montre que la carte de l'étape, jamais « Éteindre » ni
    # « Effacer » (D23, D32)
    js = (Path(main.ksocle.chemin_web()) / "appliance" / "immuable.js").read_text()
    cartes = dict(re.findall(r"(\w+): '([\w-]+)'", re.search(r"const IM_ETAPES = \{(.*?)\}", js)[1]))
    assert {i for i, e in etapes.items() if e.route == "#/immuable"} == set(cartes) == {"syslog", "maj"}
    assert all(f"'{c}')" in js for c in cartes.values())
