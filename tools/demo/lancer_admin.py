#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Harnais local de l'interface d'administration de l'appliance klab (app.admin_main, port 5480 en production).

Démarre, sur 127.0.0.1 seulement :
  - un moteur root SIMULÉ (serveur socket Unix, JSON ligne {"action","args"} -> {"ok","result"} ou {"ok":false,
    "error"}), qui répond aux actions appelées par admin_main avec des données fictives et garde son état en mémoire ;
  - admin_main (uvicorn, dans ce processus) sur un port libre, en HTTP (les cookies ne sont « secure » qu'en HTTPS).

Données : dossier jetable .local/demo-admin/<pid>/ (KLAB_DONNEES, socket), effacé à l'arrêt. Aucune donnée
réelle : machine « klab-demo-01 », domaine example.org, adresses de documentation 192.0.2.0/24 (RFC 5737), mots
de passe tirés au hasard à chaque lancement. Une confirmation est acceptée si le nom de la machine et le mot de passe
de l'appliance sont ceux du harnais.

Modes :
  --mode compte   (défaut) compte administrateur posé (KLAB_ADMIN_PASSWORD_FILE) ; --totp : double authentification
                  exigée, à enrôler à la première connexion (QR code)
  --mode premier  premier démarrage : pas de compte, code de premier accès (assistant de configuration)

Usage : .local/venv/bin/python tools/demo/lancer_admin.py [--mode compte|premier] [--totp] [--port 0]
Une ligne « PRET {json} » (adresse, compte, mots de passe, nom de la machine, code de premier accès) est écrite quand
tout est prêt. Ctrl+C ou SIGTERM arrête tout et efface le dossier.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import socketserver
import string
import sys
import threading
import time
from pathlib import Path

DEPOT = Path(__file__).resolve().parents[2]
BACKEND = DEPOT / "backend"
HOTE = "klab-demo-01"
DOMAINE = "example.org"


def port_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def factice(n: int = 20) -> str:
    alpha = string.ascii_letters + string.digits
    return "".join(secrets.choice(alpha) for _ in range(n))


# ============================================================================================== données simulées
def controles(ok: bool = True) -> list[dict]:
    return [
        {"controle": "Image en service (dm-verity)", "ok": True, "detail": "empreinte racine conforme"},
        {"controle": "Noyau et initramfs (UKI)", "ok": True, "detail": "SHA-256 conforme à l'image signée"},
        {"controle": "configuration signée", "ok": True, "detail": "signature valide, version en service"},
        {"controle": "montage des données", "ok": True, "detail": "options rw,nosuid,nodev,noexec"},
        {"controle": "disque de données lié", "ok": True, "detail": "identifiant du disque attendu"},
        {"controle": "Fichiers exécutables hors image", "ok": ok, "detail": "aucun" if ok else "1 fichier inattendu"},
    ]


SOCLE = "0.0.3"                         # image du socle de la démonstration


def config_portail() -> dict:
    return {
        "identite": {"hostname": HOTE, "domaine": DOMAINE, "ntp": ["ntp1.example.org", "ntp2.example.org"], "fuseau": "Europe/Paris",
                     "dns": ["192.0.2.53", "192.0.2.54"],
                     "interfaces": [{"nom": "eth0", "mode": "statique", "adresse": "192.0.2.10/24", "passerelle": "192.0.2.254"}]},
        "syslog": "syslog.example.org:514", "langue": "fr",
        "portail": {"url_publique": "https://labs.example.org"},
        "vcd": {"url": "https://vcd.example.org", "api_version": "39.1", "user": "svc-portail", "org_login": "system",
                "org": "org-demo", "vdc": "vdc-labs", "catalog": "catalogue-labs", "catalog_exclude": ["modele-"],
                "rebond_network": "net-labs-externe", "empreinte": "", "ca_pem": ""},
        "vcenter": {"host": "vcenter.example.org", "user": "svc-portail@vsphere.local", "empreinte": "", "ca_pem": ""},
        "rebond": {"rdp_user": "Administrateur", "rdp_port": 3389},
        "quotas": {"max_active_labs": 8, "one_lab_per_user": True, "thumb_interval_s": 10, "session_ttl": 129600},
    }


class MoteurSimule:
    """Réponses du moteur root (ksocle.appliance et klab_socle) ; état en mémoire, confirmations vérifiées."""

    def __init__(self, mdp: str, var: Path, version: str) -> None:
        self.mdp, self.var, self.verrou = mdp, var, threading.Lock()
        t = int(time.time())
        self.cfg = config_portail()
        self.secrets = {"VCD_PASSWORD": True, "VCENTER_PASSWORD": True,
                        "REBOND_RDP_PASSWORD": True, "REBOND_DOMAIN_PASSWORD": False, "LAB_GUEST_PASSWORD": True,
                        "LAB_DEMO_PASSWORD": False}
        self.st = {
            "version": version, "config_n": 7, "phrase": True, "confirmation_ts": t - 30 * 86400,
            "integrite": {"ts": t - 1500, "ok": True, "planifie": True, "duree_s": 42.7, "controles": controles()},
            "acces": {"ouvert": False, "ssh": False, "root_defini": False, "cles": []},
            "alertes": {"disque-donnees-75": {"ts": t - 7200, "niveau": "warning",
                                              "titre": "Disque de données occupé à 76 %",
                                              "titre_en": "Data disk 76 % full",
                                              "message": "Nettoyer les anciennes sauvegardes ou agrandir le disque.",
                                              "message_en": "Clean the old backups or enlarge the disk."}},
            "reglages": {"integrite": {"actif": True, "intervalle_min": 60, "redemarrage_auto": False},
                         "nettoyage": {"actif": True, "jour": "Sun", "heure": "03:30"},
                         "console": {"active": True}},
            "maj": {"debut": t - 9 * 86400, "etat": "inactive", "resultat": "success", "par": "klab-admin",
                    "source": "envoi", "couche": "appli",
                    "journal": "Vérification de la signature du manifeste : bonne signature\n"
                    "Contrôle des empreintes : 2 fichiers conformes\nÉcriture de l'image dans l'emplacement libre "
                    "/dev/sda8\nEssai au prochain démarrage\nTerminé."},
        }
        # motifs vus par une interface en français ; le moteur les traduit pour une interface en anglais
        motifs = ["installation de l'appliance", "modifiée depuis l'interface d'administration",
                  "modifiée depuis l'interface d'administration", "modifiée depuis l'interface d'administration",
                  "modifiée depuis l'interface d'administration", "modifiée depuis l'interface d'administration",
                  "modifiée depuis l'interface d'administration"]
        base = t - 20 * 86400
        self.versions = [{"n": i, "ts": base + i * 2 * 86400 + 3600 * i, "auteur": "klab-admin" if i > 1 else "root",
                          "motif": m, "version_app": "0.0.1-alpha", "octets": 3800 + 120 * i, "valide": True,
                          "courante": i == 7, "sha256": secrets.token_hex(32)} for i, m in enumerate(motifs, 1)]

    def etat(self) -> dict:
        st, t = self.st, int(time.time())
        v, sv = st["version"], SOCLE
        return {
            "actif": True, "image": "socle", "version": sv, "media": "disque", "secours": False, "essai": False,
            "maj_en_cours": st["maj"]["etat"] == "active", "operations": [], "dernier_echec_verification": None,
            "roothash": "9f4c2a7d61e0b8c35a9d2e7f04b1c6a8d3e5f7091b2c4d6e8fa0b1c2d3e4f5a6",
            "verification_demarrage_s": 6.4, "disque": "sda",
            "ram": {"utilise": 3_489_660_928, "taille": 8_589_934_592},
            "emplacements": [
                {"partition": "/dev/sda2", "en_service": True, "version": sv, "vide": False,
                 "taille": 2_147_483_648},
                {"partition": "/dev/sda3", "en_service": False, "version": None, "vide": True, "taille": 2_147_483_648},
            ],
            "deux_images": {
                "images": [
                    {"couche": "socle", "nom": "socle", "version": sv, "noyau": "6.12.122+deb13-amd64", "essai": False,
                     "roothash": "9f4c2a7d61e0b8c35a1f7e92d04b6c8815de37fa920c4b7e6d1a5f8c3e2b9074", "verification_s": 6.4,
                     "autre_version": None},
                    {"couche": "appli", "nom": "klab", "version": v, "ksocle": "0.6.0", "verification_s": 1.8,
                     "roothash": "3c7e19a2d05b8f3641c9d2e7a0b4f6581d3c5e7f9a1b2c4d6e8f0a1b3c5d7e9f", "essai": None,
                     "autre_version": "0.0.2-alpha", "refus": None, "refus_demarrage": None, "socle_min": sv,
                     "socle_max": "0.0.999", "noyaux": [],
                     "emplacements": [
                         {"partition": "/dev/sda6", "en_service": True, "version": v, "vide": False,
                          "taille": 1_610_612_736},
                         {"partition": "/dev/sda8", "en_service": False, "version": "0.0.2-alpha", "vide": False,
                          "taille": 1_610_612_736}]}],
                "socle_seul": False, "paire": f"{sv}:{v}", "support": "courante", "en_attente": [],
                "compatibilite": {"ok": True, "detail": "conforme"}},
            "entrees": [
                {"fichier": f"socle_{sv}.efi", "version": sv, "etat": "saine", "demarree": True, "secours": False,
                 "essais_restants": None},
            ],
            "donnees": {"partition": "/dev/sdb1", "taille": 107_374_182_400, "libre": 25_769_803_776,
                        "montee": True, "fsck": 0, "lie": "5f0c3a9e-7b12-4d6e-9a41-2c8e6d1f0b37", "jeton": True,
                        "refuse": None, "candidats": 1},
            "conf": {"partition": "/dev/sda4", "taille": 268_435_456, "libre": 251_658_240},
            "config": {"n": st["config_n"], "refusees": [], "retour_arriere": False, "cle_absente": False,
                       "indisponible": False, "echec_enregistrement": None},
            "integrite": st["integrite"],
            "maintenance": {}, "propres": [],
            "alertes": st["alertes"], "reglages": st["reglages"], "hostname": self.cfg["identite"]["hostname"],
            "confirmation": {"defini": True, "ts": st["confirmation_ts"]},
        }

    def _confirmer(self, c) -> None:
        if not isinstance(c, dict):
            raise ValueError("confirmation requise")
        if str(c.get("machine") or "").lower() != self.cfg["identite"]["hostname"]:
            raise ValueError("confirmation refusée : nom de la machine incorrect")
        if c.get("secret") != self.mdp:
            raise ValueError("confirmation refusée : mot de passe de l'appliance incorrect")

    def _kbak(self, nom: str, octets: int = 6 * 1024 * 1024) -> Path:
        p = self.var / nom
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(secrets.token_bytes(octets))
        return p

    def traiter(self, action: str, a: dict):
        with self.verrou:
            return self._traiter(action, a)

    def _suivi(self, t):
        """Mise en service simulée : une étape toutes les 2 s, réussie après 10 s."""
        b = self.st.get("bascule")
        if not b:
            return None
        noms = ["demandée", "vérification", "préparation", "arrêt des services", "démarrage des services"]
        age = t - b["debut"]
        s = {**b, "resultat": "en_cours", "etapes": [{"nom": n, "ts": b["debut"] + 2 * i} for i, n in enumerate(noms) if age >= 2 * i]}
        if age >= 10:
            s.update(resultat="reussie", fin=b["debut"] + 10, coupure_s=4.2)
            if self.st.get("attente"):
                self.st["attente"] = None
                self.st.setdefault("historique", []).append(s)
        return s

    def _traiter(self, action: str, a: dict):
        st, t = self.st, int(time.time())
        conf = a.get("confirmation")
        if action == "etat":
            return self.etat()
        if action == "alertes":
            return st["alertes"]
        if action == "alerte_lever":
            st["alertes"].pop(a.get("code"), None)
            return {"alertes": st["alertes"]}
        if action == "config_courante":
            return {"n": st["config_n"], "etat": "valable", "config": dict(
                json.loads(json.dumps(self.cfg)), secrets={k: {"defini": v} for k, v in self.secrets.items()},
                labs={"signes": 6, "empreinte": secrets.token_hex(8)})}
        if action == "config_ecrire":
            self._confirmer(conf)
            modif = a.get("modif") or {}
            for k, v in modif.items():
                if k in self.cfg and isinstance(v, dict):
                    self.cfg[k].update(v)
            for k, v in (modif.get("secrets") or {}).items():
                self.secrets[k] = v is not None
            st["config_n"] += 1
            self.versions.append({"n": st["config_n"], "ts": t, "auteur": a.get("auteur") or "klab-admin",
                                  "motif": "modifiée depuis l'interface d'administration", "version_app": "0.0.1-alpha",
                                  "octets": 4800, "valide": True, "courante": True, "sha256": secrets.token_hex(32)})
            for v in self.versions[:-1]:
                v["courante"] = False
            return {"n": st["config_n"], "redemarres": ["klab-portail"]}
        if action == "config_liste":
            return self.versions
        if action == "config_lire":
            n = int(a.get("n") or 0)
            diff = [] if n == st["config_n"] else [
                {"cle": "quotas.max_active_labs", "actuel": self.cfg["quotas"]["max_active_labs"], "version": 6},
                {"cle": "identite.ntp", "actuel": self.cfg["identite"]["ntp"], "version": ["ntp1.example.org"]}]
            texte = {"identite": {"hostname": HOTE, "domaine": DOMAINE, "ntp": ["ntp1.example.org"]},
                     "quotas": {"max_active_labs": 6}}
            return {"n": n, "config": texte, "diff": diff, "lisible": True}
        if action == "config_retour":
            self._confirmer(conf)
            st["config_n"] += 1
            return {"n": st["config_n"]}
        if action == "reglages_lire":
            return st["reglages"]
        if action == "reglages_ecrire":
            r = a.get("reglages") or {}
            faible = (not r.get("integrite", {}).get("actif", True)
                      or r.get("integrite", {}).get("intervalle_min", 60) > st["reglages"]["integrite"]["intervalle_min"])
            if faible and not conf:
                raise ValueError("réglage qui affaiblit un contrôle : confirmation requise")
            if conf:
                self._confirmer(conf)
            if set(r) == {"voies"}:
                st["voies"].update(r["voies"])
                return {"reglages": {"voies": st["voies"]}}
            st["reglages"] = r
            return {"ok": True}
        if action == "confirmation_changer":
            self._confirmer(conf)
            nouveau = a.get("nouveau") or a.get("secret")
            if isinstance(nouveau, str) and nouveau:
                self.mdp = nouveau
            st["confirmation_ts"] = t
            return {"ok": True}
        if action == "maj_statut":
            return st["maj"]
        if action == "maj_verifier":
            return {"courante": f"{SOCLE}:{st['version']}", "en_attente": [], "cible": "0.0.4:0.0.2-alpha",
                    "etapes": [{"couche": "socle", "nom": "socle", "de": SOCLE, "vers": "0.0.4"},
                               {"couche": "appli", "nom": "klab", "de": st["version"], "vers": "0.0.2-alpha"}],
                    "publication": {"date": time.strftime("%Y-%m-%d"), "jours": 0, "etat": "recente",
                                    "avertissement": None}, "support": "courante", "erreur": None, "code": 0}
        if action == "maj_lancer":
            self._confirmer(conf)
            st["attente"] = {"couche": "appli", "nom": "klab", "de": st["version"], "version": "0.0.2-alpha", "paire": f"{SOCLE}:0.0.2-alpha"}
            st["maj"] = {"debut": t, "etat": "inactive", "resultat": "success", "par": a.get("auteur") or "klab-admin",
                         "source": a.get("source") or "envoi", "couche": a.get("couche"), "journal": st["maj"]["journal"]}
            return {"ok": True}
        if action == "certificat_lire":
            return {"sujet": "CN=klab-demo-01", "emetteur": "CN=klab-demo-01", "autosigne": True, "fin": "2029-03-09 08:00:00",
                    "noms": ["klab-demo-01", "192.0.2.20"], "sha256": ":".join(["1A", "C9", "5E", "07"] * 8)}
        if action == "voie_etat":
            return {"attente": st.get("attente"), "permises": ["services", "soft-reboot", "kexec", "complet"], "bloques": [],
                    "occupe": [], "pause": False, "reglages": st.setdefault("voies", {"services": True, "soft_reboot": True, "kexec": True}),
                    "a_prouver": None, "kexec_materiel": None, "suivi": self._suivi(t), "historique": st.get("historique", [])}
        if action == "voie_decision":
            v = a.get("voie") or "services"
            return {"voie": v, "raison": "seuls des fichiers de l'appli changent" if v == "services" else "demandé", "ecartees": []}
        if action == "maj_activer":
            self._confirmer(conf)
            st["bascule"] = {"id": secrets.token_hex(4), "voie": a.get("voie") or "services", "cible": st["attente"], "debut": t}
            return self._suivi(t)
        if action == "redemarrage_complet":
            self._confirmer(conf)
            return {"resultat": "redémarrage"}
        if action == "disques":
            return [{"path": "/dev/sdc", "size": 21_474_836_480, "model": "Disque virtuel"}]
        if action == "integrite":
            st["integrite"] = {"ts": t, "ok": True, "planifie": False, "duree_s": 38.2, "controles": controles()}
            return st["integrite"]
        if action == "attester":
            rh = self.etat()["roothash"]
            uki = "4b1e9c0d7a2f6e3b8c5d1a9f0e7b2c4d6a8e0f1b3c5d7e9fa1b2c3d4e5f60718"
            return {"ok": True, "version": SOCLE, "source": f"https://miroir.example.org/klab/v{st['version']}",
                    "roothash": rh, "roothash_publiee": rh, "uki_sha256": uki, "uki_sha256_publiee": uki,
                    "controles": controles()[:3]}
        if action == "acces_systeme_lire":
            return st["acces"]
        if action == "distantes_lister":
            return []
        if action in ("basculer", "nettoyage"):
            self._confirmer(conf)
            return {"resultat": "redemarrage"}
        if action == "reinstaller":
            self._confirmer(conf)
            return {"disque": a.get("disk") or a.get("disque"), "version": SOCLE}
        if action == "sauvegarde_phrase_definir":
            self._confirmer(conf)
            st["phrase"] = True
            return {"ok": True}
        if action == "sauvegarde_creer":
            self._confirmer(conf)
            nom = f"klab-{HOTE}-{time.strftime('%Y%m%d-%H%M%S')}-v{st['version']}.kbak"
            p = self._kbak(nom)
            return {"nom": nom, "taille": p.stat().st_size}
        if action == "sauvegarde_planifiee":
            nom = f"klab-{HOTE}-{time.strftime('%Y%m%d-%H%M%S')}-v{st['version']}.kbak"
            p = self._kbak(nom)
            return {"nom": nom, "taille": p.stat().st_size, "entete": {"sha256": secrets.token_hex(32)}}
        if action == "sauvegarde_supprimer":
            self._confirmer(conf)
            (self.var / str(a.get("nom"))).unlink(missing_ok=True)
            return {"ok": True}
        if action == "sauvegarde_apercu":
            if not a.get("phrase"):
                raise ValueError("phrase de chiffrement incorrecte")
            return {"app": "klab", "version": st["version"],
                    "created": t - 3 * 86400, "host": HOTE,
                    "contenu": {"base_octets": 18_874_368, "labs_overrides": 2, "config": True, "connexion": True, "secrets": []}}
        if action == "sauvegarde_restaurer":
            self._confirmer(conf)
            nom = f"klab-{HOTE}-{time.strftime('%Y%m%d-%H%M%S')}-v{st['version']}.kbak"
            self._kbak(nom)
            return {"restaure": True, "sauvegarde_prealable": nom, "connexion": {}}
        raise ValueError(f"action inconnue du moteur simulé : {action}")


def demarrer_moteur(chemin: Path, moteur: MoteurSimule) -> socketserver.BaseServer:
    class Gestion(socketserver.StreamRequestHandler):
        def handle(self):
            ligne = self.rfile.readline(64 << 20)
            try:
                q = json.loads(ligne)
                r = {"ok": True, "result": moteur.traiter(str(q.get("action")), q.get("args") or {})}
            except Exception as e:  # noqa: BLE001 - toute erreur part au client comme un refus du moteur
                r = {"ok": False, "error": str(e)}
            self.wfile.write(json.dumps(r, ensure_ascii=False).encode() + b"\n")

    class Serveur(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    srv = Serveur(str(chemin), Gestion)
    os.chmod(chemin, 0o600)
    threading.Thread(target=srv.serve_forever, name="moteur-simule", daemon=True).start()
    return srv


def sauvegardes_initiales(var: Path, version: str) -> None:
    d = var
    d.mkdir(parents=True, exist_ok=True)
    t = time.time()
    for i, (nom, taille) in enumerate([(f"klab-{HOTE}-20261227-023000-v{version}.kbak", 6_291_456),
                                       (f"klab-{HOTE}-20261226-023000-v{version}.kbak", 6_029_312),
                                       (f"klab-{HOTE}-20261225-023000-v{version}.kbak", 4_718_592)]):
        p = d / nom
        p.write_bytes(secrets.token_bytes(taille))
        os.utime(p, (t - 86400 * (i + 1), t - 86400 * (i + 1)))


def sbom(dossier: Path) -> Path:
    """SBOM de démonstration produit par appliance/sbom.py (copie figée de ksocle seulement)."""
    vides = dossier / "vide.txt"
    vides.write_text("")
    sortie = dossier / "sbom.cdx.json"
    import subprocess
    subprocess.run([sys.executable, str(DEPOT / "appliance" / "sbom.py"), "--version", "0.0.1-alpha", "--wheels", str(vides),
                    "--npm", str(vides), "--ksocle", str(BACKEND / "app" / "_vendor" / "KSOCLE"), "--sortie",
                    str(sortie)], check=True, capture_output=True)
    return sortie


# ============================================================================================== lancement
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["compte", "premier"], default="compte")
    ap.add_argument("--totp", action="store_true", help="double authentification exigée (enrôlement par QR code)")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--langue", default="fr")
    o = ap.parse_args()

    racine = DEPOT / ".local" / "demo-admin" / str(os.getpid())
    if racine.exists():
        shutil.rmtree(racine)
    (racine / "admin").mkdir(parents=True)
    var = racine / "admin" / "sauvegardes"
    var.mkdir()
    sock = racine / "socle.sock"
    mdp_compte, mdp_appliance = factice(18), factice(16)
    env = {"KLAB_DONNEES": str(racine / "admin"), "KLAB_CONNEXION": str(racine / "connexion.json"), "KLAB_SOCLE_SOCK": str(sock),
           "KLAB_ADMIN_USER": "klab-admin", "KLAB_ADMIN_TOTP": "true" if o.totp else "false", "KLAB_LANGUE": o.langue,
           "KLAB_DEPOT_MAJ": "", "KLAB_VEX": str(DEPOT / "appliance" / "vex.cdx.json")}
    if o.mode == "compte":
        f = racine / "admin-password"
        f.write_text(mdp_compte)
        os.chmod(f, 0o600)
        env["KLAB_ADMIN_PASSWORD_FILE"] = str(f)
    else:
        env["KLAB_ADMIN_PASSWORD_FILE"] = ""
    try:
        env["KLAB_SBOM"] = str(sbom(racine))
    except Exception as e:  # noqa: BLE001 - la page Sécurité dira « SBOM absent »
        print(f"SBOM de démonstration non produit : {e}", file=sys.stderr)
    os.environ.update(env)
    sys.path.insert(0, str(BACKEND))

    from app.version import VERSION                        # noqa: E402
    sauvegardes_initiales(var, VERSION)
    moteur = MoteurSimule(mdp_appliance, var, VERSION)
    srv = demarrer_moteur(sock, moteur)

    import uvicorn                                        # noqa: E402
    from app.admin_main import app, portail, socle                  # noqa: E402
    if o.mode == "compte":
        socle.acces.poser_oidc({"emetteur": "https://sso.example.org/realms/labs", "client_id": "portail-labs"})
        portail.poser({"groupes_admin": ["labs-admins"], "groupes_lecture": ["labs-lecteurs"], "prefixe_labs": "lab-"})
    code = ""
    if o.mode == "premier":
        try:
            code = socle.acces.code_enrolement()
        except Exception as e:  # noqa: BLE001
            code = f"? ({e})"
    port = o.port or port_libre()

    def arreter(*_):
        srv.shutdown()
        shutil.rmtree(racine, ignore_errors=True)
        os._exit(0)

    signal.signal(signal.SIGTERM, arreter)
    signal.signal(signal.SIGINT, arreter)
    serveur = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))

    def annoncer():
        for _ in range(200):
            if serveur.started:
                print("PRET " + json.dumps({"url": f"http://127.0.0.1:{port}/", "utilisateur": "klab-admin",
                                            "mot_de_passe": mdp_compte if o.mode == "compte" else None,
                                            "mot_de_passe_appliance": mdp_appliance, "machine": HOTE,
                                            "code_enrolement": code or None, "dossier": str(racine)}), flush=True)
                return
            time.sleep(0.05)

    threading.Thread(target=annoncer, daemon=True).start()
    try:
        serveur.run()
    finally:
        arreter()
    return 0


if __name__ == "__main__":
    sys.exit(main())
