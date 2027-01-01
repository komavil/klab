#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Harnais de démonstration local du portail de labs (l'administration 5480 a son harnais : lancer_admin.py).

Démarre, sur 127.0.0.1 seulement :
  - un PostgreSQL 17 jetable (dossier temporaire sous .local/demo/, socket Unix, port libre) ;
  - le portail FastAPI `app.main:app` du dossier backend donné par --racine, en HTTP (port --port) ;
  - un VCD SIMULÉ (remplace `app.vcd.VcdClient` en mémoire : catalogue de labs fictifs, aucun appel réseau).

Données insérées : sessions de labs dans divers états, accès machines (mots de passe factices chiffrés par la
clé de l'appli), file d'attente, historique. Aucune donnée réelle : noms génériques, adresses de documentation
(RFC 5737 : 198.51.100.0/24, 203.0.113.0/24), domaine exemple.test, secrets tirés au hasard à chaque lancement.

Le code de l'appli n'est jamais modifié : tout passe par l'environnement et par des remplacements en mémoire
dans ce processus.

Usage (interpréteur ayant les dépendances du backend, ex. .local/venv) :
  .local/venv/bin/python tools/demo/lancer.py --racine backend [--utilisateur-simple]
        [--scenario complet|vide|vcd-injoignable] [--port 18480]
Une ligne « PRET {json} » est écrite sur la sortie standard quand tout est prêt (adresse, utilisateur, identifiants
des sessions simulées). Ctrl+C (ou SIGTERM) arrête tout et efface le dossier temporaire.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import json
import os
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

DEPOT = Path(__file__).resolve().parents[2]
PG_BIN = Path("/usr/lib/postgresql/17/bin")


# ============================================================================================== outils
def port_libre(prefere: int = 0) -> int:
    """Port TCP libre sur 127.0.0.1 (le port préféré s'il est libre, sinon un port tiré par le système)."""
    for p in ([prefere] if prefere else []) + [0]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p))
            return s.getsockname()[1]
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("aucun port libre")


def poser(nom: str, valeur: str) -> None:
    """Variable d'environnement de klab."""
    os.environ["KLAB_" + nom] = valeur


def factice(n: int = 18) -> str:
    """Mot de passe factice tiré au hasard (jamais un secret réel)."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def png(largeur: int, hauteur: int, pixel) -> bytes:
    """PNG RGB minimal (zlib + struct, sans dépendance) ; pixel(x, y) -> (r, g, b)."""
    lignes = bytearray()
    for y in range(hauteur):
        lignes.append(0)
        for x in range(largeur):
            lignes.extend(pixel(x, y))

    def bloc(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + bloc(b"IHDR", struct.pack(">IIBBBBB", largeur, hauteur, 8, 2, 0, 0, 0))
            + bloc(b"IDAT", zlib.compress(bytes(lignes), 6)) + bloc(b"IEND", b""))


def vignette_bureau() -> bytes:
    """Vignette simulée d'un bureau Windows (dégradé, deux fenêtres, barre des tâches), sans aucun texte."""
    L, H = 760, 428
    fenetres = [(70, 60, 360, 250, (236, 240, 244)), (300, 120, 640, 330, (250, 250, 252))]

    def pixel(x, y):
        if y >= H - 30:
            return (32, 36, 44) if not (8 <= x - 10 < 22 and H - 23 <= y < H - 9) else (0, 120, 212)
        for (x0, y0, x1, y1, c) in reversed(fenetres):
            if x0 <= x < x1 and y0 <= y < y1:
                if y < y0 + 22:
                    return (0, 99, 177)
                if x0 + 16 <= x < x1 - 16 and (y - y0) % 26 in (40, 41) and y < y1 - 20:
                    return (200, 206, 214)
                return c
        t = (x / L + y / H) / 2
        return (int(12 + 20 * t), int(60 + 70 * t), int(120 + 90 * t))
    return png(L, H, pixel)


# ============================================================================================== labs fictifs
def _acces(*lignes):
    return [{"vm_role": r, "vm_name": n, "ip": ip, "access_user": u, "pwd_env": "KLAB_LAB_DEMO_PASSWORD",
             "access_proto": p} for (r, n, ip, u, p) in lignes]


LABS = {
    "catalogue-lab_annuaire-multisite": {
        "title": "Annuaire multi-sites", "category_label": "Annuaire & identité", "icon": "directory",
        "accent": "cyan", "wallpaper": "generic", "categories": ["annuaire"], "brand": "microsoft",
        "short": "Forêt Active Directory sur trois sites routés : contrôleurs de domaine, RODC, DNS, "
                 "réplication inter-sites, GPO et délégation d'OU.",
        "description": "Déploie une forêt Active Directory de démonstration répartie sur trois sites routés : "
                       "contrôleurs de domaine, RODC, DNS et réplication inter-sites. Un rebond Windows donne "
                       "accès aux consoles d'administration.",
        "documentation": "## Objectif\nAdministrer une forêt répartie sur trois sites et valider la réplication.\n"
                         "## Accès\n- Connexion **RDP** au rebond via la vignette du bureau.\n"
                         "- Depuis le rebond, RDP vers `dc-01a`, `dc-01b` et `dc-01c`.\n"
                         "## Exercices\n- Vérifier la réplication (`repadmin /replsummary`).\n"
                         "- Créer une OU et y déléguer un droit.\n- Appliquer une GPO et valider par `gpresult /r`.",
        "chips": ["Active Directory", "Sites & Services", "GPO", "RODC", "DNS"],
        "specs": {"vms": 5, "vcpu": 10, "ram_gb": 28, "storage_gb": 300, "lease_h": 8},
        "access_plan": _acces(("dc1", "dc-01a", "198.51.100.11", "DEMO\\Administrateur", "RDP"),
                              ("rodc", "dc-02a", "198.51.100.12", "DEMO\\Administrateur", "RDP"),
                              ("dc2", "dc-01b", "198.51.100.21", "DEMO\\Administrateur", "RDP"),
                              ("routeur", "rt-01a", "198.51.100.254", "vyos", "SSH")),
    },
    "catalogue-lab_parefeu-ngfw": {
        "title": "Pare-feu nouvelle génération", "category_label": "Pare-feu NGFW", "icon": "shield",
        "accent": "orange", "wallpaper": "generic", "categories": ["reseau", "securite"], "brand": "opnsense",
        "short": "Pare-feu en coupure entre LAN, DMZ et sortie : zones, règles, NAT, VPN IPsec et journaux.",
        "description": "Un pare-feu virtuel protège un LAN et une DMZ : création des zones, des règles de "
                       "filtrage, du NAT et d'un tunnel IPsec vers un site distant simulé.",
        "documentation": "## Objectif\nSécuriser un site avec zones et règles.\n## Exercices\n"
                         "- Publier le serveur web de la DMZ.\n- Monter un VPN IPsec site à site.",
        "chips": ["Zones", "NAT", "IPsec", "Journaux"],
        "specs": {"vms": 4, "vcpu": 8, "ram_gb": 16, "storage_gb": 160, "lease_h": 6},
        "access_plan": _acces(("firewall", "fw-01a", "198.51.100.1", "admin", "HTTPS"),
                              ("web", "web-01a", "198.51.100.80", "root", "SSH")),
    },
    "catalogue-lab_hyperconvergence": {
        "title": "Hyperconvergence 3 nœuds", "category_label": "Virtualisation", "icon": "grid",
        "accent": "violet", "wallpaper": "generic", "categories": ["virtualisation", "stockage"],
        "brand": "proxmox",
        "short": "Cluster hyperconvergé de trois nœuds imbriqués : stockage distribué, migration à chaud, HA.",
        "description": "Trois hyperviseurs imbriqués forment un cluster avec stockage distribué ; on y teste la "
                       "migration à chaud, la haute disponibilité et la perte d'un nœud.",
        "documentation": "## Exercices\n- Migrer une VM à chaud.\n- Éteindre un nœud et observer la reprise.",
        "chips": ["Cluster", "HA", "Stockage distribué", "Migration à chaud"],
        "specs": {"vms": 4, "vcpu": 24, "ram_gb": 96, "storage_gb": 900, "lease_h": 8},
        "access_plan": _acces(("noeud1", "hv-01a", "198.51.100.31", "root", "HTTPS"),
                              ("noeud2", "hv-01b", "198.51.100.32", "root", "HTTPS"),
                              ("noeud3", "hv-01c", "198.51.100.33", "root", "HTTPS")),
    },
    "catalogue-lab_san-iscsi": {
        "title": "Stockage SAN iSCSI", "category_label": "Stockage", "icon": "san", "accent": "green",
        "wallpaper": "generic", "categories": ["stockage"], "brand": "linux",
        "short": "Baie iSCSI logicielle, multipath, LUN partagées et instantanés côté baie.",
        "description": "Une baie logicielle expose des LUN iSCSI à deux serveurs ; configuration du multipath, "
                       "des instantanés et de la réplication.",
        "documentation": "## Exercices\n- Créer une LUN et la présenter.\n- Couper un chemin et vérifier le multipath.",
        "chips": ["iSCSI", "Multipath", "LUN", "Instantanés"],
        "specs": {"vms": 3, "vcpu": 8, "ram_gb": 24, "storage_gb": 500, "lease_h": 6},
        "access_plan": _acces(("baie", "san-01a", "198.51.100.41", "admin", "HTTPS"),
                              ("serveur", "srv-01a", "198.51.100.42", "root", "SSH")),
        "maintenance": True,
    },
    "catalogue-lab_routage-bgp": {
        "title": "Routage dynamique BGP / OSPF", "category_label": "Réseau", "icon": "nodes", "accent": "magenta",
        "wallpaper": "generic", "categories": ["reseau"], "brand": "linux",
        "short": "Six routeurs virtuels : OSPF dans l'aire, BGP entre deux systèmes autonomes, filtrage.",
        "description": "Topologie de six routeurs : OSPF interne, sessions eBGP et iBGP, politiques de filtrage "
                       "et de préférence.",
        "documentation": "## Exercices\n- Monter les voisinages OSPF.\n- Établir eBGP et filtrer un préfixe.",
        "chips": ["OSPF", "BGP", "Route-maps"],
        "specs": {"vms": 7, "vcpu": 7, "ram_gb": 14, "storage_gb": 70, "lease_h": 4},
        "access_plan": _acces(("r1", "rt-01a", "198.51.100.101", "vyos", "SSH"),
                              ("r2", "rt-02a", "198.51.100.102", "vyos", "SSH")),
    },
    "catalogue-lab_sauvegarde": {
        "title": "Sauvegarde et restauration", "category_label": "Protection des données", "icon": "storage",
        "accent": "cyan", "wallpaper": "generic", "categories": ["stockage", "securite"], "brand": "linux",
        "short": "Serveur de sauvegarde, dépôt immuable et restauration de VM, de fichiers et d'applications.",
        "description": "Un serveur de sauvegarde protège trois VM vers un dépôt immuable ; restauration complète, "
                       "de fichiers et test de reprise.",
        "documentation": "## Exercices\n- Sauvegarder une VM.\n- Restaurer un fichier supprimé.",
        "chips": ["Dépôt immuable", "Restauration", "Rétention"],
        "specs": {"vms": 4, "vcpu": 10, "ram_gb": 32, "storage_gb": 800, "lease_h": 8},
        "access_plan": _acces(("serveur", "bkp-01a", "198.51.100.51", "admin", "HTTPS")),
        "groups": ["dl-lab-reserve"],
    },
    "catalogue-lab_supervision": {
        "title": "Supervision et journaux", "category_label": "Exploitation", "icon": "cube", "accent": "green",
        "wallpaper": "generic", "categories": ["exploitation"], "brand": "linux",
        "short": "Supervision des services, collecte syslog centralisée, alertes et tableaux de bord.",
        "description": "Une pile de supervision collecte métriques et journaux de cinq serveurs ; création "
                       "d'alertes et de tableaux de bord.",
        "documentation": "## Exercices\n- Ajouter un hôte à superviser.\n- Créer une alerte sur un service arrêté.",
        "chips": ["Métriques", "Syslog", "Alertes"],
        "specs": {"vms": 6, "vcpu": 8, "ram_gb": 20, "storage_gb": 200, "lease_h": 4},
        "access_plan": _acces(("supervision", "mon-01a", "198.51.100.61", "admin", "HTTPS")),
    },
}
# textes anglais des mêmes labs (--langue en) : captures anglaises sans contenu français
LABS_EN = {
    "catalogue-lab_annuaire-multisite": {
        "title": "Multi-site directory", "category_label": "Directory & identity", "categories": ["directory"],
        "short": "Active Directory forest across three routed sites: domain controllers, RODC, DNS, inter-site "
                 "replication, GPO and OU delegation.",
        "description": "Deploys a demonstration Active Directory forest spread over three routed sites: domain "
                       "controllers, RODC, DNS and inter-site replication. A Windows jump host opens the "
                       "administration consoles.",
        "documentation": "## Goal\nAdminister a forest spread over three sites and check replication.\n"
                         "## Access\n- **RDP** to the jump host from the desktop thumbnail.\n"
                         "- From the jump host, RDP to `dc-01a`, `dc-01b` and `dc-01c`.\n"
                         "## Exercises\n- Check replication (`repadmin /replsummary`).\n"
                         "- Create an OU and delegate a right on it.\n- Apply a GPO and check with `gpresult /r`."},
    "catalogue-lab_parefeu-ngfw": {
        "title": "Next-generation firewall", "category_label": "NGFW firewall", "categories": ["network", "security"],
        "short": "Firewall between LAN, DMZ and exit: zones, rules, NAT, IPsec VPN and logs.",
        "description": "A virtual firewall protects a LAN and a DMZ: zones, filtering rules, NAT and an IPsec "
                       "tunnel to a simulated remote site.",
        "documentation": "## Goal\nSecure a site with zones and rules.\n## Exercises\n"
                         "- Publish the DMZ web server.\n- Build a site-to-site IPsec VPN.",
        "chips": ["Zones", "NAT", "IPsec", "Logs"]},
    "catalogue-lab_hyperconvergence": {
        "title": "3-node hyperconvergence", "category_label": "Virtualization", "categories": ["virtualization", "storage"],
        "short": "Hyperconverged cluster of three nested nodes: distributed storage, live migration, HA.",
        "description": "Three nested hypervisors form a cluster with distributed storage, to try live migration, "
                       "high availability and the loss of a node.",
        "documentation": "## Exercises\n- Migrate a running VM.\n- Power off a node and watch the recovery.",
        "chips": ["Cluster", "HA", "Distributed storage", "Live migration"]},
    "catalogue-lab_san-iscsi": {
        "title": "iSCSI SAN storage", "category_label": "Storage", "categories": ["storage"],
        "short": "Software iSCSI array, multipath, shared LUNs and array snapshots.",
        "description": "A software array presents iSCSI LUNs to two servers; multipath, snapshots and replication.",
        "documentation": "## Exercises\n- Create a LUN and present it.\n- Cut a path and check multipath.",
        "chips": ["iSCSI", "Multipath", "LUN", "Snapshots"]},
    "catalogue-lab_routage-bgp": {
        "title": "BGP / OSPF dynamic routing", "category_label": "Network", "categories": ["network"],
        "short": "Six virtual routers: OSPF inside the area, BGP between two autonomous systems, filtering.",
        "description": "Six-router topology: internal OSPF, eBGP and iBGP sessions, filtering and preference policies.",
        "documentation": "## Exercises\n- Bring up the OSPF adjacencies.\n- Establish eBGP and filter a prefix."},
    "catalogue-lab_sauvegarde": {
        "title": "Backup and restore", "category_label": "Data protection", "categories": ["storage", "security"],
        "short": "Backup server, immutable repository and restore of VMs, files and applications.",
        "description": "A backup server protects three VMs to an immutable repository; full restore, file restore "
                       "and recovery test.",
        "documentation": "## Exercises\n- Back up a VM.\n- Restore a deleted file.",
        "chips": ["Immutable repository", "Restore", "Retention"]},
    "catalogue-lab_supervision": {
        "title": "Monitoring and logs", "category_label": "Operations", "categories": ["operations"],
        "short": "Service monitoring, central syslog collection, alerts and dashboards.",
        "description": "A monitoring stack collects metrics and logs from five servers; alerts and dashboards.",
        "documentation": "## Exercises\n- Add a host to monitor.\n- Create an alert on a stopped service.",
        "chips": ["Metrics", "Syslog", "Alerts"]},
}
# modèle présent dans le VCD simulé mais sans fiche : apparaît en minimal dans le catalogue et l'administration
MODELE_SANS_FICHE = "catalogue-lab_modele-sans-fiche"


def ecrire_labs_yaml(chemin: Path, vide: bool) -> None:
    import yaml
    data = {"defaults": {"rebond": {"vm_role": "rebond", "access_user": "Administrateur",
                                    "pwd_env": "KLAB_REBOND_RDP_PASSWORD", "access_proto": "RDP"}},
            "labs": {} if vide else LABS}
    chemin.write_text("# Labs fictifs du harnais de démonstration (aucune donnée réelle)\n"
                      + yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


# ============================================================================================== VCD simulé
ETAT_VCD = {"injoignable": False, "vide": False, "ip_par_vapp": {}}


def installer_vcd_simule():
    """Remplace app.vcd.VcdClient (avant l'import de app.main) par une classe en mémoire."""
    import app.vcd as vcdmod
    VcdError = vcdmod.VcdError

    class VcdSimule:
        """VCD simulé : aucune connexion réseau, réponses plausibles et immédiates (ou presque)."""

        def __init__(self) -> None:
            pass

        async def aclose(self) -> None:
            pass

        async def list_lab_templates(self) -> list[dict]:
            if ETAT_VCD["injoignable"]:
                raise VcdError("VCD simulé injoignable (scénario de démonstration)")
            if ETAT_VCD["vide"]:
                return []
            return [{"name": n} for n in list(LABS) + [MODELE_SANS_FICHE]]

        async def get_vapp(self, href: str) -> dict:
            return {"href": href, "status": 4, "vms": [], "lease_end": None}

        @staticmethod
        def rebond_ip(vapp: dict, network: str | None = None) -> str | None:
            return ETAT_VCD["ip_par_vapp"].get(vapp.get("href"))

        async def task_status(self, task_href: str) -> dict:
            return {"status": "success"}

        async def _tache(self, *a, **k) -> str:
            await asyncio.sleep(1.2)
            return "https://vcd.exemple.test/api/task/demo"

        create_snapshot = revert_snapshot = remove_snapshots = undeploy = delete = _tache

        async def capture_vapp_to_catalog(self, *a, **k) -> str:
            await asyncio.sleep(1.5)
            return "https://vcd.exemple.test/api/task/demo"

        async def list_vapp_windows_vms(self, vapp_name: str) -> list[dict]:
            return []

    vcdmod.VcdClient = VcdSimule
    return VcdSimule


# ============================================================================================== PostgreSQL jetable
class Postgres:
    def __init__(self, dossier: Path) -> None:
        self.data = dossier / "pg"
        self.sock = dossier / "run"
        self.port = port_libre(0)
        self.log = dossier / "pg.log"
        self.lance = False

    def demarrer(self) -> str:
        self.sock.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(PG_BIN / "initdb"), "-D", str(self.data), "-U", "demo", "--auth=trust",
                        "-E", "UTF8", "--locale=C.UTF-8"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(self.data), "-l", str(self.log), "-w",
                        "-o", f"-k {self.sock} -p {self.port} -c listen_addresses=''", "start"],
                       check=True, stdout=subprocess.DEVNULL)
        self.lance = True
        return f"postgresql://demo@/postgres?host={self.sock}&port={self.port}"

    def arreter(self) -> None:
        if self.lance:
            subprocess.run([str(PG_BIN / "pg_ctl"), "-D", str(self.data), "-m", "fast", "-w", "stop"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.lance = False


async def creer_base(dsn_postgres: str) -> None:
    import asyncpg
    con = await asyncpg.connect(dsn_postgres)
    try:
        await con.execute("CREATE DATABASE labs_demo")
    finally:
        await con.close()


# ============================================================================================== données simulées
async def inserer_donnees(dsn: str, utilisateur: str, admin: bool, thumbs: Path) -> dict:
    """Sessions, accès machines (mots de passe factices chiffrés par la clé de l'appli) et file d'attente."""
    import asyncpg
    from app.security import encrypt_secret
    now = dt.datetime.now(dt.timezone.utc)
    ids: dict[str, str] = {}
    con = await asyncpg.connect(dsn)
    try:
        async def session(cle, upn, est_admin, lab_id, statut, *, debut_min, progres=0, etape="", erreur=None,
                          bail_min=None, detruit_min=None, ip=None):
            vapp = f"lab-{lab_id.split('_', 1)[1][:14]}-{secrets.token_hex(2)}"
            href = f"https://vcd.exemple.test/api/vApp/vapp-{uuid.uuid4()}" if statut in ("ready", "running") else None
            if href and ip:
                ETAT_VCD["ip_par_vapp"][href] = ip
            cree = now - dt.timedelta(minutes=debut_min)
            r = await con.fetchrow(
                """INSERT INTO lab_session (user_upn, user_is_admin, lab_id, lab_title, vapp_name, vapp_href,
                       rebond_ip, rebond_user, status, progress, step, error, lease_end, created_at, ready_at,
                       destroyed_at)
                   VALUES ($1,$2,$3,$4,$5,$6,$7::inet,$8,$9::lab_status,$10,$11,$12,$13,$14,$15,$16) RETURNING id""",
                upn, est_admin, lab_id, LABS[lab_id]["title"], vapp if statut != "queued" else None, href, ip,
                "Administrateur" if ip else None, statut, progres, etape, erreur,
                now + dt.timedelta(minutes=bail_min) if bail_min is not None else None, cree,
                cree + dt.timedelta(minutes=9) if statut in ("ready", "running", "destroyed") else None,
                now - dt.timedelta(minutes=detruit_min) if detruit_min is not None else None)
            ids[cle] = str(r["id"])
            return r["id"]

        async def acces(sid, lab_id, ip_rebond):
            lignes = [("rebond", "rebond-01a", ip_rebond, "Administrateur", "RDP")]
            lignes += [(b["vm_role"], b["vm_name"], b["ip"], b["access_user"], b["access_proto"])
                       for b in LABS[lab_id]["access_plan"]]
            for i, (role, nom, ip, user, proto) in enumerate(lignes):
                await con.execute(
                    """INSERT INTO vm_access (session_id, vm_role, vm_name, ip, access_user, access_pwd_enc,
                           access_proto, sort_order) VALUES ($1,$2,$3,$4::inet,$5,$6,$7,$8)""",
                    sid, role, nom, ip, user, encrypt_secret(factice(14)), proto, i * 10)

        moi = utilisateur
        # --- sessions de l'utilisateur courant
        s = await session("actif", moi, admin, "catalogue-lab_annuaire-multisite", "running", debut_min=95,
                          bail_min=167, ip="203.0.113.21")
        await acces(s, "catalogue-lab_annuaire-multisite", "203.0.113.21")
        (thumbs / f"{s}.img").write_bytes(vignette_bureau())
        if admin:
            # un administrateur peut tenir plusieurs labs : préparation, file d'attente
            await session("preparation", moi, True, "catalogue-lab_hyperconvergence", "deploying", debut_min=6,
                          progres=62, etape="Mise sous tension des machines (3/5)")
            await session("file", moi, True, "catalogue-lab_routage-bgp", "queued", debut_min=2)
        await session("erreur", moi, admin, "catalogue-lab_parefeu-ngfw", "error", debut_min=300,
                      erreur="tâche VCD en échec: délai de déploiement dépassé")
        for i, (lab, jours) in enumerate([("catalogue-lab_routage-bgp", 1), ("catalogue-lab_supervision", 3),
                                          ("catalogue-lab_parefeu-ngfw", 6), ("catalogue-lab_san-iscsi", 9)]):
            await session(f"hist{i}", moi, admin, lab, "destroyed", debut_min=jours * 1440 + 240,
                          detruit_min=jours * 1440, bail_min=-jours * 1440)
        # --- sessions des autres utilisateurs (vue d'administration, quotas, file d'attente)
        autres = [("stagiaire01@exemple.test", "catalogue-lab_parefeu-ngfw", "running", "203.0.113.22", 140),
                  ("stagiaire02@exemple.test", "catalogue-lab_supervision", "ready", "203.0.113.23", 220),
                  ("stagiaire03@exemple.test", "catalogue-lab_routage-bgp", "running", "203.0.113.24", 61),
                  ("stagiaire04@exemple.test", "catalogue-lab_hyperconvergence", "deploying", None, None)]
        for upn, lab, statut, ip, bail in autres:
            sid = await session(upn, upn, False, lab, statut, debut_min=30, bail_min=bail, ip=ip,
                                progres=35 if statut == "deploying" else 0,
                                etape="Instanciation du template VCD" if statut == "deploying" else "")
            if ip:
                await acces(sid, lab, ip)
            if statut == "ready":                    # rebond dont le certificat a changé, et une approbation passée
                await con.execute("UPDATE lab_session SET rebond_cert=$2, rebond_cert_refuse=$3, rebond_cert_refuse_le=now() "
                                  "WHERE id=$1", sid, secrets.token_hex(32), secrets.token_hex(32))
                await con.execute("INSERT INTO rebond_cert_audit (auteur, session_id, user_upn, lab_id, rebond_ip, ancienne, "
                                  "nouvelle) VALUES ($1,$2,$3,$4,$5::inet,$6,$7)", utilisateur, sid, upn, lab, ip,
                                  secrets.token_hex(32), secrets.token_hex(32))
        for k, upn in enumerate(["stagiaire05@exemple.test", "stagiaire06@exemple.test"]):
            await session(upn, upn, False, "catalogue-lab_annuaire-multisite", "queued", debut_min=12 - 5 * k)
    finally:
        await con.close()
    return ids


# ============================================================================================== programme
def main() -> int:
    ap = argparse.ArgumentParser(description="Harnais de démonstration local du portail de labs.")
    ap.add_argument("--racine", required=True, help="dossier backend de l'appli (contient app/ et migrations/)")
    ap.add_argument("--port", type=int, default=18480, help="port HTTP (pris s'il est libre) ; 0 = automatique")
    ap.add_argument("--utilisateur-simple", action="store_true", help="utilisateur connecté non administrateur")
    ap.add_argument("--scenario", choices=["complet", "vide", "vcd-injoignable"], default="complet")
    ap.add_argument("--langue", choices=["fr", "en"], default="fr", help="langue des labs fictifs")
    ap.add_argument("--dossier", default=str(DEPOT / ".local" / "demo"), help="dossier temporaire parent")
    ap.add_argument("--garder", action="store_true", help="ne pas effacer le dossier temporaire à l'arrêt")
    o = ap.parse_args()

    racine = Path(o.racine).resolve()
    if not (racine / "app" / "main.py").is_file():
        ap.error(f"--racine : {racine}/app/main.py introuvable")
    parent = Path(o.dossier).resolve()
    dossier = parent / f"run-{os.getpid()}"
    dossier.mkdir(parents=True, exist_ok=False)
    for d in ("thumbs", "run"):
        (dossier / d).mkdir(parents=True, exist_ok=True)
    os.chmod(dossier, 0o700)

    pg = Postgres(dossier)
    try:
        dsn_pg = pg.demarrer()
        asyncio.run(creer_base(dsn_pg))
        dsn = f"postgresql://demo@/labs_demo?host={pg.sock}&port={pg.port}"
        port = port_libre(o.port)
        admin = not o.utilisateur_simple
        utilisateur = "admin.demo@exemple.test" if admin else "utilisateur.demo@exemple.test"
        if o.langue == "en":
            for cle, textes in LABS_EN.items():
                LABS[cle].update(textes)
        ecrire_labs_yaml(dossier / "labs.yaml", o.scenario == "vide")
        ETAT_VCD["injoignable"] = o.scenario == "vcd-injoignable"
        ETAT_VCD["vide"] = o.scenario == "vide"

        env = {
            "EDITION": "conteneur",
            "DEV_AUTH": "true", "DEV_USER": utilisateur, "DEV_ADMIN": "true" if admin else "false",
            "ADMIN_GROUPS": "labs-admins", "RO_GROUPS": "", "COOKIE_SECURE": "false",
            "PUBLIC_BASE_URL": f"http://127.0.0.1:{port}", "DATABASE_URL": dsn,
            "SECRET_KEY": secrets.token_urlsafe(32), "SECRET_KEY_FILE": str(dossier / "secret.key"),
            "SESSION_SECRET": secrets.token_urlsafe(32), "GUAC_SECRET": secrets.token_hex(16),
            "LABS_YAML": str(dossier / "labs.yaml"), "LABS_OVERRIDES": str(dossier / "labs-overrides.yaml"),
            "THUMB_DIR": str(dossier / "thumbs"), "VCD_URL": "https://vcd.exemple.test", "VCD_ORG": "org-demo",
            "VCD_VDC": "vdc-labs", "VCD_CATALOG": "catalogue-labs", "VCD_USER": "svc-portail",
            "VCD_PASSWORD": factice(), "REBOND_RDP_PASSWORD": factice(), "LAB_GUEST_PASSWORD": factice(),
            "LAB_DEMO_PASSWORD": factice(), "MAX_ACTIVE_LABS": "8", "ONE_LAB_PER_USER": "true",
            "WORKER_POLL_S": "1",
        }
        for k, v in env.items():
            poser(k, v)
        os.environ.pop("KLAB_EMBEDDED_WORKER", None)

        sys.path.insert(0, str(racine))
        installer_vcd_simule()
        import app.main as appmain

        asyncio.run(servir(appmain.app, port, dsn, utilisateur, admin, dossier, o))
    finally:
        pg.arreter()
        if not o.garder:
            shutil.rmtree(dossier, ignore_errors=True)
            with contextlib.suppress(OSError):
                parent.rmdir()          # .local/demo/ retiré s'il est vide
    return 0


async def servir(app, port, dsn, utilisateur, admin, dossier, o) -> None:
    import uvicorn
    s1 = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    s1.capture_signals = contextlib.nullcontext         # arrêt géré ici (signaux ci-dessous)
    loop = asyncio.get_running_loop()

    def arret():
        s1.should_exit = True
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, arret)

    async def pret():
        limite = time.monotonic() + 60
        while not s1.started:
            if s1.should_exit or time.monotonic() > limite:
                print("ECHEC le portail n'a pas démarré (voir les messages ci-dessus)", flush=True)
                arret()
                return
            await asyncio.sleep(0.1)
        ids = {}
        if o.scenario != "vide":
            ids = await inserer_donnees(dsn, utilisateur, admin, dossier / "thumbs")
        info = {"http": f"http://127.0.0.1:{port}", "utilisateur": utilisateur, "admin": admin,
                "scenario": o.scenario, "sessions": ids, "labs": list(LABS), "dossier": str(dossier)}
        print("PRET " + json.dumps(info, ensure_ascii=False), flush=True)

    await asyncio.gather(s1.serve(), pret())


if __name__ == "__main__":
    sys.exit(main())
