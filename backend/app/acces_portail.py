# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connexion des utilisateurs du portail, réglée dans l'administration (service klab, 5480).

Le fournisseur OIDC (page Accès) est commun à l'administration et au portail. Les groupes sont séparés : ceux de la page Accès
ouvrent l'administration de l'appliance, ceux d'ici (`portail_acces`) ouvrent le portail ; aucun ne donne l'autre. Réglage gardé
dans la base d'administration, scellé avec les comptes : modifié machine éteinte, il est remis.

Le portail (compte klab-portail) les reçoit par KLAB_CONNEXION (connexion.py), écrit ici à chaque changement."""
from __future__ import annotations

import asyncio
import logging
import os
import re

from ksocle.admin import Refus
from ksocle.admin.messages import MESSAGES

from . import connexion

log = logging.getLogger("klab.acces_portail")
CLE = "portail_acces"
DEFAUT = {"groupes_admin": [], "groupes_lecture": [], "prefixe_labs": "dl-"}
GROUPE = re.compile(r"[^\x00-\x1f\x7f,]{1,256}")
PREFIXE = re.compile(r"[A-Za-z0-9._-]{1,64}")
PAS = 5                                  # secondes entre deux comparaisons avec les réglages en service
SECRET = "oidc-client-secret"
MESSAGES.setdefault("portail.groupes", ("Groupes du portail : liste de 50 noms au plus.", "Portal groups: a list of 50 names at most."))
MESSAGES.setdefault("portail.prefixe", ("Préfixe des groupes de labs : 1 à 64 lettres, chiffres, « . », « _ » ou « - ».",
                                        "Lab group prefix: 1 to 64 letters, digits, \".\", \"_\" or \"-\"."))


class AccesPortail:
    def __init__(self, socle):
        self.socle = socle
        self._publie: dict | None = None
        socle.config.section(CLE, self.lire, self.poser, {
            "groupes_admin": {"type": "liste", "element": "texte"}, "groupes_lecture": {"type": "liste", "element": "texte"},
            "prefixe_labs": "texte"})

    def lire(self) -> dict:
        return {**DEFAUT, **(self.socle.stock.reglage(CLE, {}) or {})}

    def poser(self, corps: dict, preuve: dict | None = None) -> dict:
        """Champs absents = inchangés."""
        d = self.lire()
        for k in ("groupes_admin", "groupes_lecture"):
            if k in corps:
                v = corps[k]
                if not isinstance(v, list) or len(v) > 50 or any(not isinstance(g, str) or not GROUPE.fullmatch(g.strip()) for g in v):
                    raise Refus(422, "portail.groupes")
                d[k] = list(dict.fromkeys(g.strip() for g in v))
        if "prefixe_labs" in corps:
            v = corps["prefixe_labs"]
            # préfixe vide refusé : chaque groupe de l'utilisateur ouvrirait des labs
            if not isinstance(v, str) or not PREFIXE.fullmatch(v.strip()):
                raise Refus(422, "portail.prefixe")
            d["prefixe_labs"] = v.strip()
        with self.socle.acces._prouver("portail_acces", preuve):
            self.socle.stock.poser(CLE, d)
        self.publier()
        return d

    def pret(self) -> bool:
        return bool(self.socle.acces.oidc_cfg()["emetteur"])

    # ------------------------------------------------------------------ vers le portail
    def calculer(self) -> dict:
        """Ce que le portail reçoit. Accès pas encore vérifiés, ou différents de la copie que la machine garde : connexion
        fermée."""
        g = self.socle.garde
        if g is not None and not (g.conforme("connexions", "oidc") and g.conforme("reglages", CLE)):
            return connexion.FERMEE
        o, p = self.socle.acces.oidc_cfg(), self.lire()
        return {**{k: o[k] for k in ("emetteur", "client_id", "type_client", "auth_client", "portees", "claim_groupes",
                                     "claim_utilisateur", "ca_pem")},
                "secret": self.socle.acces.lire_secret(SECRET), **p}

    def publier(self) -> None:
        f = connexion.chemin()
        if not f:
            return
        d = self.calculer()
        if d != self._publie or not os.path.exists(f):
            connexion.ecrire(f, d)
            self._publie = d

    async def boucle(self) -> None:
        """Changement fait par la page Accès, un import de configuration ou une restauration : le portail le reçoit aussi."""
        while True:
            try:
                await asyncio.to_thread(self.publier)
            except OSError as e:
                log.error("réglages de connexion non transmis au portail : %s", e)
            await asyncio.sleep(PAS)

    # ------------------------------------------------------------------ sauvegarde .kbak
    def reprendre(self, d: dict) -> bool:
        """Réglages rendus par une restauration : repris seulement si aucun fournisseur n'est réglé ici ; ils ne remplacent
        jamais un accès en service."""
        if not isinstance(d, dict) or not d.get("emetteur") or self.pret():
            return False
        self.socle.acces.poser_oidc({k: d[k] for k in ("emetteur", "client_id", "type_client", "auth_client", "portees",
                                                       "claim_groupes", "claim_utilisateur", "ca_pem", "secret") if d.get(k)})
        self.poser({k: d[k] for k in DEFAUT if d.get(k)})
        return True
