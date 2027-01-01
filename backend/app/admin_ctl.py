# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de l'appliance (ksocle, profil « local ») : paramètres partagés par le service (app.admin_main) et commandes de
secours, lancées par le moteur root SOUS le compte klab (klab-ctl reset-admin, bannière de la console) :

    python3 -m app.admin_ctl enroll-code [--new]   code de premier accès tant qu'aucun administrateur local n'existe
    python3 -m app.admin_ctl reset-admin           comptes administrateurs locaux effacés, sessions fermées, nouveau code
    python3 -m app.admin_ctl version

Variables écrites par le moteur root dans /run/klab-env : KLAB_DONNEES (base, secrets et sauvegardes de l'administration) et celles
d'Appli.depuis_env ; KLAB_CONNEXION (réglages de connexion donnés au portail)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from ksocle.admin import Appli
from ksocle.admin.ctl import main as ctl_main
from ksocle.admin.ctl import secours

from .version import VERSION

NOM = "klab"
# Menu d'aide de la barre du haut : klab est un portail interne, sans page publique (ni site produit, ni Prérequis,
# ni manuel, ni KB en ligne). Les quatre entrées par défaut de ksocle (pages kapsule) sont masquées côté serveur ;
# l'interface d'administration ajoute seulement « Prérequis » vers sa page locale Ports (static_admin/app.js,
# SOCLE.aide). Sans entrée, le logo reste un simple lien vers l'accueil.
AIDE = {"site": None, "prerequis": None, "documentation": None, "kb": None}


def appli() -> Appli:
    a = Appli.depuis_env(NOM, VERSION, base=Path(os.environ.get("KLAB_DONNEES", "/data")) / "klab.sqlite")
    a.confirmer_acces = True             # identité redemandée pour ouvrir un accès, changer ou lire une sauvegarde
    a.aide = dict(AIDE)
    a.reglages_scelles = ("portail_acces",)      # groupes du portail : scellés avec les comptes et le fournisseur OIDC
    return a


def main(argv: list[str] | None = None) -> int:
    a = appli()
    if not a.base.is_file():             # service jamais démarré : la base n'est créée que par lui
        return secours(NOM, "", base=a.base.name, donnees=str(a.donnees), argv=argv, version=VERSION)
    os.environ.pop("INVOCATION_ID", None)       # l'échec d'une commande n'est pas une erreur de démarrage du service
    return ctl_main(a, argv)


if __name__ == "__main__":
    sys.exit(main())
