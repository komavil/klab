# SPDX-License-Identifier: AGPL-3.0-or-later
"""Variables d'environnement de klab : `KLAB_<NOM>`."""
from __future__ import annotations

import os

PREFIXE = "KLAB_"


def lire(nom: str, defaut: str | None = None, environ=None) -> str | None:
    """Valeur de `KLAB_<nom>`, sinon `defaut`. `nom` peut être donné avec ou sans préfixe."""
    e = os.environ if environ is None else environ
    return e.get(PREFIXE + nom.removeprefix(PREFIXE), defaut)
