# SPDX-License-Identifier: AGPL-3.0-or-later
"""Version et commit de klab (fichiers VERSION et COMMIT à côté du paquet app, écrits à la construction)."""
from __future__ import annotations

from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent


def _lire(nom: str, defaut: str) -> str:
    try:
        return (RACINE / nom).read_text(encoding="utf-8").strip() or defaut
    except OSError:
        return defaut


VERSION = _lire("VERSION", "0.0.1-alpha")
COMMIT = _lire("COMMIT", "")
