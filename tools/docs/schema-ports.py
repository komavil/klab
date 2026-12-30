#!/usr/bin/env python3
"""Génère la page Ports de klab à partir de tools/docs/ports_data.py : docs/images/ports-*-{fr,en}.svg, docs/ports.md,
docs/ports.en.md, docs/ports.html et le module de l'interface d'administration backend/app/static_admin/ports-data.js
(menu Infrastructure › Ports, affiché par le composant commun ports-view.js de ksocle, servi sous /static/ports-view.js).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE / 'backend'))
import app  # noqa: E402,F401  (place app/_vendor, donc ksocle, dans sys.path)
from ksocle.ports import schema as ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402

if __name__ == '__main__':
    for p in ports_schema.generer(DONNEES, RACINE, ui_js=RACINE / 'backend' / 'app' / 'static_admin' / 'ports-data.js'):
        print(p.relative_to(RACINE))
