# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page montrée au navigateur quand la connexion ne peut pas commencer (fournisseur OIDC non réglé ou injoignable)."""
from __future__ import annotations

import html
import re

from . import textes

HOTE = re.compile(r"[A-Za-z0-9.-]{1,253}|[0-9A-Fa-f:]{2,45}")
TEXTES = {
    "fr": {"t_regler": "Portail pas encore réglé", "t_panne": "Connexion indisponible",
           "regler": "La connexion des utilisateurs n'est pas encore réglée. Un administrateur doit le faire avant la première utilisation.",
           "panne": "Le fournisseur de connexion ne répond pas comme prévu. Réessayer dans un instant ; si cela dure, prévenir un administrateur.",
           "conteneur": "Réglages du fournisseur OIDC : variables KLAB_OIDC_… du conteneur (voir la documentation).",
           "admin": "Ouvrir l'administration", "retour": "Réessayer"},
    "en": {"t_regler": "Portal not set up yet", "t_panne": "Sign-in unavailable",
           "regler": "User sign-in is not set up yet. An administrator must do it before first use.",
           "panne": "The sign-in provider did not answer as expected. Try again in a moment; if it lasts, tell an administrator.",
           "conteneur": "OIDC provider settings: KLAB_OIDC_… container variables (see the documentation).",
           "admin": "Open administration", "retour": "Try again"},
}


def page(detail: str, a_regler: bool, appliance: bool, hote: str | None) -> str:
    """`a_regler` : aucun fournisseur réglé ; `hote` : nom par lequel le navigateur a joint le portail (en-tête Host, contrôlé ici)."""
    lg = "en" if textes.LANGUE.get() == "en" else "fr"
    t = {k: html.escape(v) for k, v in TEXTES[lg].items()}
    boutons = f'<a class="btn" href="/">{t["retour"]}</a>'
    corps = f'<p>{t["regler" if a_regler else "panne"]}</p>'
    if not a_regler:
        corps += f'<p><code>{html.escape(textes.selon_requete(detail))}</code></p>'
    elif not appliance:
        corps += f'<p>{t["conteneur"]}</p>'
    elif hote and HOTE.fullmatch(hote):
        h = f"[{hote}]" if ":" in hote else hote
        boutons = f'<a class="btn btn-primary" href="https://{h}:5480/#/access">{t["admin"]}</a> ' + boutons
    titre = t["t_regler" if a_regler else "t_panne"]
    return f"""<!doctype html>
<html lang="{lg}" data-appli="klab">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{titre} · klab</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<script src="/socle/prefs.js"></script>
<link rel="stylesheet" href="/charte/charte.css">
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<main class="main connexion-page">
<img src="/logo.svg" alt="klab" width="64" height="64">
<h1>{titre}</h1>
{corps}
<p>{boutons}</p>
</main>
</body>
</html>
"""
