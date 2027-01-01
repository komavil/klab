# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat RDP du rebond d'un lab : relevé sans aucun identifiant, retenu au premier contact après le déploiement, comparé à
chaque ouverture du bureau. guacd reçoit l'empreinte retenue (`cert-fingerprints`) et la compare lui-même à la poignée de main,
avant d'envoyer le mot de passe : le contrôle fait ici sert au message et à l'approbation, pas de preuve à guacd."""
from __future__ import annotations

import asyncio
import hashlib
import re
import ssl
import struct

from . import certificats

DELAI = 8                                     # secondes, négociation et poignée de main comprises
HEX64 = re.compile(r"[0-9a-f]{64}")
SSL, NLA = 1, 2                               # PROTOCOL_SSL, PROTOCOL_HYBRID ([MS-RDPBCGR] 2.2.1.1.1)
# TPKT, X.224 Connection Request, RDP_NEG_REQ : TLS ou NLA demandés, jamais le chiffrement RDP d'origine (sans certificat)
DEMANDE = struct.pack(">BBH", 3, 0, 19) + struct.pack(">BBHHB", 14, 0xE0, 0, 0, 0) + struct.pack("<BBHI", 1, 0, 8, SSL | NLA)


class RebondInjoignable(Exception):
    """Aucune réponse RDP exploitable."""


class RebondSansTls(Exception):
    """Le rebond ne propose ni TLS ni NLA : son identité ne peut pas être vérifiée."""


def pour_guacd(empreinte: str) -> str:
    """Format de FreeRDP 2.11 (`/cert:fingerprint:`) : « sha256:aa:bb:… »."""
    if not HEX64.fullmatch(empreinte or ""):
        raise ValueError("empreinte SHA-256 attendue (64 chiffres hexadécimaux)")
    return "sha256:" + ":".join(empreinte[i:i + 2] for i in range(0, 64, 2))


def _contexte() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE           # lecture seule du certificat, la connexion ne sert à rien d'autre
    return ctx


async def _relever(ip: str, port: int) -> tuple[str, str]:
    lecteur, ecrivain = await asyncio.open_connection(ip, port)
    try:
        ecrivain.write(DEMANDE)
        await ecrivain.drain()
        version, _, longueur = struct.unpack(">BBH", await lecteur.readexactly(4))
        if version != 3 or not 11 <= longueur <= 512:
            raise RuntimeError("réponse RDP illisible")
        r = await lecteur.readexactly(longueur - 4)
        if r[1] & 0xF0 != 0xD0:
            raise RuntimeError("réponse RDP illisible")
        # RDP_NEG_RSP (type 2) ; absent, refus (type 3) ou protocole 0 : chiffrement RDP d'origine seulement
        protocole = struct.unpack("<I", r[11:15])[0] if len(r) >= 15 and r[7] == 2 else 0
        if protocole not in (SSL, NLA):
            raise RebondSansTls
        await ecrivain.start_tls(_contexte())
        der = ecrivain.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if not der:
            raise RuntimeError("aucun certificat")
        return hashlib.sha256(der).hexdigest(), "nla" if protocole == NLA else "tls"
    finally:
        ecrivain.transport.abort()


async def relever(ip: str, port: int) -> tuple[str, str]:
    """(empreinte SHA-256 du certificat, sécurité RDP choisie par le rebond : « nla » ou « tls »)."""
    try:
        return await asyncio.wait_for(_relever(ip, port), DELAI)
    except (OSError, EOFError, RuntimeError) as e:
        raise RebondInjoignable(str(e) or type(e).__name__) from None


async def retenir(con, sid, vue: str) -> str:
    """Empreinte du lab : celle déjà retenue, sinon `vue` (premier contact). Une empreinte différente est gardée à part pour
    l'administrateur ; elle ne remplace jamais seule celle retenue."""
    await con.execute("UPDATE lab_session SET rebond_cert=$2, updated_at=now() WHERE id=$1 AND rebond_cert IS NULL", sid, vue)
    connue = await con.fetchval("SELECT rebond_cert FROM lab_session WHERE id=$1", sid)
    if connue == vue:
        await con.execute("UPDATE lab_session SET rebond_cert_refuse=NULL, rebond_cert_refuse_le=NULL "
                          "WHERE id=$1 AND rebond_cert_refuse IS NOT NULL", sid)
    else:
        await con.execute("UPDATE lab_session SET rebond_cert_refuse=$2, rebond_cert_refuse_le=now() WHERE id=$1", sid, vue)
    return connue or ""


async def approuver(con, sid, empreinte: str, auteur: str) -> bool:
    """Remplace l'empreinte retenue par celle refusée et l'inscrit à l'audit, ensemble ou pas du tout. False si `empreinte` n'est
    plus celle que le rebond a présentée en dernier."""
    async with con.transaction():
        r = await con.fetchrow("SELECT user_upn, lab_id, rebond_ip, rebond_cert, rebond_cert_refuse FROM lab_session "
                               "WHERE id=$1 AND status IN ('ready', 'running') FOR UPDATE", sid)
        if not r or not empreinte or r["rebond_cert_refuse"] != empreinte:
            return False
        await con.execute("UPDATE lab_session SET rebond_cert=$2, rebond_cert_refuse=NULL, rebond_cert_refuse_le=NULL, "
                          "updated_at=now() WHERE id=$1", sid, empreinte)
        await con.execute("INSERT INTO rebond_cert_audit (auteur, session_id, user_upn, lab_id, rebond_ip, ancienne, nouvelle) "
                          "VALUES ($1,$2,$3,$4,$5,$6,$7)", auteur, sid, r["user_upn"], r["lab_id"], r["rebond_ip"],
                          r["rebond_cert"], empreinte)
    print(f"[klab] certificat RDP approuvé : session {sid}, {r['rebond_ip']}, par {auteur}, "
          f"{certificats.lisible(empreinte)}", flush=True)
    return True
