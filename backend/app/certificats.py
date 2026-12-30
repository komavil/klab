# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificats de VCD et de vCenter : vérifiés par autorité, ou comparés à l'empreinte SHA-256 approuvée par l'administrateur.

L'empreinte est comparée à CHAQUE poignée de main, avant tout envoi : contrôler le certificat sur une connexion puis en ouvrir
une autre ne prouve rien sur la seconde, celle qui porte le mot de passe.

`python3 -m app.certificats` (édition conteneur) montre les certificats de VCD et de vCenter et la variable à poser."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import socket
import ssl
import sys
from urllib.parse import urlsplit

DELAI = 5                  # secondes : connexion, puis poignée de main


class CertificatRefuse(ssl.SSLCertVerificationError):
    """Certificat différent de l'empreinte approuvée ; rien n'a été envoyé."""

    def __init__(self, vue: str):
        self.vue = vue
        super().__init__(self.__str__())

    def __str__(self) -> str:
        return f"certificat différent de celui approuvé, rien n'a été envoyé (empreinte reçue : {lisible(self.vue)})"


def refus(e: BaseException | None) -> bool:
    """L'erreur (ou sa cause : httpx enveloppe celles de la connexion) est un certificat refusé."""
    while e is not None:
        if isinstance(e, ssl.SSLCertVerificationError):
            return True
        e = e.__cause__ or e.__context__
    return False


def normaliser(e: str) -> str:
    return "".join(e.replace(":", "").split()).lower()


def lisible(e: str) -> str:
    return ":".join(e[i:i + 2] for i in range(0, len(e), 2)).upper()


def _controler(s) -> None:
    vue = hashlib.sha256(s.getpeercert(binary_form=True) or b"").hexdigest()
    if not hmac.compare_digest(vue, s.context.empreinte):
        raise CertificatRefuse(vue)


class _Synchrone(ssl.SSLSocket):              # http.client : pyVmomi
    def do_handshake(self, block=False):
        super().do_handshake(block)
        _controler(self)


class _Memoire(ssl.SSLObject):                # asyncio : httpx
    def do_handshake(self):
        super().do_handshake()
        _controler(self)


def contexte(empreinte: str = "", autorite: str = "") -> ssl.SSLContext:
    """empreinte : seul ce certificat est accepté. Sinon : autorité (fichier PEM), à défaut celles du système."""
    if not empreinte:
        return ssl.create_default_context(cafile=autorite or None)
    e = normaliser(empreinte)
    if len(e) != 64 or set(e) - set("0123456789abcdef"):
        raise ValueError("empreinte SHA-256 attendue (64 chiffres hexadécimaux)")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE           # remplacé par la comparaison exacte de l'empreinte
    ctx.sslsocket_class, ctx.sslobject_class = _Synchrone, _Memoire
    ctx.empreinte = e
    return ctx


def adresse(texte: str) -> tuple[str, int]:
    """« hôte », « hôte:port » ou « https://hôte[:port]/… » → (hôte, port)."""
    t = texte.strip()
    u = urlsplit(t if "://" in t else "//" + t)
    if not u.hostname or (u.scheme and u.scheme != "https"):
        raise ValueError("adresse invalide")
    return u.hostname, u.port or 443


def _poignee(hote: str, port: int, ctx: ssl.SSLContext) -> bytes:
    with socket.create_connection((hote, port), DELAI) as s, ctx.wrap_socket(s, server_hostname=hote) as t:
        return t.getpeercert(binary_form=True) or b""


def _decrire(der: bytes) -> dict:
    from cryptography import x509
    try:
        c = x509.load_der_x509_certificate(der)
        return {"sujet": c.subject.rfc4514_string()[:300], "emetteur": c.issuer.rfc4514_string()[:300],
                "debut": int(c.not_valid_before_utc.timestamp()), "fin": int(c.not_valid_after_utc.timestamp())}
    except ValueError:
        return {"sujet": "", "emetteur": "", "debut": None, "fin": None}


def lire(texte: str, autorite_pem: str = "", empreinte: str = "") -> dict:
    """Certificat présenté par un serveur ; aucun identifiant n'est envoyé. `verifie` : signé pour ce nom par l'autorité donnée ou
    par une autorité du système ; `approuve` : égal à l'empreinte donnée. OSError ou ValueError si le serveur ne répond pas."""
    hote, port = adresse(texte)
    ouvert = ssl.create_default_context()
    ouvert.check_hostname = False
    ouvert.verify_mode = ssl.CERT_NONE        # lecture seule du certificat, la connexion ne sert à rien d'autre
    der = _poignee(hote, port, ouvert)
    vue = hashlib.sha256(der).hexdigest()
    raison = ""
    try:
        ctx = ssl.create_default_context(cadata=autorite_pem or None)
        verifie = _poignee(hote, port, ctx) == der
    except (ssl.SSLError, ValueError) as e:
        verifie, raison = False, str(getattr(e, "verify_message", "") or e)[:200]
    return {"hote": hote, "port": port, "empreinte": lisible(vue), "verifie": verifie, "raison": raison,
            "approuve": bool(empreinte) and hmac.compare_digest(vue, normaliser(empreinte)), **_decrire(der)}


def probleme(conf: dict) -> tuple[str, dict] | None:
    """(code, détails) si le certificat demande un geste, None sinon ; un serveur injoignable ne dit rien."""
    adr, emp = conf.get("url") or conf.get("host") or "", conf.get("empreinte") or ""
    if not adr:
        return None
    try:
        c = lire(adr, conf.get("ca_pem") or "", emp)
    except (OSError, ValueError):
        return None
    d = {"h": c["hote"], "e": c["empreinte"]}
    if emp:
        return None if c["approuve"] else ("change", d)
    return None if c["verifie"] else ("a_approuver", d)


TEXTES = {
    "a_approuver": ("{s} ({h}) : certificat non vérifié, à approuver. Aucun mot de passe ne lui est envoyé d'ici là. "
                    "Empreinte reçue : {e}",
                    "{s} ({h}): certificate not verified, to be approved. No password is sent to it until then. "
                    "Fingerprint received: {e}"),
    "change": ("{s} ({h}) : le certificat n'est plus celui approuvé, connexions refusées. Empreinte reçue : {e}",
               "{s} ({h}): the certificate is no longer the approved one, connections refused. Fingerprint received: {e}"),
}
SERVICES = {"vcd": "VCD", "vcenter": "vCenter"}


def _depuis_env() -> dict:
    from .config import settings as s

    def pem(p):
        try:
            with open(p, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""
    return {"vcd": {"url": s.VCD_URL, "empreinte": s.VCD_EMPREINTE,
                    "ca_pem": pem(s.VCD_CA_BUNDLE) if s.VCD_CA_BUNDLE else ""},
            "vcenter": {"host": s.VCENTER_HOST, "empreinte": s.VCENTER_EMPREINTE,
                        "ca_pem": pem(s.VCENTER_CA_BUNDLE) if s.VCENTER_CA_BUNDLE else ""}}


def _main() -> int:
    code = 0
    for service, conf in _depuis_env().items():
        adr = conf.get("url") or conf.get("host")
        if not adr:
            continue
        try:
            c = lire(adr, conf["ca_pem"], conf["empreinte"])
        except (OSError, ValueError) as e:
            print(f"{SERVICES[service]} {adr} : {e}")
            code = 1
            continue
        fin = datetime.datetime.fromtimestamp(c["fin"], datetime.UTC).date() if c["fin"] else "?"
        print(f"{SERVICES[service]} {c['hote']}:{c['port']}\n  {c['sujet']}\n  -> {fin}\n"
              f"  KLAB_{service.upper()}_EMPREINTE={c['empreinte']}")
        p = probleme(conf)
        print("  " + "\n  ".join(x.format(s=SERVICES[service], **p[1]) for x in TEXTES[p[0]]) if p else "  OK")
    return code


if __name__ == "__main__":
    sys.exit(_main())
