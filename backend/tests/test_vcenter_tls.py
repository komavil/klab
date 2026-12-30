# SPDX-License-Identifier: AGPL-3.0-or-later
"""VCD et vCenter : aucun octet n'est envoyé (donc aucun mot de passe) à un serveur dont le certificat n'est pas celui attendu."""
import asyncio
import hashlib
import http.client
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import certificats, guest, vcd
from app.config import settings


@pytest.fixture
def serveur(tmp_path):
    cle, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=vcenter.example.org",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", cle, "-out", crt], check=True, capture_output=True)
    recus = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            recus.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            recus.append(self.path.encode())
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    class S(HTTPServer):
        def handle_error(self, *a):
            pass

    s = S(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, cle)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    s.recus, s.crt = recus, crt
    s.empreinte = hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).hexdigest()
    yield s
    s.shutdown()
    s.server_close()


FAUSSE = "0" * 64


def regler(monkeypatch, s, **k):
    adr = f"127.0.0.1:{s.server_port}"
    for n, v in {"VCENTER_EMPREINTE": "", "VCENTER_CA_BUNDLE": "", "VCENTER_HOST": adr, "VCENTER_USER": "u",
                 "VCENTER_PASSWORD": "mot-de-passe", "VCD_URL": f"https://{adr}", "VCD_USER": "u", "VCD_PASSWORD": "mot-de-passe",
                 "VCD_EMPREINTE": "", "VCD_CA_BUNDLE": "", **k}.items():
        monkeypatch.setattr(settings, n, v, raising=False)


def envoyer(s):
    ctx = certificats.contexte(settings.VCENTER_EMPREINTE, settings.VCENTER_CA_BUNDLE)
    c = http.client.HTTPSConnection("127.0.0.1", s.server_port, context=ctx, timeout=5)
    try:
        c.request("POST", "/sdk", b"mot-de-passe")
        return c.getresponse().status
    finally:
        c.close()


def connexion_vcd():
    async def f():
        c = vcd.VcdClient()
        try:
            await c.login()
        finally:
            await c.aclose()
    asyncio.run(f())


@pytest.mark.parametrize("reglage", [{}, {"VCENTER_EMPREINTE": FAUSSE}, {"VCENTER_VERIFY_TLS": False}])
def test_vcenter_non_approuve_rien_envoye(serveur, monkeypatch, reglage):
    """Toutes les connexions de pyVmomi passent par le même contexte ; aucun réglage ne coupe le contrôle."""
    regler(monkeypatch, serveur, **reglage)
    with pytest.raises(Exception) as e:
        guest._connect()
    assert certificats.refus(e.value) and serveur.recus == []


def test_vcenter_empreinte_ou_autorite(serveur, monkeypatch):
    regler(monkeypatch, serveur, VCENTER_EMPREINTE=certificats.lisible(serveur.empreinte))
    assert envoyer(serveur) == 500
    regler(monkeypatch, serveur, VCENTER_CA_BUNDLE=str(serveur.crt))
    assert envoyer(serveur) == 500
    assert serveur.recus == [b"mot-de-passe"] * 2


@pytest.mark.parametrize("reglage", [{}, {"VCD_EMPREINTE": FAUSSE}, {"VCD_VERIFY_TLS": False}])
def test_vcd_non_approuve_rien_envoye(serveur, monkeypatch, reglage):
    regler(monkeypatch, serveur, **reglage)
    with pytest.raises(vcd.VcdError, match="certificat de VCD refusé"):
        connexion_vcd()
    assert serveur.recus == []


@pytest.mark.parametrize("reglage", ["empreinte", "autorite"])
def test_vcd_accepte(serveur, monkeypatch, reglage):
    regler(monkeypatch, serveur, **{"empreinte": {"VCD_EMPREINTE": serveur.empreinte}, "autorite": {"VCD_CA_BUNDLE": str(serveur.crt)}}[reglage])
    with pytest.raises(vcd.VcdError, match="login VCD échoué: 500"):
        connexion_vcd()
    assert len(serveur.recus) == 1


def test_lire_sans_rien_envoyer(serveur):
    adr = f"https://127.0.0.1:{serveur.server_port}"
    c = certificats.lire(adr)
    assert c["empreinte"] == certificats.lisible(serveur.empreinte) and not c["verifie"] and not c["approuve"]
    assert "vcenter.example.org" in c["sujet"] and c["fin"] > c["debut"]
    assert certificats.lire(adr, serveur.crt.read_text())["verifie"]
    assert certificats.lire(adr, empreinte=c["empreinte"])["approuve"]
    assert serveur.recus == []


def test_probleme(serveur):
    a = f"127.0.0.1:{serveur.server_port}"
    p = certificats.probleme
    assert p({"host": ""}) is None
    assert p({"host": a})[0] == p({"url": f"https://{a}"})[0] == "a_approuver"
    assert p({"host": a, "empreinte": serveur.empreinte}) is None
    assert p({"host": a, "empreinte": FAUSSE})[0] == "change"
    assert p({"host": a, "ca_pem": serveur.crt.read_text()}) is None
    assert p({"url": "https://127.0.0.1:1"}) is None
