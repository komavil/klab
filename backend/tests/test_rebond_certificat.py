# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificat RDP du rebond : relevé sans identifiant, retenu pour le lab, comparé à chaque ouverture, approuvé par un
administrateur seulement, oublié au redéploiement. Faux rebond (négociation RDP puis TLS) et PostgreSQL réel, jetable."""
import asyncio
import base64
import contextlib
import datetime as dt
import hashlib
import json
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path

import asyncpg
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import auth, certificats, guacamole, main, rebond, worker

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
XRW = {"X-Requested-With": "klab"}
MDP = "mot-de-passe-du-rebond"
PG = next(iter(sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True)), None)


# ============================================================================================== faux rebond
def certificat(d: Path, nom: str) -> tuple[Path, str]:
    cle = ec.generate_private_key(ec.SECP256R1())
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    hier = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    c = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(hier).not_valid_after(hier + dt.timedelta(days=90))
         .sign(cle, hashes.SHA256()))
    p = d / f"{nom}.pem"
    p.write_bytes(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                  + c.public_bytes(serialization.Encoding.PEM))
    return p, hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def reponse(protocole: int | None, genre: int = 2) -> bytes:
    neg = b"" if protocole is None else struct.pack("<BBHI", genre, 0, 8, protocole)
    return struct.pack(">BBH", 3, 0, 11 + len(neg)) + struct.pack(">BBHHB", 6 + len(neg), 0xD0, 0, 0, 0) + neg


class Rebond:
    """Garde tout ce qui lui est envoyé : `clair` avant TLS, `chiffre` (déchiffré) après."""

    def __init__(self, pem: Path, rep: bytes = reponse(2)):
        self.pem, self.rep, self.clair, self.chiffre = pem, rep, [], []
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._servir, daemon=True).start()

    def _servir(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            with contextlib.suppress(OSError), c:
                c.settimeout(5)
                self.clair.append(c.recv(512))
                if not self.rep:
                    continue
                c.sendall(self.rep)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(self.pem)
                with ctx.wrap_socket(c, server_side=True) as t:
                    self.chiffre.append(t.recv(4096))

    def fermer(self):
        self.s.close()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("certs")
    return {n: certificat(d, n) for n in ("rebond", "autre")}


@pytest.fixture
def faux(certs):
    ouverts = []

    def ouvrir(nom="rebond", rep=reponse(2)):
        ouverts.append(Rebond(certs[nom][0], rep))
        return ouverts[-1]
    yield ouvrir
    for r in ouverts:
        r.fermer()


# ============================================================================================== relevé
@pytest.mark.parametrize("protocole, securite", [(2, "nla"), (1, "tls")])
def test_releve_sans_identifiant(faux, certs, protocole, securite):
    r = faux(rep=reponse(protocole))
    assert asyncio.run(rebond.relever("127.0.0.1", r.port)) == (certs["rebond"][1], securite)
    # demande de négociation seule : TLS ou NLA, sans nom d'utilisateur (ni « cookie » RDP) ; rien après TLS
    assert r.clair == [bytes.fromhex("030000130ee000000000000100080003000000")]
    assert r.chiffre in ([], [b""])


@pytest.mark.parametrize("rep", [reponse(None), reponse(0), reponse(8), reponse(2, genre=3)])
def test_rebond_sans_tls_refuse(faux, rep):
    """Chiffrement RDP d'origine, sans certificat : un équipement qui se fait passer pour le rebond le choisirait."""
    with pytest.raises(rebond.RebondSansTls):
        asyncio.run(rebond.relever("127.0.0.1", faux(rep=rep).port))


@pytest.mark.parametrize("rep", [b"", b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\x03\x00\x00\x05\x00", b"\x03\x00\x00\x0b" + bytes(7)])
def test_reponse_illisible(faux, rep):
    with pytest.raises(rebond.RebondInjoignable):
        asyncio.run(rebond.relever("127.0.0.1", faux(rep=rep).port))


def test_rebond_muet(monkeypatch):
    monkeypatch.setattr(rebond, "DELAI", 0.2)
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
        with pytest.raises(rebond.RebondInjoignable):
            asyncio.run(rebond.relever("127.0.0.1", port))
    with pytest.raises(rebond.RebondInjoignable):          # port fermé
        asyncio.run(rebond.relever("127.0.0.1", port))


# ============================================================================================== jeton pour guacd
def contenu(jeton: str) -> dict:
    e = json.loads(base64.b64decode(jeton))
    d = Cipher(algorithms.AES(guacamole._aes_key()), modes.CBC(base64.b64decode(e["iv"]))).decryptor()
    t = d.update(base64.b64decode(e["value"])) + d.finalize()
    return json.loads(t[:-t[-1]])["connection"]["settings"]


def test_jeton_porte_l_empreinte_au_format_de_guacd(monkeypatch):
    monkeypatch.setattr(guacamole.settings, "GUAC_SECRET", "x" * 32)
    s = contenu(guacamole.build_rdp_token("192.0.2.1", "ab" * 32, "nla", password=MDP))
    assert s["cert-fingerprints"] == "sha256:" + ":".join(["ab"] * 32)
    assert (s["ignore-cert"], s["cert-tofu"], s["security"]) == ("false", "false", "nla")


@pytest.mark.parametrize("empreinte, securite", [("", "nla"), ("ab" * 31, "nla"), ("AB" * 32, "nla"), ("ab" * 32 + ",x", "nla"),
                                                 ("ab" * 32, "any"), ("ab" * 32, "rdp"), ("ab" * 32, "")])
def test_pas_de_jeton_sans_empreinte_ni_tls(monkeypatch, empreinte, securite):
    monkeypatch.setattr(guacamole.settings, "GUAC_SECRET", "x" * 32)
    with pytest.raises((ValueError, RuntimeError)):
        guacamole.build_rdp_token("192.0.2.1", empreinte, securite, password=MDP)


# ============================================================================================== base
@pytest.fixture(scope="module")
def dsn():
    if not PG:
        pytest.skip("PostgreSQL absent")
    d = Path(tempfile.mkdtemp(prefix="klab-pg."))          # chemin court : socket Unix de 107 caractères au plus
    subprocess.run([PG / "initdb", "-D", d / "b", "-U", "essai", "-A", "trust", "-N"], check=True, capture_output=True)
    p = subprocess.Popen([PG / "postgres", "-D", d / "b", "-k", d, "-c", "listen_addresses=", "-F"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"postgresql://essai@/postgres?host={d}"

    async def preparer():
        for _ in range(200):
            with contextlib.suppress(OSError, asyncpg.PostgresError):
                con = await asyncpg.connect(url)
                break
            await asyncio.sleep(0.05)
        for _ in range(2):                                 # rejouées sans erreur
            for m in sorted(MIGRATIONS.glob("*.sql")):
                await con.execute(m.read_text())
        await con.close()
    try:
        asyncio.run(preparer())
        yield url
    finally:
        p.terminate()
        p.wait(20)
        shutil.rmtree(d)


class Base:
    def __init__(self, url):
        self.url = url

    def pool(self):
        return self

    @contextlib.asynccontextmanager
    async def acquire(self):
        con = await asyncpg.connect(self.url)
        try:
            yield con
        finally:
            await con.close()

    def sql(self, q, *a):
        async def f():
            async with self.acquire() as con:
                return [dict(r) for r in await con.fetch(q, *a)]
        return asyncio.run(f())

    def session(self, **champs) -> uuid.UUID:
        c = {"user_upn": "u@essai.lab", "lab_id": "l", "lab_title": "L", "vapp_href": "https://vcd/vapp-1", "status": "ready",
             "rebond_ip": "127.0.0.1", **champs}
        types = {"status": "::lab_status", "rebond_ip": "::inet"}
        q = ", ".join(f"${i}::text{types.get(k, '')}" for i, k in enumerate(c, 1))
        return self.sql(f"INSERT INTO lab_session ({', '.join(c)}) VALUES ({q}) RETURNING id", *c.values())[0]["id"]

    def lire(self, sid) -> dict:
        return self.sql("SELECT * FROM lab_session WHERE id=$1", sid)[0]


class Vcd:
    async def get_vapp(self, href):
        return {}

    def rebond_ip(self, vapp):
        return "127.0.0.1"

    async def aclose(self):
        pass


@pytest.fixture
def banc(dsn, monkeypatch):
    b = Base(dsn)
    b.sql("TRUNCATE lab_session, rebond_cert_audit CASCADE")
    monkeypatch.setattr(main.db, "pool", b.pool)
    monkeypatch.setattr(main, "VcdClient", Vcd)
    for k, v in {"GUAC_SECRET": "x" * 32, "REBOND_RDP_PASSWORD": MDP, "REBOND_DOMAIN_PASSWORD": MDP}.items():
        monkeypatch.setattr(main.settings, k, v)
    b.port = lambda r: monkeypatch.setattr(main.settings, "REBOND_RDP_PORT", r.port)

    def qui(upn="u@essai.lab", admin=False):               # require_admin, le vrai, lit l'utilisateur par auth.current_user
        u = auth.User(upn, is_admin=admin)
        main.app.dependency_overrides[reel] = lambda: u
        monkeypatch.setattr(auth, "current_user", lambda request: u)
    reel, b.qui = auth.current_user, qui
    b.qui()
    b.c = TestClient(main.app)
    b.jeton = lambda sid, **h: b.c.get(f"/api/sessions/{sid}/guac-token", headers=h)
    b.approuver = lambda sid, e, h=XRW: b.c.post(f"/api/admin/sessions/{sid}/rebond-cert", json={"empreinte": e}, headers=h)
    yield b
    main.app.dependency_overrides.clear()


def test_empreinte_absente_retenue_au_premier_contact_puis_connue(banc, faux, certs):
    banc.port(faux())
    sid = banc.session()
    for _ in range(2):
        r = banc.jeton(sid)
        assert r.status_code == 200
        assert contenu(r.json()["token"])["cert-fingerprints"] == rebond.pour_guacd(certs["rebond"][1])
    s = banc.lire(sid)
    assert (s["rebond_cert"], s["rebond_cert_refuse"], str(s["status"])) == (certs["rebond"][1], None, "running")


def test_empreinte_differente_refusee_puis_approuvee(banc, faux, certs, capsys):
    connue, nouvelle = certs["rebond"][1], certs["autre"][1]
    banc.port(faux("autre"))
    sid = banc.session(rebond_cert=connue)
    r = banc.jeton(sid)
    assert r.status_code == 409 and "aucun mot de passe envoyé" in r.json()["detail"] and "token" not in r.json()
    assert certificats.lisible(nouvelle) in r.json()["detail"]
    assert "no password sent" in banc.jeton(sid, **{"Accept-Language": "en"}).json()["detail"]
    s = banc.lire(sid)
    assert (s["rebond_cert"], s["rebond_cert_refuse"], str(s["status"])) == (connue, nouvelle, "ready")

    banc.qui("chef@essai.lab", True)
    vu = banc.c.get("/api/admin/sessions").json()["sessions"][0]["certificat_refuse"]
    assert (vu["connue"], vu["recue"]) == (certificats.lisible(connue), certificats.lisible(nouvelle)) and vu["le"]
    assert banc.approuver(sid, vu["recue"]).json() == {"ok": True}
    a, = banc.c.get("/api/admin/rebond-certs").json()["approbations"]
    assert (a["auteur"], a["user_upn"], a["rebond_ip"]) == ("chef@essai.lab", "u@essai.lab", "127.0.0.1")
    assert (a["ancienne"], a["nouvelle"]) == (vu["connue"], vu["recue"])
    assert f"approuvé : session {sid}" in capsys.readouterr().out
    assert banc.approuver(sid, nouvelle).status_code == 409           # une seule fois
    banc.qui()
    assert contenu(banc.jeton(sid).json()["token"])["cert-fingerprints"] == rebond.pour_guacd(nouvelle)


def test_vrai_rebond_revenu_efface_l_alerte(banc, faux, certs):
    banc.port(faux())
    sid = banc.session(rebond_cert=certs["rebond"][1], rebond_cert_refuse=certs["autre"][1])
    assert banc.jeton(sid).status_code == 200 and banc.lire(sid)["rebond_cert_refuse"] is None


def test_droits_et_entrees_de_l_approbation(banc, certs):
    connue, nouvelle = certs["rebond"][1], certs["autre"][1]
    sid = banc.session(rebond_cert=connue, rebond_cert_refuse=nouvelle)
    assert banc.approuver(sid, nouvelle).status_code == 403            # propriétaire du lab, pas administrateur
    assert banc.c.get("/api/admin/rebond-certs").status_code == 403
    banc.qui("chef@essai.lab", True)
    assert banc.approuver(sid, nouvelle, {}).status_code == 403        # requête d'un autre site
    for e in ("", "ab", "zz" * 32, None):
        assert banc.approuver(sid, e).status_code == 422
    assert banc.approuver(sid, "cd" * 32).status_code == 409           # pas celle que le rebond a présentée
    assert banc.approuver(uuid.uuid4(), nouvelle).status_code == 409
    fini = banc.session(rebond_cert=connue, rebond_cert_refuse=nouvelle, status="destroyed")
    assert banc.approuver(fini, nouvelle).status_code == 409
    assert banc.lire(sid)["rebond_cert"] == connue and banc.sql("SELECT * FROM rebond_cert_audit") == []


@pytest.mark.parametrize("rep, code", [(reponse(0), 409), (b"", 503)])
def test_rebond_non_verifiable_pas_de_jeton(banc, faux, rep, code):
    banc.port(faux(rep=rep))
    sid = banc.session()
    r = banc.jeton(sid)
    assert r.status_code == code and "token" not in r.json() and banc.lire(sid)["rebond_cert"] is None


def test_premier_contact_simultane_une_seule_empreinte(banc, certs):
    sid = banc.session()

    async def deux():
        async with banc.acquire() as a, banc.acquire() as b:
            return await asyncio.gather(rebond.retenir(a, sid, "aa" * 32), rebond.retenir(b, sid, "bb" * 32))
    a, b = asyncio.run(deux())
    assert a == b == banc.lire(sid)["rebond_cert"]


# ============================================================================================== déploiement
def test_redeploiement_oublie_l_empreinte(banc, monkeypatch, certs):
    """Même session redéployée : l'empreinte du rebond précédent disparaît avant tout appel à VCD."""
    vus = []

    class VcdArrete:
        async def login(self):
            vus.append(await lire())
            raise worker.VcdError("arrêt de l'essai")

        async def aclose(self):
            pass
    async def lire():
        async with banc.acquire() as con:
            return dict(await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid))
    monkeypatch.setattr(worker, "VcdClient", VcdArrete)
    sid = banc.session(rebond_cert=certs["rebond"][1], rebond_cert_refuse=certs["autre"][1], status="deploying")
    asyncio.run(worker.deploy_session(banc.lire(sid)))
    s, = vus
    assert (s["rebond_cert"], s["rebond_cert_refuse"], s["rebond_cert_refuse_le"]) == (None, None, None)


def test_worker_retient_le_certificat_avant_d_ouvrir_le_lab(banc, faux, monkeypatch, certs):
    monkeypatch.setattr(worker.settings, "WORKER_POLL_S", 0)
    banc.port(faux())
    sid = banc.session(status="deploying")
    asyncio.run(worker._retenir_certificat(sid, "127.0.0.1"))
    assert banc.lire(sid)["rebond_cert"] == certs["rebond"][1]
    t = Path(worker.__file__).read_text()
    assert t.index("await _await_rebond_rdp(") < t.index("await _retenir_certificat(sid, rebond_ip)") < t.index('status="ready"')


@pytest.mark.parametrize("rep", [b"", reponse(0)])
def test_worker_certificat_illisible_le_lab_est_rendu(banc, faux, monkeypatch, rep):
    monkeypatch.setattr(worker.settings, "WORKER_POLL_S", 0)
    banc.port(faux(rep=rep))
    sid = banc.session(status="deploying")
    asyncio.run(worker._retenir_certificat(sid, "127.0.0.1"))
    assert banc.lire(sid)["rebond_cert"] is None
