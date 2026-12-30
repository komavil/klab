# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses compressées refusées avant toute décompression (CVE-2026-142228 : httpx décode gzip, brotli et zstd sans
borne ; moins d'un Kio reçu peut devenir des Gio en mémoire). Serveur local jetable, aucun accès au réseau."""
import asyncio
import gzip
import http.server
import json
import threading
import time
import urllib.parse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import HTTPException

from app import auth, vcd
from app.config import settings


class Serveur:
    """Serveur HTTP local jetable (127.0.0.1) : `reponses[chemin] = (code, en-têtes, corps)` ; corps envoyé tel quel."""

    def __init__(self):
        self.reponses, self.recues = {}, []
        moi = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _rep(self):
                n = int(self.headers.get('Content-Length') or 0)
                self.rfile.read(n)
                moi.recues.append((self.command, self.path, dict(self.headers)))
                code, entetes, corps = moi.reponses.get(self.path.split('?')[0], (404, {}, b''))
                self.send_response(code)
                for k, v in {'Content-Length': str(len(corps)), **entetes}.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != 'HEAD':
                    try:
                        self.wfile.write(corps)
                    except OSError:         # le client a fermé sans lire : c'est ce qu'on attend d'un refus
                        pass
            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _rep

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.http.handle_error = lambda *a: None        # connexion coupée par le client : attendu
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def bombe(self, chemin, code=200, **entetes):
        """32 Mio d'espaces compressés deux fois : moins d'un Kio sur le réseau."""
        corps = gzip.compress(gzip.compress(b' ' * (32 << 20)))
        self.reponses[chemin] = (code, {'Content-Encoding': 'gzip, gzip', **entetes}, corps)


@pytest.fixture
def serveur():
    s = Serveur()
    yield s
    s.http.shutdown()
    s.http.server_close()


@pytest.fixture(autouse=True)
def aucun_decodage(monkeypatch):
    """Aucun décodeur de httpx ne doit être appelé : la réponse est refusée avant."""
    appels = []
    for nom, cls in list(httpx._decoders.SUPPORTED_DECODERS.items()):
        if nom == 'identity':
            continue

        class Espion(cls):
            def decode(self, data):
                appels.append(len(data))
                return super().decode(data)
        monkeypatch.setitem(httpx._decoders.SUPPORTED_DECODERS, nom, Espion)
    yield
    assert appels == [], 'httpx a décompressé la réponse'


# ------------------------------------------------------------------ VCD
@pytest.fixture
def client_vcd(serveur, monkeypatch):
    monkeypatch.setattr(settings, 'VCD_URL', serveur.url)
    c = vcd.VcdClient()
    c._token = 'jeton-de-test'
    return c


@pytest.mark.parametrize('methode', ['get', 'post', 'put', 'delete'])
def test_vcd_compresse_refuse(client_vcd, serveur, methode):
    serveur.bombe('/api/x')
    with pytest.raises(vcd.VcdError, match='réponse compressée refusée'):
        asyncio.run(getattr(client_vcd._http, methode)('/api/x'))
    assert serveur.recues[0][2]['Accept-Encoding'] == 'identity'


def test_vcd_normal_et_borne(client_vcd, serveur, monkeypatch):
    serveur.reponses['/api/query'] = (200, {}, json.dumps({'record': [{'name': 'a'}]}).encode())

    async def essai():
        assert await client_vcd._query('vApp') == [{'name': 'a'}]
        monkeypatch.setattr(vcd, 'REPONSE_MAX', 5)
        with pytest.raises(vcd.VcdError, match='trop grande'):
            await client_vcd._http.get('/api/query')
    asyncio.run(essai())


# ------------------------------------------------------------------ OIDC
CLE, AUTRE = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))


def _jwk(cle, kid):
    return {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cle.public_key())), 'kid': kid, 'alg': 'RS256', 'use': 'sig'}


@pytest.fixture
def oidc(serveur, monkeypatch):
    s = serveur
    monkeypatch.setattr(settings, 'OIDC_ISSUER', s.url)
    monkeypatch.setattr(settings, 'OIDC_CLIENT_ID', 'klab')
    monkeypatch.setattr(settings, 'OIDC_CLIENT_SECRET', '')
    auth._cache.clear()
    s.reponses['/.well-known/openid-configuration'] = (200, {}, json.dumps(
        {'issuer': s.url, 'authorization_endpoint': s.url + '/auth', 'jwks_uri': s.url + '/jwks', 'token_endpoint': s.url + '/token'}).encode())
    ec_ = {**json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP256R1()).public_key())),
           'kid': 'ec', 'alg': 'ES256'}
    s.reponses['/jwks'] = (200, {}, json.dumps({'keys': [_jwk(CLE, 'k1'), ec_]}).encode())
    return s


def _debut():
    """Connexion commencée par ce navigateur : (state, nonce)."""
    q = dict(urllib.parse.parse_qsl(auth.build_authorize_url('/', 'navigateur').split('?', 1)[1]))
    return q['state'], q['nonce']


def _jeton(s, cle=CLE, kid='k1', **c):
    return jwt.encode({'iss': s.url, 'aud': 'klab', 'iat': time.time(), 'exp': time.time() + 60, 'sub': 'a1', 'preferred_username': 'alice', **c}, cle,
                      algorithm='RS256', headers={'kid': kid})


def _echange(s, jeton):
    """`jeton(nonce)` : id_token rendu par le fournisseur."""
    etat, nonce = _debut()
    s.reponses['/token'] = (200, {}, json.dumps({'id_token': jeton(nonce)}).encode())
    return auth.exchange_code('code', etat, 'navigateur')


def _lectures(s):
    return sum(1 for r in s.recues if r[1] == '/jwks')


def test_connexion(oidc):
    u, cookie, suite = _echange(oidc, lambda n: _jeton(oidc, nonce=n))
    assert u.upn == 'alice' and cookie and suite == '/'
    _echange(oidc, lambda n: _jeton(oidc, nonce=n))
    assert _lectures(oidc) == 1                       # clés gardées en cache


@pytest.mark.parametrize('chemin', ['/.well-known/openid-configuration', '/jwks', '/token'])
def test_oidc_compresse_refuse(oidc, chemin):
    oidc.bombe(chemin)
    if chemin == '/token':
        etat, _ = _debut()
    else:
        oidc.reponses['/token'] = (200, {}, json.dumps({'id_token': 'x.y.z'}).encode())
    with pytest.raises(HTTPException) as e:
        if chemin == '/.well-known/openid-configuration':
            auth.build_authorize_url()
        elif chemin == '/token':
            auth.exchange_code('code', etat, 'navigateur')
        else:
            _echange(oidc, lambda n: _jeton(oidc, nonce=n))
    assert e.value.status_code == 503 and 'compressée refusée' in e.value.detail


def test_kid_inconnu_ne_relit_pas_a_chaque_fois(oidc, monkeypatch):
    """CVE-2026-101917 : un « kid » inconnu ne provoque pas une requête sortante à chaque jeton."""
    for i in range(20):
        with pytest.raises(HTTPException) as e:
            _echange(oidc, lambda n: _jeton(oidc, AUTRE, f'inconnu-{i}', nonce=n))
        assert e.value.status_code == 401
    assert _lectures(oidc) == 1
    # clés renouvelées par le fournisseur : relues une fois le délai passé
    oidc.reponses['/jwks'] = (200, {}, json.dumps({'keys': [_jwk(AUTRE, 'k2')]}).encode())
    auth._cache['jwks_ts'] -= auth.CLES_RELECTURE + 1
    assert _echange(oidc, lambda n: _jeton(oidc, AUTRE, 'k2', nonce=n))[0].upn == 'alice'
    assert _lectures(oidc) == 2


def test_jwks_redirige_refuse(oidc):
    """CVE-2026-102267 : les clés ne viennent jamais d'une autre adresse que celle du fournisseur."""
    oidc.reponses['/ailleurs'] = (200, {}, json.dumps({'keys': [_jwk(AUTRE, 'k1')]}).encode())
    oidc.reponses['/jwks'] = (302, {'Location': oidc.url + '/ailleurs'}, b'')
    with pytest.raises(HTTPException) as e:
        _echange(oidc, lambda n: _jeton(oidc, AUTRE, nonce=n))
    assert e.value.status_code == 503 and not [r for r in oidc.recues if r[1] == '/ailleurs']


def test_charge_utile_imbriquee(oidc):
    """CVE-2026-101918 : la charge utile d'un jeton mal signé n'est pas analysée (RecursionError -> 500)."""
    b = jwt.utils.base64url_encode
    tete = b(json.dumps({'alg': 'RS256', 'kid': 'k1'}).encode())
    piege = b'.'.join([tete, b(b'[' * 200000), b(b'x' * 256)]).decode()
    with pytest.raises(HTTPException) as e:
        _echange(oidc, lambda n: piege)
    assert e.value.status_code == 401


@pytest.mark.parametrize('cas', ['signature', 'expire', 'destinataire', 'emetteur', 'illisible', 'cle_ec', 'nonce'])
def test_jeton_refuse(oidc, cas):
    j = {'signature': lambda n: _jeton(oidc, AUTRE, nonce=n), 'expire': lambda n: _jeton(oidc, exp=time.time() - 600, nonce=n),
         'destinataire': lambda n: _jeton(oidc, aud='autre', nonce=n), 'emetteur': lambda n: _jeton(oidc, iss='https://autre.test', nonce=n),
         'illisible': lambda n: 'abc', 'cle_ec': lambda n: _jeton(oidc, kid='ec', nonce=n),
         'nonce': lambda n: _jeton(oidc, nonce='un-autre')}[cas]
    with pytest.raises(HTTPException) as e:
        _echange(oidc, j)
    assert e.value.status_code == 401


# ------------------------------------------------------------------ state, adresses, autorité privée
def test_state_lie_au_navigateur(oidc):
    """Un lien de retour forgé n'ouvre pas la session d'un autre ; il ne consomme pas non plus la connexion en cours."""
    etat, nonce = _debut()
    oidc.reponses['/token'] = (200, {}, json.dumps({'id_token': _jeton(oidc, nonce=nonce)}).encode())
    for liaison in ('', 'autre-navigateur'):
        with pytest.raises(HTTPException) as e:
            auth.exchange_code('code', etat, liaison)
        assert e.value.status_code == 400
    assert auth.exchange_code('code', etat, 'navigateur')[0].upn == 'alice'
    with pytest.raises(HTTPException):
        auth.exchange_code('code', etat, 'navigateur')          # une seule fois


@pytest.mark.parametrize('point', ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint', 'end_session_endpoint'])
def test_points_en_clair_refuses(monkeypatch, point):
    """Émetteur en https : ni code, ni secret, ni clés de signature en clair."""
    base = 'https://idp.example'
    meta = {'issuer': base, **{k: f'{base}/{k}' for k in ('authorization_endpoint', 'token_endpoint', 'jwks_uri')}}
    monkeypatch.setattr(settings, 'OIDC_ISSUER', base)
    monkeypatch.setattr(settings, 'OIDC_CLIENT_ID', 'klab')
    monkeypatch.setattr(auth, '_json', lambda *a, **k: {**meta, point: 'http://idp.example/x'})
    auth._cache.clear()
    with pytest.raises(HTTPException) as e:
        auth._discovery()
    assert e.value.status_code == 503 and 'http refusée' in e.value.detail


def test_autorite_privee_seule_reconnue():
    """Autorité réglée : elle remplace celles du système, le certificat et le nom restent vérifiés."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'autorite-essai')])
    t0 = datetime.datetime.now(datetime.timezone.utc)
    pem = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(CLE.public_key()).serial_number(1)
           .not_valid_before(t0 - datetime.timedelta(days=1)).not_valid_after(t0 + datetime.timedelta(days=1))
           .add_extension(x509.BasicConstraints(True, None), True).sign(CLE, hashes.SHA256())
           .public_bytes(serialization.Encoding.PEM).decode())
    ctx = auth.contexte_ca(pem)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert [dict(x[0] for x in c['subject'])['commonName'] for c in ctx.get_ca_certs()] == ['autorite-essai']
