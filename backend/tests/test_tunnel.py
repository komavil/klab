# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tunnel vers guacd (guac-tunnel/server.js) : rien ne part vers guacd sans l'empreinte du certificat du rebond.
guacamole-lite est remplacé par un module qui garde son défaut : `connect` appelé même après un jeton refusé."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SERVEUR = Path(__file__).resolve().parents[1] / "guac-tunnel" / "server.js"
BON = {"cert-fingerprints": "sha256" + ":ab" * 32, "security": "nla"}
MODULE = """
const Client = require('./lib/ClientConnection.js');
module.exports = class {
  constructor(ws, guacd, options, callbacks) {
    const vus = JSON.parse(process.env.ESSAIS).map((e, i) => {
      const c = new Client();
      c.settings = { expiration: Date.now() + (e.duree ?? 60000), jti: e.jti ?? 'j' + i,
                     connection: { ...options.connectionDefaultSettings.rdp, ...e.connexion } };
      callbacks.processConnectionSettings(c.settings, (err, s) => { c.erreur = err && err.message; if (err) c.state = c.STATE_CLOSED; else c.settings = s; });
      c.connect(guacd);
      return { erreur: c.erreur ?? null, envoye: c.envoye ?? null };
    });
    console.log('VU ' + JSON.stringify(vus));
    process.exit(0);
  }
};
"""
CLIENT = """
module.exports = class {
  constructor() { this.STATE_OPEN = 1; this.STATE_CLOSED = 2; this.state = 1; }
  connect(guacd) { this.envoye = this.settings.connection; }
};
"""


@pytest.fixture
def tunnel(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node absent")
    m = tmp_path / "node_modules" / "guacamole-lite"
    (m / "lib").mkdir(parents=True)
    (m / "index.js").write_text(MODULE)
    (m / "lib" / "ClientConnection.js").write_text(CLIENT)
    shutil.copy(SERVEUR, tmp_path / "server.js")

    def essayer(*essais):
        r = subprocess.run([node, tmp_path / "server.js"], capture_output=True, text=True, timeout=30,
                           env={"KLAB_GUAC_SECRET": "x" * 32, "ESSAIS": json.dumps(essais)})
        return json.loads(next(x for x in r.stdout.splitlines() if x.startswith("VU "))[3:])
    return essayer


def test_empreinte_transmise_et_certificat_jamais_ignore(tunnel):
    r, = tunnel({"connexion": {**BON, "ignore-cert": "true", "cert-tofu": "true"}})
    assert r["erreur"] is None
    assert r["envoye"] | BON | {"ignore-cert": "false", "cert-tofu": "false"} == r["envoye"]


@pytest.mark.parametrize("connexion", [
    {}, {"security": "nla"}, {**BON, "cert-fingerprints": ""}, {**BON, "cert-fingerprints": "sha256:" + "ab" * 32},
    {**BON, "cert-fingerprints": BON["cert-fingerprints"] + ",sha1:00"}, {**BON, "security": "any"}, {**BON, "security": "rdp"},
    {"cert-fingerprints": BON["cert-fingerprints"]}])
def test_sans_empreinte_ni_tls_rien_ne_part(tunnel, connexion):
    assert tunnel({"connexion": connexion}) == [{"erreur": "certificat du rebond non fourni", "envoye": None}]


def test_jeton_refuse_rien_ne_part(tunnel):
    """Jeton expiré ou déjà servi : guacamole-lite appelait guacd quand même."""
    vus = tunnel({"connexion": BON, "jti": "a"}, {"connexion": BON, "jti": "a"}, {"connexion": BON, "duree": -1})
    assert vus[0]["envoye"] and [v["envoye"] for v in vus[1:]] == [None, None] and all(v["erreur"] for v in vus[1:])
