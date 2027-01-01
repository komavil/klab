/* klab — guac-tunnel : pont WebSocket clientless vers guacd.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * - WebSocket /guac/ws?token=... : guacamole-lite déchiffre le token (forgé par
 *   le backend FastAPI), ouvre la connexion RDP vers le rebond via guacd.
 * - GET /guac/guacamole-common.js : sert la bibliothèque client Guacamole.
 *
 * Le token porte le mot de passe RDP FIXE (déjà chiffré par le backend) ; ce
 * service ne connaît aucun secret en clair hormis la clé AES partagée.
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const GuacamoleLite = require('guacamole-lite');
const ClientConnection = require('guacamole-lite/lib/ClientConnection.js');

// guacamole-lite 1.2.0 ouvre quand même la connexion vers guacd, mot de passe compris, après un jeton refusé : bloqué ici.
const ouvrir = ClientConnection.prototype.connect;
ClientConnection.prototype.connect = function connect(options) {
  if (this.state === this.STATE_OPEN) ouvrir.call(this, options);
};

function env(nom) {
  return process.env['KLAB_' + nom];
}
const PORT = parseInt(process.env.PORT || '8081', 10);
const GUACD_HOST = process.env.GUACD_HOST || 'guacd';
const GUACD_PORT = parseInt(process.env.GUACD_PORT || '4822', 10);
const WS_PATH = env('GUAC_WS_PATH') || '/guac/ws';
const LIB_PATH = env('GUAC_LIB_PATH') || '/guac/guacamole-common.js';

const SECRET = env('GUAC_SECRET') || '';
if (!SECRET) { console.error('[guac-tunnel] KLAB_GUAC_SECRET non défini — arrêt.'); process.exit(1); }

// Clé AES-256 : KLAB_GUAC_SECRET tel quel s'il fait 32 octets, sinon SHA-256
// (règle STRICTEMENT identique côté backend, cf app/guacamole.py).
const rawKey = Buffer.from(SECRET, 'utf8');
const KEY = rawKey.length === 32 ? rawKey : crypto.createHash('sha256').update(rawKey).digest();

// Localise la bibliothèque client guacamole-common-js (emplacement variable selon
// la version : à plat dans dist/, ou dans dist/cjs/ et dist/esm/ en 1.5.x).
// On préfère le build CJS minifié (servi en script classique via un shim, cf. plus bas).
function findClientLib() {
  const base = path.join(__dirname, 'node_modules', 'guacamole-common-js', 'dist');
  const preferred = [
    path.join(base, 'cjs', 'guacamole-common.min.js'),
    path.join(base, 'cjs', 'guacamole-common.js'),
    path.join(base, 'guacamole-common.min.js'),
    path.join(base, 'guacamole-common.js'),
  ];
  for (const c of preferred) { try { if (fs.statSync(c).isFile()) return c; } catch (e) { /* next */ } }
  // Recherche récursive de secours.
  function walk(d) {
    let out = [];
    for (const f of fs.readdirSync(d)) {
      const p = path.join(d, f);
      let st; try { st = fs.statSync(p); } catch (e) { continue; }
      if (st.isDirectory()) out = out.concat(walk(p));
      else if (f === 'guacamole-common.min.js' || f === 'guacamole-common.js') out.push(p);
    }
    return out;
  }
  try {
    const all = walk(base);
    all.sort((a, b) => (a.includes('.min.js') ? -1 : 1) - (b.includes('.min.js') ? -1 : 1));
    if (all.length) return all[0];
  } catch (e) { /* ignore */ }
  return null;
}
const CLIENT_LIB = findClientLib();
if (!CLIENT_LIB) console.warn('[guac-tunnel] guacamole-common-js introuvable dans node_modules.');

const server = http.createServer((req, res) => {
  const url = (req.url || '').split('?')[0];
  if (url === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  if (url === LIB_PATH || url === '/guac/guacamole-common.js') {
    if (!CLIENT_LIB) { res.writeHead(503); return res.end('client lib indisponible'); }
    res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    // Le build est publié en CJS/ESM (guacamole-common-js 1.5.x). Servi en script
    // classique, il définit le global `Guacamole` (via `var Guacamole`) mais se
    // termine par `module.exports = Guacamole`. On préfixe un shim `module` pour
    // que cette ligne soit inoffensive dans le navigateur, et on réexpose le global.
    res.write('var module={exports:{}},exports=module.exports;\n');
    const stream = fs.createReadStream(CLIENT_LIB);
    stream.on('end', () => res.end('\n;try{window.Guacamole=window.Guacamole||module.exports;}catch(e){}\n'));
    stream.on('error', () => { try { res.end(); } catch (e) {} });
    return stream.pipe(res, { end: false });
  }
  res.writeHead(404); res.end('not found');
});

const clientOptions = {
  crypt: { cypher: 'AES-256-CBC', key: KEY },
  // Options RDP par défaut (surchargeables par le token forgé côté backend).
  connectionDefaultSettings: {
    rdp: { 'ignore-cert': 'false', 'cert-tofu': 'false', 'enable-wallpaper': true, 'server-layout': 'fr-fr-azerty' },
  },
  log: { level: env('GUAC_LOG') || 'NORMAL' },
};

const websocketOptions = { server, path: WS_PATH };
const guacdOptions = { host: GUACD_HOST, port: GUACD_PORT };

// Jeton à usage unique et de courte durée (forgé par le backend : champs « expiration » en ms et « jti ») ; un jeton
// expiré, sans ces champs ou déjà servi est refusé avant toute connexion à guacd.
const servis = new Map();          // jti -> expiration
// Identité du rebond : sans empreinte de certificat, ou avec une sécurité RDP sans certificat, rien ne part vers guacd.
const EMPREINTE = /^sha256(:[0-9a-f]{2}){32}$/;
function rebondVerifiable(settings) {
  const c = settings && settings.connection;
  if (!c || !EMPREINTE.test(String(c['cert-fingerprints'])) || (c.security !== 'nla' && c.security !== 'tls')) return false;
  c['ignore-cert'] = 'false';
  c['cert-tofu'] = 'false';
  return true;
}
const callbacks = {
  processConnectionSettings: (settings, callback) => {
    const now = Date.now();
    for (const [j, exp] of servis) if (exp < now) servis.delete(j);
    const exp = Number(settings && settings.expiration);
    const jti = settings && typeof settings.jti === 'string' ? settings.jti : '';
    if (!Number.isFinite(exp) || exp < now || !jti || jti.length > 64) return callback(new Error('jeton expiré ou invalide'));
    if (servis.has(jti)) return callback(new Error('jeton déjà utilisé'));
    if (servis.size > 10000) return callback(new Error('trop de jetons en cours'));
    if (!rebondVerifiable(settings)) return callback(new Error('certificat du rebond non fourni'));
    servis.set(jti, exp);
    return callback(undefined, settings);
  },
};

// eslint-disable-next-line no-new
new GuacamoleLite(websocketOptions, guacdOptions, clientOptions, callbacks);

// Résilience : une erreur non rattrapée sur UNE connexion ne doit pas tuer le process
// (sinon TOUS les tunnels RDP actifs tombent). On logge et on continue.
process.on('uncaughtException', (e) => { console.error('[guac-tunnel] uncaughtException', e); });
process.on('unhandledRejection', (e) => { console.error('[guac-tunnel] unhandledRejection', e); });
server.on('error', (e) => { console.error('[guac-tunnel] server error', e); });

// Arrêt : guacamole-lite ferme ses WebSocket sur ces signaux, mais le serveur HTTP gardait node ouvert (90 s, puis SIGKILL).
// Connexions encore ouvertes après 2 s : coupées.
for (const s of ['SIGTERM', 'SIGINT']) {
  process.on(s, () => {
    server.close(() => process.exit(0));
    if (server.closeIdleConnections) server.closeIdleConnections();
    setTimeout(() => process.exit(0), 2000);
  });
}

const HOST = process.env.HOST || '0.0.0.0';   // appliance : 127.0.0.1 (derrière nginx)
server.listen(PORT, HOST, () => {
  console.log(`[guac-tunnel] WS ${WS_PATH} → guacd ${GUACD_HOST}:${GUACD_PORT}, lib ${LIB_PATH}, port ${PORT}`);
});
