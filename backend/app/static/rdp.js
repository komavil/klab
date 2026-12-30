/* SPDX-License-Identifier: AGPL-3.0-or-later
   klab — fenêtre du bureau à distance : client Guacamole (servi par guac-tunnel) relié au rebond du lab, bureau
   distant qui suit la taille de la fenêtre, presse-papiers dans les deux sens, vignette envoyée au portail. */
'use strict';

const SID = new URLSearchParams(location.search).get('sid');
let client = null, thumbTimer = null, cfg = null;

/* titre et texte de l'état (clés i18n ou texte brut venu du serveur) */
function setStatus(cleTitre, texte, show, erreur) {
  const z = document.getElementById('status');
  z.hidden = !show;
  z.classList.toggle('erreur', !!erreur);
  if (cleTitre) document.getElementById('statusTitle').textContent = t(cleTitre);
  if (texte) document.getElementById('statusText').textContent = texte;
}
function setConn(etat, libelle) {
  document.getElementById('connDot').className = 'point ' + (etat === 'ok' ? 'ok' : etat === 'ko' ? 'ko' : 'reco');
  document.getElementById('connTitle').textContent = libelle;
}

async function main() {
  appliquerI18n(document);
  document.title = t('titre.rdp') + ' — klab';
  if (!SID) { setStatus('rdp.inconnue_t', t('rdp.inconnue'), true, true); setConn('ko', t('rdp.erreur')); return; }
  let tok;
  try {
    // Résolution d'ouverture = taille réelle de la zone d'affichage (le bureau distant suit ensuite la fenêtre).
    const d0 = document.getElementById('display');
    const qw = Math.max(1, Math.floor((d0 && d0.clientWidth) || window.innerWidth));
    const qh = Math.max(1, Math.floor((d0 && d0.clientHeight) || window.innerHeight));
    const r = await fetch('/api/sessions/' + encodeURIComponent(SID) + '/guac-token?w=' + qw + '&h=' + qh, { credentials: 'same-origin', headers: { 'X-Langue': LANGUE } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    tok = await r.json();
  } catch (e) { setStatus('rdp.impossible', String(e.message || e), true, true); setConn('ko', t('rdp.erreur')); return; }
  cfg = tok;

  // Charge guacamole-common-js (servi par guac-tunnel), puis connecte.
  const s = document.createElement('script');
  s.src = tok.lib;
  s.onload = () => connect(tok);
  s.onerror = () => { setStatus('rdp.lib_t', t('rdp.lib', { lib: tok.lib }), true, true); setConn('ko', t('rdp.erreur')); };
  document.head.appendChild(s);
}

function wsUrl(path, token) {
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const base = path.startsWith('ws') ? path : proto + location.host + path;
  return base + (base.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(token);
}

function connect(tok) {
  if (typeof Guacamole === 'undefined') { setStatus('rdp.client_t', t('rdp.client'), true, true); return; }
  const tunnel = new Guacamole.WebSocketTunnel(wsUrl(tok.ws, tok.token));
  client = new Guacamole.Client(tunnel);
  const displayEl = document.getElementById('display');
  const display = client.getDisplay();
  displayEl.appendChild(display.getElement());
  display.getElement().style.transformOrigin = '0 0';
  // display.scale() dimensionne le conteneur d'affichage (sinon il reste à 0×0 : canvas invisible). Tenu à 1 (1:1) :
  // le bureau distant suit la fenêtre par display-update, aucune mise à l'échelle locale ; ré-appliqué à chaque
  // changement de résolution distante.
  display.scale(1);
  display.onresize = function () { display.scale(1); };

  // Le bureau distant suit la taille de la fenêtre (resize-method=display-update) : client.sendSize() demande au
  // serveur une résolution égale à la zone d'affichage. Image nette, pleine surface, sans déformation.
  function applyRemoteSize() {
    const w = Math.floor(displayEl.clientWidth), h = Math.floor(displayEl.clientHeight);
    if (client && w > 0 && h > 0) { try { client.sendSize(w, h); } catch (e) { /* client fermé */ } }
  }
  let resizeT = null;
  function onResize() { clearTimeout(resizeT); resizeT = setTimeout(applyRemoteSize, 200); }
  window.addEventListener('resize', onResize);
  if (window.visualViewport) window.visualViewport.addEventListener('resize', onResize);

  client.onstatechange = (st) => {
    // 0 IDLE 1 CONNECTING 2 WAITING 3 CONNECTED 4 DISCONNECTING 5 DISCONNECTED
    if (st === 3) { setStatus('', '', false); setConn('ok', t('rdp.active', { id: SID.slice(0, 8) })); applyRemoteSize(); startThumb(); }
    else if (st === 1 || st === 2) setConn('attente', t('rdp.connexion'));
    else if (st === 5) { setConn('ko', t('rdp.fermee')); setStatus('rdp.fermee', t('rdp.fermee_texte'), true); stopThumb(); }
  };
  client.onerror = (e) => { setConn('ko', t('rdp.erreur')); setStatus('rdp.erreur_t', (e && e.message) || t('rdp.erreur_tunnel'), true, true); stopThumb(); };

  client.connect('');

  // Souris et clavier
  const mouse = new Guacamole.Mouse(display.getElement());
  mouse.onmousedown = mouse.onmouseup = mouse.onmousemove = (state) => {
    const ms = new Guacamole.Mouse.State(state.x, state.y, state.left, state.middle, state.right, state.up, state.down);
    client.sendMouseState(ms);
  };
  const kb = new Guacamole.Keyboard(document);
  kb.onkeydown = (k) => client.sendKeyEvent(1, k);
  kb.onkeyup = (k) => client.sendKeyEvent(0, k);

  // ----- Presse-papiers dans les deux sens, poste de l'utilisateur <-> rebond -----
  // Le jeton RDP autorise le canal presse-papiers ; la synchronisation avec celui du navigateur est câblée ici
  // (guacamole-common-js ne la fait pas seul). API Clipboard indisponible (contexte non sécurisé, permission
  // refusée) : la session continue sans elle.
  let lastRemoteClip = null;   // évite l'écho navigateur -> distant -> navigateur
  // Distant -> navigateur
  client.onclipboard = (stream, mimetype) => {
    if (!mimetype || mimetype.indexOf('text/') !== 0) { try { stream.sendAck('skip', 0x0200); } catch (e) { /* flux fermé */ } return; }
    const reader = new Guacamole.StringReader(stream);
    let data = '';
    reader.ontext = (x) => { data += x; };
    reader.onend = () => {
      lastRemoteClip = data;
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(data).catch(() => {});
    };
  };
  // Navigateur -> distant
  function pushLocalClipboard() {
    if (!client || !navigator.clipboard || !navigator.clipboard.readText) return;
    navigator.clipboard.readText().then((text) => {
      if (text == null || text === '' || text === lastRemoteClip) return;   // rien de neuf / écho distant
      try {
        const stream = client.createClipboardStream('text/plain');
        const writer = new Guacamole.StringWriter(stream);
        writer.sendText(text);
        writer.sendEnd();
      } catch (e) { /* flux indisponible */ }
    }).catch(() => { /* lecture refusée (focus, permission) */ });
  }
  // « Je copie sur mon poste puis je reviens coller dans le lab » : retour du focus et clic sur le bureau distant.
  window.addEventListener('focus', pushLocalClipboard);
  display.getElement().addEventListener('pointerdown', pushLocalClipboard);

  window.addEventListener('unload', () => { try { client.disconnect(); } catch (e) { /* déjà fermé */ } });

  document.getElementById('ctrlAltDel').addEventListener('click', () => {
    [0xFFE3, 0xFFE9, 0xFFFF].forEach(k => client.sendKeyEvent(1, k));
    [0xFFFF, 0xFFE9, 0xFFE3].forEach(k => client.sendKeyEvent(0, k));
  });
}

document.getElementById('fsBtn').addEventListener('click', () => {
  if (!document.fullscreenElement) { if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen(); }
  else if (document.exitFullscreen) document.exitFullscreen();
});
document.getElementById('closeBtn').addEventListener('click', () => window.close());

// Vignette : capture du canvas Guacamole toutes les N secondes, envoyée au portail.
function captureCanvas() {
  try {
    let canvas = null;
    if (client.getDisplay().getDefaultLayer) canvas = client.getDisplay().getDefaultLayer().getCanvas();
    if (!canvas) canvas = document.querySelector('#display canvas');
    if (!canvas || !canvas.width) return null;
    const scale = Math.min(1, 760 / canvas.width);
    const out = document.createElement('canvas');
    out.width = Math.round(canvas.width * scale); out.height = Math.round(canvas.height * scale);
    out.getContext('2d').drawImage(canvas, 0, 0, out.width, out.height);
    return out.toDataURL('image/jpeg', 0.6);
  } catch (e) { return null; }
}
function startThumb() {
  stopThumb();
  const interval = (cfg && cfg.thumb_interval_s ? cfg.thumb_interval_s : 10) * 1000;
  const send = () => {
    const data = captureCanvas();
    if (!data) return;
    fetch('/api/sessions/' + encodeURIComponent(SID) + '/thumbnail', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'text/plain', 'X-Requested-With': 'klab' }, body: data,
    }).catch(() => {});
  };
  setTimeout(send, 1500);
  thumbTimer = setInterval(send, interval);
}
function stopThumb() { if (thumbTimer) { clearInterval(thumbTimer); thumbTimer = null; } }

main();
