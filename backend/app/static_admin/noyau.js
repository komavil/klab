/* SPDX-License-Identifier: AGPL-3.0-or-later
   klab — interface d'administration de l'appliance (port 5480) : noyau commun de la page, attendu par socle/socle.js
   ($, $$, esc, nf, octets, dates, api, toast, copier, champJetons, htmlChargement, htmlErreur, MOI, aLeRole), plus
   l'envoi de fichiers en corps brut avec progression et la fenêtre de confirmation des actions sensibles (nom de la
   machine + mot de passe de l'appliance, vérifiés par le moteur root).
   Toute donnée venue du serveur passe par esc() quand elle est injectée en HTML, ou par textContent. */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

/* identité courante (objet de /api/v1/me) ; rôles communs : reader ⊂ operator ⊂ admin */
let MOI = null;
const NIVEAUX_ROLE = { reader: 1, operator: 2, admin: 3 };
function aLeRole(role) { return !!(MOI && (NIVEAUX_ROLE[MOI.role] || 0) >= (NIVEAUX_ROLE[role] || 9)); }
function estAdmin() { return aLeRole('admin'); }

/* ------------------------------------------------------------------ formatage */
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function nf(n) { return (n === null || n === undefined || Number.isNaN(Number(n))) ? '—' : new Intl.NumberFormat(locale()).format(n); }
function nfDec(n, d = 1) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '—';
  return new Intl.NumberFormat(locale(), { maximumFractionDigits: d, minimumFractionDigits: 0 }).format(n);
}
function octets(n) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '—';
  const u = [0, 1, 2, 3, 4].map(i => t(`unite.octet.${i}`));
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${nfDec(v, i === 0 ? 0 : 1)} ${u[i]}`;
}
/* date ISO 8601 (décalage « +0100 » accepté), nombre d'secondes depuis 1970, ou Date */
function dateDe(v) {
  if (v === null || v === undefined || v === '') return null;
  let d;
  if (v instanceof Date) d = v;
  else if (typeof v === 'number' || /^\d+(\.\d+)?$/.test(String(v))) d = new Date(Number(v) * 1000);
  else d = new Date(String(v).replace(/([+-]\d{2})(\d{2})$/, '$1:$2'));
  return Number.isNaN(d.getTime()) ? null : d;
}
const p2 = n => String(n).padStart(2, '0');
function fmtDateHeure(v) {
  const d = dateDe(v);
  if (!d) return '—';
  return `${p2(d.getDate())}/${p2(d.getMonth() + 1)}/${d.getFullYear()} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
function fmtDate(v) {
  const d = dateDe(v);
  if (!d) return '—';
  return `${p2(d.getDate())}/${p2(d.getMonth() + 1)}/${d.getFullYear()} ${p2(d.getHours())}:${p2(d.getMinutes())}`;
}
function ecart(v) {
  const d = dateDe(v);
  if (!d) return null;
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  const a = Math.abs(s), j = t('unite.j');
  let txt;
  if (a < 60) txt = `${a} s`;
  else if (a < 3600) txt = `${Math.floor(a / 60)} min`;
  else if (a < 86400) { const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60); txt = m ? `${h} h ${m} min` : `${h} h`; }
  else { const nj = Math.floor(a / 86400), h = Math.floor((a % 86400) / 3600); txt = h ? `${nj} ${j} ${h} h` : `${nj} ${j}`; }
  return { txt, futur: s < 0 };
}
function relatif(v) {
  const e = ecart(v);
  if (!e) return '—';
  return t(e.futur ? 'rel.futur' : 'rel.passe', { d: e.txt });
}
/* date + écart relatif, en HTML */
function htmlQuand(v) {
  const d = dateDe(v);
  return d ? `${esc(fmtDate(d))} <span class="faible">(${esc(relatif(d))})</span>` : '<span class="faible">—</span>';
}
function fmtDuree(s) {
  if (s === null || s === undefined || Number.isNaN(Number(s))) return '—';
  const n = Number(s);
  return n < 60 ? `${nfDec(n, 1)} s` : t('kl.u_min', { m: Math.floor(n / 60), s: Math.round(n % 60) });
}

/* ------------------------------------------------------------------ bandeau, toast */
let SESSION_EXPIREE = false;
function masquerBandeau() { const b = $('#bandeau'); if (b) b.hidden = true; }
function toast(msg, erreur = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (erreur ? ' erreur' : '');
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, erreur ? 8000 : 3500);
}

/* ------------------------------------------------------------------ messages du serveur
   Les routes propres à klab et le moteur root répondent en français : en anglais, les phrases connues sont traduites
   (table SX de i18n.js), les autres sont rendues telles quelles. Les messages de ksocle suivent déjà X-Langue. */
const pli = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
function sx(s) {
  if (s === null || s === undefined || s === '') return '';
  s = String(s);
  if (LANGUE === 'fr') return s;
  const f = pli(s);
  const tb = window.SX || { mots: {}, motifs: [] };
  if (tb.mots[f]) return tb.mots[f];
  for (const [re, rep] of tb.motifs) { const m = re.exec(f); if (m) return rep.replace(/\$(\d)/g, (x, i) => m[Number(i)] || ''); }
  return s;
}

/* ------------------------------------------------------------------ API */
class ErreurApi extends Error {
  constructor(msg, status, cle = null, data = null) { super(msg); this.status = status; this.cle = cle; this.data = data; }
}
function texteDetail(data, status) {
  if (data && typeof data === 'object' && data.detail !== undefined) {
    const d = data.detail;
    if (typeof d === 'string') return data.key ? d : sx(d);
    if (Array.isArray(d)) return d.map(x => (x && x.msg) ? `${(x.loc || []).filter(p => p !== 'query' && p !== 'body').join('.')} : ${x.msg}` : String(x)).join(' ; ');
    return JSON.stringify(d);
  }
  const connus = [400, 401, 403, 404, 409, 422, 429, 500, 502, 503, 504];
  return t('http.erreur', { s: status, lib: t(connus.includes(status) ? `http.${status}` : 'http.autre') });
}
const ENTETES = () => ({ Accept: 'application/json', 'X-Langue': LANGUE, 'X-Requested-With': 'klab' });
/* opts : method, body (JSON), signal, publique (le 401 n'est pas une session perdue), brut (rend la Response) */
async function api(chemin, opts = {}) {
  const methode = (opts.method || 'GET').toUpperCase();
  const o = { method: methode, credentials: 'same-origin', headers: ENTETES(), signal: opts.signal, cache: 'no-store' };
  if (opts.body !== undefined && methode !== 'GET') { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.body); }
  let r;
  try { r = await fetch(chemin, o); }
  catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ErreurApi(t('api.injoignable'), 0);
  }
  if (opts.brut && r.ok) return r;
  const ct = r.headers.get('content-type') || '';
  let data = null;
  try { data = ct.includes('json') ? await r.json() : await r.text(); } catch (e) { if (e.name === 'AbortError') throw e; data = null; }
  const cle = data && typeof data === 'object' ? data.key || null : null;
  if (r.status === 401 && !opts.publique && (!cle || cle === 'auth.requis')) {
    sessionPerdue();
    throw new ErreurApi(t('api.session'), 401, cle);
  }
  if (!r.ok) throw new ErreurApi(texteDetail(data, r.status), r.status, cle, data);
  return data;
}
function estAnnulation(e) { return e && e.name === 'AbortError'; }
const msgErreur = e => (e && e.message ? e.message : String(e));

/* envoi d'un fichier en corps brut (PUT), avec progression : surProgres(envoyés, total) */
function envoyerFichier(chemin, fichier, surProgres) {
  return new Promise((ok, ko) => {
    const x = new XMLHttpRequest();
    x.open('PUT', chemin);
    const h = ENTETES();
    Object.keys(h).forEach(k => x.setRequestHeader(k, h[k]));
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.withCredentials = true;
    x.upload.onprogress = e => { if (e.lengthComputable && surProgres) surProgres(e.loaded, e.total); };
    x.onload = () => {
      let d = null;
      try { d = JSON.parse(x.responseText); } catch (e) { d = null; }
      if (x.status >= 200 && x.status < 300) { ok(d || {}); return; }
      if (x.status === 401 && !(d && d.key && d.key !== 'auth.requis')) { sessionPerdue(); ko(new ErreurApi(t('api.session'), 401)); return; }
      ko(new ErreurApi(texteDetail(d, x.status), x.status, d && d.key, d));
    };
    x.onerror = () => ko(new ErreurApi(t('kl.envoi_coupe'), 0));
    x.send(fichier);
  });
}

/* ------------------------------------------------------------------ composants */
function htmlChargement(txt = t('commun.chargement')) { return `<div class="chargement" role="status"><span class="roue"></span>${esc(txt)}</div>`; }
function htmlErreur(e) {
  return `<div class="erreur-carte" role="alert"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/></svg><span>${esc(msgErreur(e))}</span></div>`;
}
async function copier(texte) {
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(texte);
    else {
      const ta = document.createElement('textarea');
      ta.value = texte; ta.setAttribute('readonly', ''); ta.className = 'kl-hors-ecran';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast(t('copie.ok'));
  } catch (e) { toast(t('copie.ko', { e: e.message }), true); }
}
/* champ à jetons (socle : groupes OIDC / AD) — opts : { valeurs, titre, id, surChangement } */
let _idListe = 0;
function champJetons(opts) {
  const valeurs = [...(opts.valeurs || [])];
  const boite = document.createElement('div');
  boite.className = 'jetons';
  boite.title = opts.titre || '';
  const saisie = document.createElement('input');
  saisie.type = 'text'; saisie.autocomplete = 'off'; saisie.spellcheck = false;
  const idl = `liste-jetons-${++_idListe}`;
  saisie.setAttribute('list', idl);
  const dl = document.createElement('datalist');
  dl.id = idl;
  boite.appendChild(dl);
  if (opts.suggestions) opts.suggestions.then(l => l.forEach(v => { const o = document.createElement('option'); o.value = v; dl.appendChild(o); }));
  saisie.addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ',') && saisie.value.trim()) { e.preventDefault(); ajouter(saisie.value); saisie.value = ''; }
    else if (e.key === 'Backspace' && !saisie.value && valeurs.length) { valeurs.pop(); dessiner(); if (opts.surChangement) opts.surChangement(); }
  });
  saisie.addEventListener('change', () => { if (saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } });
  saisie.setAttribute('aria-label', opts.titre || '');
  if (opts.id) saisie.id = opts.id;
  boite.appendChild(saisie);
  boite.addEventListener('click', e => { if (e.target === boite) saisie.focus(); });
  function ajouter(v) {
    v = String(v || '').trim().replace(/,$/, '');
    if (v && !valeurs.includes(v)) { valeurs.push(v); dessiner(); if (opts.surChangement) opts.surChangement(); }
  }
  function dessiner() {
    $$('.jeton', boite).forEach(j => j.remove());
    valeurs.forEach((v, i) => {
      const j = document.createElement('span');
      j.className = 'jeton';
      const lib = document.createElement('span'); lib.textContent = v; lib.title = v;
      const x = document.createElement('button'); x.type = 'button'; x.textContent = '×'; x.title = t('jetons.retirer', { v });
      x.addEventListener('click', ev => { ev.stopPropagation(); valeurs.splice(i, 1); dessiner(); if (opts.surChangement) opts.surChangement(); });
      j.append(lib, x);
      boite.insertBefore(j, saisie);
    });
  }
  dessiner();
  return { el: boite, valeurs() { if (saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } return [...valeurs]; } };
}
function naviguer(hash) {
  if (location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else location.hash = hash;
}

/* ------------------------------------------------------------------ nom de la machine (confirmations)
   Lu dans l'état du système immuable (hostname) ; relu après un changement du nom dans le Portail. */
let MACHINE = '';
async function lireMachine() {
  try { const e = await api('/api/v1/immuable'); MACHINE = (e && e.hostname) || MACHINE; } catch (e) { /* écran courant : erreur affichée */ }
  return MACHINE;
}

/* fenêtre large aux marges de l'appli (dialogue du socle) */
function dialogueKl(o) {
  const dl = dialogue(Object.assign({ large: true }, o));
  dl.el.parentElement.classList.add('kl-dlg');
  return dl;
}
/* fenêtre qui ne se ferme que par son bouton (mot de passe temporaire du mode maintenance, attente d'un redémarrage) */
function dialogueVerrouille(titre) {
  const precedent = document.activeElement;
  const voile = document.createElement('div');
  voile.className = 'voile voile-dlg';
  const d = document.createElement('div');
  d.className = 'dlg dlg-large kl-dlg';
  d.setAttribute('role', 'alertdialog');
  d.setAttribute('aria-modal', 'true');
  d.setAttribute('aria-label', titre);
  d.innerHTML = `<div class="dlg-tete"><h2></h2></div><div class="dlg-corps"></div>`;
  $('h2', d).textContent = titre;
  const piege = e => {
    if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); return; }
    if (e.key !== 'Tab') return;
    const f = $$('button, input, select, textarea, a[href]', d).filter(x => !x.disabled && x.offsetParent !== null);
    if (!f.length) return;
    if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
    else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
  };
  document.addEventListener('keydown', piege, true);
  document.body.append(voile, d);
  return {
    el: $('.dlg-corps', d),
    fermer() {
      document.removeEventListener('keydown', piege, true);
      voile.remove(); d.remove();
      if (precedent && precedent.focus && document.contains(precedent)) precedent.focus();
    },
  };
}

/* ------------------------------------------------------------------ choix de fichiers (textes traduits, sans le
   libellé natif du navigateur) : champ caché accessible au clavier, bouton, noms des fichiers choisis */
function htmlChampFichier(id, libelle, { multiple = false, accept = '' } = {}) {
  return `<div class="champ"><span class="kl-lib" id="${id}-l">${esc(libelle)}</span><div class="kl-fichier">
    <input type="file" id="${id}" class="kl-hors-ecran" aria-labelledby="${id}-l"${multiple ? ' multiple' : ''}${accept ? ` accept="${esc(accept)}"` : ''}>
    <label for="${id}" class="btn btn-sm" aria-hidden="true">${esc(t(multiple ? 'kl.fichiers_choisir' : 'kl.fichier_choisir'))}</label>
    <span class="kl-noms" data-noms="${id}">${esc(t('kl.fichier_aucun'))}</span></div></div>`;
}
function brancherFichiers(racine) {
  $$('.kl-fichier input[type=file]', racine).forEach(inp => {
    const maj = () => {
      const l = Array.from(inp.files || []);
      $(`[data-noms="${inp.id}"]`, racine).textContent = l.length ? l.map(f => f.name).join(', ') : t('kl.fichier_aucun');
    };
    inp.addEventListener('change', maj);
    inp.klMaj = maj;
  });
}
function viderFichier(inp) { inp.value = ''; if (inp.klMaj) inp.klMaj(); }

/* ------------------------------------------------------------------ confirmation des actions sensibles
   o = { titre, objet, consequences: [], diff: { titre, tetes: [3 textes], lignes: [[3 textes]] }, bouton, run(c) }
   -> Promise<résultat | null> ; tout le texte est échappé (aucun HTML fourni par l'appelant) ;
   c = { confirm, password } ajoutés au corps JSON par run. Le moteur root vérifie le nom et le mot de passe. */
function confirmerAction(o) {
  return new Promise(resoudre => {
    let fini = false;
    const dl = dialogueKl({ titre: o.titre, surFermer: () => { if (!fini) { fini = true; resoudre(null); } } });
    const hote = MACHINE || '';
    dl.el.innerHTML = `<form class="form-pile" novalidate>
      <p class="kl-objet"></p>
      ${(o.consequences || []).length ? `<div class="note note-danger">${ICA.alerte}<ul class="kl-liste">${o.consequences.map(c => `<li>${esc(c)}</li>`).join('')}</ul></div>` : ''}
      ${o.diff && (o.diff.lignes || []).length ? `<div class="card-sous">${esc(o.diff.titre || '')}</div><div class="tbl-wrap"><table class="tbl"><thead><tr>${(o.diff.tetes || []).map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead>
        <tbody>${o.diff.lignes.map(l => `<tr>${l.map((c, i) => `<td${i ? ` class="mono${i === l.length - 1 ? ' kl-nouveau' : ''}"` : ''}>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : ''}
      <div class="kl-machine"><span class="k">${esc(t('kl.cf_machine'))}</span><b class="mono">${esc(hote || '—')}</b>
        <button type="button" class="btn btn-sm" data-copier-nom>${esc(t('kl.cf_copier_nom'))}</button></div>
      <div class="form-2">
        <div class="champ"><label for="cf-nom">${esc(t('kl.cf_retaper'))}</label><input class="input mono" id="cf-nom" autocomplete="off" spellcheck="false" autocapitalize="none" required></div>
        <div class="champ"><label for="cf-mdp">${esc(t('kl.cf_mdp'))}</label><input class="input" id="cf-mdp" type="password" autocomplete="off" required aria-describedby="cf-aide"></div>
      </div>
      <p class="aide" id="cf-aide">${esc(t('kl.cf_mdp_aide'))}</p>
      <div class="form-erreur" role="alert" aria-live="assertive" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-non>${esc(t('commun.annuler'))}</button>
        <button type="submit" class="btn btn-danger-plein">${esc(o.bouton || t('commun.confirmer'))}</button></div></form>`;
    $('.kl-objet', dl.el).textContent = o.objet || '';
    const f = $('form', dl.el), err = $('[data-err]', f), nom = $('#cf-nom', f), mdp = $('#cf-mdp', f);
    $('[data-copier-nom]', f).addEventListener('click', () => copier(hote));
    $('[data-non]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', async e => {
      e.preventDefault();
      err.textContent = '';
      nom.removeAttribute('aria-invalid'); mdp.removeAttribute('aria-invalid');
      /* nom inconnu de la page (assistant de premier démarrage, avant toute session) : seul le moteur root compare */
      if (hote ? nom.value.trim().toLowerCase() !== hote.toLowerCase() : !nom.value.trim()) { err.textContent = t('kl.cf_nom_ko'); nom.setAttribute('aria-invalid', 'true'); nom.focus(); return; }
      if (!mdp.value) { err.textContent = t('kl.cf_mdp_vide'); mdp.setAttribute('aria-invalid', 'true'); mdp.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try {
          const r = await o.run({ confirm: nom.value.trim(), password: mdp.value });
          fini = true; dl.fermer(); resoudre(r || {});
        } catch (ex) {
          if (estAnnulation(ex)) return;
          if (ex.status === 401 && SESSION_EXPIREE) { fini = true; dl.fermer(); resoudre(null); return; }
          err.textContent = texteRefus(ex);
          mdp.value = ''; mdp.focus();
        }
      });
    });
    focusDiffere(nom, dl.el);
  });
}
