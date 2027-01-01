/* SPDX-License-Identifier: AGPL-3.0-or-later
   klab — interface du portail (JavaScript sans dépendance). Appelle l'API du backend ; textes dans i18n.js (FR/EN) ;
   disposition et composants de la charte commune (charte/charte.css) : barre du haut, menu de gauche, cartes,
   tableaux, fenêtres de confirmation. Thème et langue posés avant le rendu par socle/prefs.js. */
'use strict';

/* ================================================================== API */
// Anti-CSRF : toute écriture vers /api/ porte cet en-tête (le backend refuse sinon, 403) ; un formulaire d'un
// autre site ne peut pas le poser sans requête préalable CORS, que le portail n'autorise pas.
const CSRF = { 'X-Requested-With': 'klab' };
/* langue des messages du serveur (refus, étapes, erreurs) */
const LG = { 'X-Langue': LANGUE };
const API = {
  async get(url) { return this._j(await fetch(url, { credentials: 'same-origin', headers: LG })); },
  async post(url, body) {
    return this._j(await fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...CSRF, ...LG },
      body: body ? JSON.stringify(body) : null,
    }));
  },
  async put(url, body) {
    return this._j(await fetch(url, {
      method: 'PUT', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...CSRF, ...LG },
      body: body ? JSON.stringify(body) : null,
    }));
  },
  async del(url) { return this._j(await fetch(url, { method: 'DELETE', credentials: 'same-origin', headers: { ...CSRF, ...LG } })); },
  async _j(r) {
    if (r.status === 401) { location.href = '/auth/login?next=' + encodeURIComponent(location.pathname + location.search); throw new Error('auth'); }
    let data = null; try { data = await r.json(); } catch (e) { /* réponse sans corps JSON */ }
    if (!r.ok) {
      let msg = data && (data.detail || data.message);
      if (msg && typeof msg === 'object') msg = msg.message || msg.detail || JSON.stringify(msg);
      if (Array.isArray(data && data.detail)) msg = data.detail.map(d => d.msg || JSON.stringify(d)).join(' ; ');
      const err = new Error(msg || r.statusText); err.status = r.status; err.data = data; throw err;
    }
    return data;
  },
};

/* ================================================================== outils */
const $ = (sel, r) => (r || document).querySelector(sel);
const $$ = (sel, r) => Array.from((r || document).querySelectorAll(sel));
function el(tag, attrs, html) {
  const e = document.createElement(tag);
  if (attrs) for (const k in attrs) { if (k === 'class') e.className = attrs[k]; else e.setAttribute(k, attrs[k]); }
  if (html != null) e.innerHTML = html;
  return e;
}
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function qs(k) { return new URLSearchParams(location.search).get(k); }
function montrer(e, oui) { if (e) e.hidden = !oui; }

/* Markdown minimal (contenu de confiance des fiches de lab) : ##/### titres, - listes, **gras**, `code` */
function mdLite(src) {
  const lines = String(src).split('\n'); const out = []; let inUl = false;
  const inl = s => esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/`(.+?)`/g, '<code>$1</code>');
  const closeUl = () => { if (inUl) { out.push('</ul>'); inUl = false; } };
  for (const raw of lines) {
    const tl = raw.trim();
    if (!tl) { closeUl(); continue; }
    let m;
    if ((m = tl.match(/^###\s+(.*)/))) { closeUl(); out.push('<h4>' + inl(m[1]) + '</h4>'); }
    else if ((m = tl.match(/^##\s+(.*)/))) { closeUl(); out.push('<h3>' + inl(m[1]) + '</h3>'); }
    else if ((m = tl.match(/^[-*]\s+(.*)/))) { if (!inUl) { out.push('<ul>'); inUl = true; } out.push('<li>' + inl(m[1]) + '</li>'); }
    else { closeUl(); out.push('<p>' + inl(tl) + '</p>'); }
  }
  closeUl(); return out.join('');
}

function fmtDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d)) return '—';
  return d.toLocaleString(LOCALE, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}
function fmtHeure(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return isNaN(d) ? '—' : d.toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit' });
}
function libStatut(s) { return TEXTES['st.' + s] ? t('st.' + s) : s; }
const PILL_STATUT = { ready: 'pill-ok', running: 'pill-ok', deploying: 'pill-warn', queued: 'pill-warn', destroying: 'pill-warn', error: 'pill-danger' };
function pillStatut(s) { return `<span class="pill ${PILL_STATUT[s] || ''}">${esc(libStatut(s))}</span>`; }

/* ================================================================== icônes (jeu commun, trait 1,6) */
const svg = (d, cls) => `<svg class="ico${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${d}</svg>`;
const ICO = {
  catalogue: '<rect x="3.5" y="3.5" width="7" height="7" rx="1"/><rect x="13.5" y="3.5" width="7" height="7" rx="1"/><rect x="3.5" y="13.5" width="7" height="7" rx="1"/><rect x="13.5" y="13.5" width="7" height="7" rx="1"/>',
  sessions: '<rect x="3" y="4.5" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16.5V20"/>',
  historique: '<path d="M3.5 12a8.5 8.5 0 1 0 2.5-6"/><path d="M3.5 4.5V9H8"/><path d="M12 7.5V12l3 2"/>',
  admin: '<path d="M12 3l7.5 3v5.5c0 4.4-3.1 8.3-7.5 9.5-4.4-1.2-7.5-5.1-7.5-9.5V6z"/><path d="M9 12l2 2 4-4.5"/>',
  sortir: '<path d="M9 20H5.5A1.5 1.5 0 0 1 4 18.5v-13A1.5 1.5 0 0 1 5.5 4H9"/><path d="M15.5 16.5L20 12l-4.5-4.5M20 12H9"/>',
  chevron: '<path d="M7 10l5 5 5-5"/>',
  actualiser: '<path d="M20 5v5h-5"/><path d="M19.4 14.5A8 8 0 1 1 18 7.6L20 10"/>',
  cartes: '<rect x="4" y="4" width="6.5" height="6.5" rx="1"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1"/>',
  liste: '<path d="M9 6h11M9 12h11M9 18h11"/><path d="M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.8h.01"/>',
  alerte: '<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.3h.01"/>',
  cle: '<path d="M14.5 6.5a4 4 0 0 1-5.3 5.3L4 17v3h3l5.3-5.3a4 4 0 0 0 5.3-5.3l-2.6 2.6-2.1-.5-.5-2.1z"/>',
  lecture: '<path d="M7 4.5l12 7.5-12 7.5z"/>',
  cadenas: '<rect x="5" y="11" width="14" height="9" rx="1.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  poubelle: '<path d="M4 6.5h16M9.5 6.5V4.5h5v2M6 6.5l1 13h10l1-13M10 10.5v6M14 10.5v6"/>',
  appareil: '<path d="M4 7.5h3l2-2.5h6l2 2.5h3v12H4z"/><circle cx="12" cy="13" r="3.2"/>',
  retour: '<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4.5V9h4.5"/>',
  maj: '<path d="M20.5 4v5.5H15"/><path d="M3.5 12a8.5 8.5 0 0 1 14.5-6l2.5 3.5"/><path d="M3.5 20v-5.5H9"/><path d="M20.5 12a8.5 8.5 0 0 1-14.5 6l-2.5-3.5"/>',
  envoi: '<path d="M20 15v3.5a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 18.5V15"/><path d="M7.5 8.5L12 4l4.5 4.5M12 4v11.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  crayon: '<path d="M4 20l1-4.5L15.5 5a2 2 0 0 1 3 3L8 18.5z"/><path d="M13.5 7l3 3"/>',
  copier: '<rect x="8.5" y="8.5" width="11" height="11" rx="1.5"/><path d="M15.5 8.5V5.5A1.5 1.5 0 0 0 14 4H5.5A1.5 1.5 0 0 0 4 5.5V14a1.5 1.5 0 0 0 1.5 1.5h3"/>',
  oeil: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  croix: '<path d="M6 6l12 12M18 6L6 18"/>',
  horloge: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
};
// Icônes de catégorie des labs (clé = metadata.icon de la fiche du lab)
const ICONS = {
  directory: '<circle cx="12" cy="7" r="3.2"/><path d="M5.5 20a6.5 6.5 0 0 1 13 0"/><path d="M12 10.2v3.3"/>',
  shield: '<path d="M12 2.5l7 3v5c0 4.6-3 8.6-7 10.5-4-1.9-7-5.9-7-10.5v-5z"/><path d="M9 12l2 2 4-4.5"/>',
  grid: ICO.catalogue,
  storage: '<ellipse cx="12" cy="5.5" rx="7" ry="2.8"/><path d="M5 5.5v6c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-6"/><path d="M5 11.5v6c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-6"/>',
  nodes: '<circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="19" r="2.2"/><circle cx="19" cy="19" r="2.2"/><circle cx="12" cy="12" r="2.2"/><path d="M12 7.2v2.6M10.4 13.4l-3.6 3.6M13.6 13.4l3.6 3.6"/>',
  san: '<rect x="3" y="4" width="18" height="5" rx="1"/><rect x="3" y="11" width="18" height="5" rx="1"/><path d="M8 18l-1 3M16 18l1 3M12 16.5V21"/>',
  cube: '<path d="M12 2.5l8.5 4.6v9.8L12 21.5 3.5 16.9V7.1z"/><path d="M3.6 7.2 12 11.8l8.4-4.6M12 11.8v9.7"/>',
};
const ACCENTS = ['cyan', 'magenta', 'orange', 'violet', 'green'];
function icoLab(key, accent) {
  const a = ACCENTS.includes(accent) ? accent : 'cyan';
  return `<span class="lab-ico lab-ico-${a}">${svg(ICONS[key] || ICONS.cube)}</span>`;
}

/* ================================================================== messages et fenêtres */
let _toastT = null;
function toast(msg, erreur) {
  let z = $('#toast');
  if (!z) { z = el('div', { id: 'toast', class: 'toast', role: 'status', 'aria-live': 'polite' }); document.body.appendChild(z); }
  z.textContent = msg;
  z.classList.toggle('erreur', !!erreur);
  z.hidden = false;
  clearTimeout(_toastT);
  _toastT = setTimeout(() => { z.hidden = true; }, erreur ? 7000 : 3500);
}

/* Fenêtre modale de la charte (voile + .dlg) : Échap, clic sur le voile et bouton × ferment ; focus rendu. */
function dialogue({ titre, large, pied }) {
  const precedent = document.activeElement;
  const voile = el('div', { class: 'voile voile-dlg' });
  const d = el('div', { class: 'dlg' + (large ? ' dlg-large' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-titre-' + Date.now() });
  const idTitre = d.getAttribute('aria-labelledby');
  d.innerHTML = `<div class="dlg-tete"><h2 id="${idTitre}"></h2><button type="button" class="btn-fermer" title="${esc(t('commun.fermer_echap'))}" aria-label="${esc(t('commun.fermer'))}">×</button></div>` +
    `<div class="dlg-corps"></div>${pied ? '<div class="dlg-pied"></div>' : ''}`;
  $('h2', d).textContent = titre;
  let surFermer = null;
  function echap(e) { if (e.key === 'Escape') { e.stopPropagation(); fermer(); } }
  function fermer() {
    document.removeEventListener('keydown', echap, true);
    voile.remove(); d.remove();
    document.body.classList.remove('dlg-ouvert');
    if (precedent && precedent.focus) precedent.focus();
    if (surFermer) surFermer();
  }
  voile.addEventListener('click', fermer);
  $('.btn-fermer', d).addEventListener('click', fermer);
  document.addEventListener('keydown', echap, true);
  document.body.append(voile, d);
  document.body.classList.add('dlg-ouvert');
  return { el: d, corps: $('.dlg-corps', d), pied: $('.dlg-pied', d), fermer, surFermer(fn) { surFermer = fn; } };
}

/* Confirmation avant une action : rappelle l'objet visé (en gras) ; bouton danger plein ou bouton principal. */
function confirmer({ titre, texte, objet, bouton, danger = true }) {
  return new Promise(res => {
    let reponse = false;
    const dl = dialogue({ titre });
    dl.surFermer(() => res(reponse));
    dl.corps.innerHTML =
      (objet ? `<div class="dlg-objet"><span class="dlg-objet-lib"></span><b class="dlg-objet-val"></b></div>` : '') +
      `<p class="dlg-texte"></p><div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non"></button>` +
      `<button type="button" class="btn ${danger ? 'btn-danger-plein' : 'btn-primary'}" data-r="oui"></button></div>`;
    if (objet) { $('.dlg-objet-lib', dl.corps).textContent = t('commun.objet'); $('.dlg-objet-val', dl.corps).textContent = objet; }
    $('.dlg-texte', dl.corps).textContent = texte;
    $('[data-r="non"]', dl.corps).textContent = t('commun.annuler');
    $('[data-r="oui"]', dl.corps).textContent = bouton || t('commun.confirmer');
    dl.corps.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (!b) return;
      reponse = b.dataset.r === 'oui';
      dl.fermer();
    });
    $('[data-r="non"]', dl.corps).focus();
  });
}

/* ================================================================== disposition : barre du haut et menu de gauche */
let ME = null;
const NAV = [
  { id: 'catalogue', href: 'index.html', ico: 'catalogue', cle: 'nav.catalogue' },
  { id: 'sessions', href: 'sessions.html', ico: 'sessions', cle: 'nav.sessions' },
  { id: 'historique', href: 'sessions.html#historique', ico: 'historique', cle: 'nav.historique' },
];

function navActive() {
  const p = document.body.dataset.nav;
  if (p === 'sessions' && location.hash === '#historique') return 'historique';
  return p;
}
function rendreNav() {
  const nav = $('#sidenav');
  if (!nav) return;
  const act = navActive();
  const item = n => `<a class="nav-item${n.id === act ? ' active' : ''}" href="${n.href}" data-nav-id="${n.id}"${n.id === act ? ' aria-current="page"' : ''}>${svg(ICO[n.ico])}<span>${esc(t(n.cle))}</span></a>`;
  nav.setAttribute('aria-label', t('nav.aria'));
  nav.innerHTML = `<div class="nav-group"><div class="nav-group-title">${esc(t('nav.labs'))}</div>${NAV.map(item).join('')}</div>` +
    (ME && ME.is_admin ? `<div class="nav-group"><div class="nav-group-title">${esc(t('nav.admin_groupe'))}</div>${item({ id: 'admin', href: 'admin.html', ico: 'admin', cle: 'nav.admin' })}</div>` : '');
}
/* menu d'aide : klab est un portail interne sans page publique (pas de site produit, de Prérequis, de manuel ni de
   KB sur kapsule) et le portail ne sert pas de documentation : aucune entrée, le logo reste un lien vers l'accueil.
   Une entrée = adresse https (gabarit {langue} permis), null = masquée. */
const AIDE_LIENS = { site: null, prerequis: null, documentation: null, kb: null };
function rendreTopbar() {
  const tb = $('#topbar');
  if (!tb) return;
  tb.innerHTML =
    `<a class="brand" href="index.html"><img class="logo" src="logo.svg" alt="" width="28" height="28"><span class="product">klab</span></a>` +
    `<span class="topbar-spacer"></span>` +
    `<div class="tb-user-zone"><button type="button" class="tb-user" id="tb-user" aria-haspopup="menu" aria-expanded="false" aria-controls="menu-user">` +
    `<span class="avatar" id="tb-avatar">?</span><span class="tb-ident"><span id="tb-nom">…</span><span class="tb-role" id="tb-role"></span></span>` +
    `${svg(ICO.chevron, 'chevron')}</button><div class="menu-user" id="menu-user" role="menu" hidden></div></div>`;
  if (window.KAide) window.KAide.monter($('.brand', tb), { appli: 'klab', langue: LANGUE, liens: AIDE_LIENS, defauts: false });
  const bt = $('#tb-user'), menu = $('#menu-user');
  function basculer(ouvrir) {
    const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
    menu.hidden = !ouvert;
    bt.setAttribute('aria-expanded', String(ouvert));
    if (ouvert) { const p = $('[role="menuitem"]', menu); if (p) p.focus(); }
  }
  bt.addEventListener('click', e => { e.stopPropagation(); basculer(); });
  menu.addEventListener('click', e => e.stopPropagation());
  document.addEventListener('click', () => { if (!menu.hidden) basculer(false); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !menu.hidden) { basculer(false); bt.focus(); } });
}
function remplirUtilisateur(me) {
  const nom = (me && (me.name || me.upn)) || '?';
  const role = me && me.is_admin ? t('role.admin') : t('role.utilisateur');
  const initiale = nom.replace(/^.*\\/, '').replace(/@.*/, '').charAt(0).toUpperCase() || '?';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = role;
  $('#tb-avatar').textContent = initiale;
  $('#tb-user').title = t('menu.utilisateur', { u: nom });
  const menu = $('#menu-user');
  menu.innerHTML =
    `<div class="mu-tete"><span class="avatar avatar-lg">${esc(initiale)}</span><span class="mu-ident"><b>${esc(nom)}</b><span>${esc(role)}${me && me.upn && me.upn !== nom ? ' · ' + esc(me.upn) : ''}</span></span></div>` +
    `<div class="mu-langue"><span class="mu-theme-lib">${esc(t('menu.langue'))}</span>${window.kyLangue ? kyLangue.html() : ''}</div>` +
    `<div class="mu-langue"><span class="mu-theme-lib">${esc(t('theme.titre'))}</span>${window.kyTheme ? kyTheme.html() : ''}</div>` +
    `<a class="mu-item" role="menuitem" href="/auth/logout">${svg(ICO.sortir)}${esc(t('menu.deconnexion'))}</a>`;
  if (window.kyLangue) kyLangue.brancher(menu);
  if (window.kyTheme) kyTheme.brancher(menu);
}
async function initDisposition() {
  rendreTopbar();
  rendreNav();
  try {
    ME = await API.get('/api/me');
    window.__me = ME;
    remplirUtilisateur(ME);
    rendreNav();
  } catch (e) { /* 401 : redirigé vers la connexion */ }
  window.addEventListener('hashchange', rendreNav);
}

/* ================================================================== Catalogue */
async function pageCatalog() {
  const grid = $('#labGrid');
  const state = { cat: new Set(), brand: new Set(), logic: 'or' };
  let data;
  try { data = await API.get('/api/catalog'); }
  catch (e) { grid.innerHTML = `<div class="vide">${esc(t('cat.indispo', { e: e.message }))}</div>`; return; }
  const labs = data.labs || [];

  const bandeau = $('#catalogBanner');
  if (!data.vcd_available) {
    bandeau.className = 'note note-warn';
    bandeau.innerHTML = svg(ICO.alerte) + `<span>${tHtml('cat.vcd_ko')}</span>`;
  }

  function tagsDe(lab) { return (lab.tags.categories || []).concat(lab.tags.brand ? [lab.tags.brand] : []); }
  function metaHtml(sp, court) {
    return (sp.vms ? `<span><b>${esc(sp.vms)}</b> ${esc(t('u.vm'))}</span>` : '') +
      (sp.vcpu ? `<span><b>${esc(sp.vcpu)}</b> ${esc(t('u.vcpu'))}</span>` : '') +
      (sp.ram_gb ? `<span><b>${esc(sp.ram_gb)}</b> ${esc(t(court ? 'u.go_court' : 'u.ram'))}</span>` : '') +
      (sp.lease_h ? `<span>${court ? '' : esc(t('u.duree')) + ' '}<b>${esc(t('u.h', { h: sp.lease_h }))}</b></span>` : '');
  }
  const badgeMaint = () => `<span class="pill pill-warn" title="${esc(t('cat.maintenance_t'))}">${svg(ICO.cle)}${esc(t('cat.maintenance'))}</span>`;
  const lienOuvrir = (lab, cls) => `<a href="lab.html?lab=${encodeURIComponent(lab.lab_id)}" class="btn btn-primary ${cls || ''}">${esc(t('commun.ouvrir'))}</a>`;

  function card(lab) {
    const sp = lab.specs || {};
    const art = el('article', { class: 'lab-card' + (lab.maintenance ? ' is-maint' : '') });
    art.innerHTML =
      `<div class="lab-card-top">${icoLab(lab.icon, lab.accent)}<div class="lab-card-titre"><h3>${esc(lab.title)}</h3><div class="lab-cat">${esc(lab.category_label || '')}</div></div>${lab.maintenance ? badgeMaint() : ''}</div>` +
      `<p class="lab-desc">${esc(lab.short)}</p>` +
      `<div class="lab-meta">${metaHtml(sp)}</div>` +
      `<div class="lab-tags">${tagsDe(lab).map(x => `<span class="mini-tag">${esc(x)}</span>`).join('')}</div>` +
      `<div class="lab-card-actions">${lienOuvrir(lab, 'btn-block')}</div>`;
    return art;
  }
  // Ligne compacte (mode liste) : mêmes données que la carte, même lien d'action.
  function row(lab) {
    const sp = lab.specs || {};
    const art = el('article', { class: 'lab-row' + (lab.maintenance ? ' is-maint' : '') });
    art.innerHTML =
      `<div class="lab-row-main">${icoLab(lab.icon, lab.accent)}<div class="lab-row-txt"><h3>${esc(lab.title)}</h3><div class="lab-cat">${esc(lab.category_label || '')}</div></div>${lab.maintenance ? badgeMaint() : ''}</div>` +
      `<div class="lab-meta">${metaHtml(sp, true)}</div>` +
      `<div class="lab-tags">${tagsDe(lab).slice(0, 3).map(x => `<span class="mini-tag">${esc(x)}</span>`).join('')}</div>` +
      `<div class="lab-row-action">${lienOuvrir(lab, 'btn-sm')}</div>`;
    return art;
  }

  // Mode d'affichage mémorisé dans le navigateur (défaut : cartes).
  const VIEW_KEY = 'klab.catalogView';
  let view = 'cards';
  try { view = localStorage.getItem(VIEW_KEY) === 'list' ? 'list' : 'cards'; } catch (e) { /* stockage indisponible */ }
  function setView(v) { try { localStorage.setItem(VIEW_KEY, v); } catch (e) { /* stockage indisponible */ } }

  function renderChips(boxId, group) {
    const box = document.getElementById(boxId); box.innerHTML = '';
    const counts = {};
    labs.forEach(l => {
      const vals = group === 'cat' ? (l.tags.categories || []) : (l.tags.brand ? [l.tags.brand] : []);
      vals.forEach(v => { counts[v] = (counts[v] || 0) + 1; });
    });
    Object.keys(counts).sort().forEach(tag => {
      const b = el('button', { type: 'button', class: 'tag-chip', 'aria-pressed': 'false' }, `${esc(tag)} <span class="tcount">${counts[tag]}</span>`);
      b.addEventListener('click', () => {
        const on = b.getAttribute('aria-pressed') === 'true';
        b.setAttribute('aria-pressed', on ? 'false' : 'true');
        if (on) state[group].delete(tag); else state[group].add(tag);
        apply();
      });
      box.appendChild(b);
    });
  }
  function matches(l) {
    const sel = Array.from(state.cat).concat(Array.from(state.brand));
    if (!sel.length) return true;
    const tags = tagsDe(l);
    return state.logic === 'and' ? sel.every(x => tags.includes(x)) : sel.some(x => tags.includes(x));
  }
  function apply() {
    grid.innerHTML = '';
    grid.classList.toggle('is-list', view === 'list');
    let n = 0;
    const make = view === 'list' ? row : card;
    labs.forEach(l => { if (matches(l)) { grid.appendChild(make(l)); n++; } });
    $('#matchCount').innerHTML = tHtml(n > 1 ? 'cat.compte_n' : 'cat.compte_1', { n });
    if (!n) grid.appendChild(el('div', { class: 'vide catalog-empty' }, esc(t(labs.length ? 'cat.aucun' : 'cat.vide'))));
    $('#clearFilters').disabled = (state.cat.size + state.brand.size) === 0;
  }
  $('#clearFilters').addEventListener('click', () => {
    state.cat.clear(); state.brand.clear();
    $$('.tag-chip').forEach(b => b.setAttribute('aria-pressed', 'false'));
    apply();
  });
  $$('#filterLogic button').forEach(b => b.addEventListener('click', () => {
    state.logic = b.dataset.logic;
    $$('#filterLogic button').forEach(x => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    apply();
  }));
  const vt = $('#viewToggle');
  $$('button', vt).forEach(b => {
    const on = b.dataset.view === view;
    b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on));
    b.addEventListener('click', () => {
      if (view === b.dataset.view) return;
      view = b.dataset.view; setView(view);
      $$('button', vt).forEach(x => { const o = x.dataset.view === view; x.classList.toggle('on', o); x.setAttribute('aria-pressed', String(o)); });
      apply();
    });
  });
  renderChips('catChips', 'cat');
  renderChips('brandChips', 'brand');
  apply();
}

/* ================================================================== Fiche lab */
async function pageLab() {
  const labId = qs('lab');
  let lab;
  try { lab = await API.get('/api/catalog/' + encodeURIComponent(labId)); }
  catch (e) {
    $('#labDetail').innerHTML = `<div class="card"><div class="vide">${esc(t('lab.indispo', { e: e.message }))}</div></div>`;
    return;
  }
  document.title = lab.title + ' — klab';
  $('#labTitle').textContent = lab.title;
  $('#labCrumb').textContent = lab.title;
  $('#labSub').innerHTML = tHtml('lab.sub', { cat: lab.category_label || '', id: lab.lab_id });
  const sp = lab.specs || {};
  $('#labIco').innerHTML = icoLab(lab.icon, lab.accent);
  $('#labDesc').textContent = lab.description || lab.short || '';
  $('#labChips').innerHTML = (lab.chips || []).map(c => `<span class="chip">${esc(c)}</span>`).join('');
  $('#labSpecs').innerHTML =
    [['lab.k_categorie', lab.category_label], ['lab.k_vms', sp.vms], ['lab.k_vcpu', sp.vcpu],
     ['lab.k_ram', sp.ram_gb ? t('u.go', { n: sp.ram_gb }) : null], ['lab.k_stockage', sp.storage_gb ? t('u.go', { n: sp.storage_gb }) : null],
     ['lab.k_duree', sp.lease_h ? t('u.heures', { h: sp.lease_h }) : null], ['lab.k_acces', t('lab.v_acces')], ['lab.k_rebond', t('lab.v_rebond')]]
      .filter(r => r[1] != null && r[1] !== '')
      .map(r => `<li><span class="k">${esc(t(r[0]))}</span><span class="v">${esc(r[1])}</span></li>`).join('');

  const btn = $('#startBtn');
  const isAdmin = !!(ME && ME.is_admin);
  let maint = !!lab.maintenance;

  // Bandeau « En maintenance » : visible par tous (donnée du backend).
  function renderMaint() {
    const banner = $('#maintBanner');
    montrer(banner, maint);
    if (maint) banner.innerHTML = svg(ICO.cle) + `<span>${tHtml(isAdmin ? 'lab.maint_bandeau_admin' : 'lab.maint_bandeau')}</span>`;
    // Démarrer : désactivé pour un utilisateur quand le lab est en maintenance.
    if (maint && !isAdmin) {
      btn.disabled = true;
      btn.innerHTML = svg(ICO.cadenas) + esc(t('lab.en_maintenance'));
    } else {
      btn.disabled = false;
      btn.innerHTML = svg(ICO.lecture) + esc(t('lab.demarrer'));
    }
    const mt = $('#maintToggle');
    if (mt) {
      mt.textContent = maint ? t('lab.maint_retirer') : t('lab.maint_mettre');
      mt.classList.toggle('btn-danger', !maint);
    }
  }

  // Bascule de maintenance : rendue seulement pour un administrateur.
  if (isAdmin) {
    montrer($('#maintAdmin'), true);
    const mt = $('#maintToggle');
    mt.addEventListener('click', async () => {
      const target = !maint;
      if (target && !(await confirmer({ titre: t('conf.maint_titre'), objet: lab.title, texte: t('conf.maint_texte'), bouton: t('conf.maint_bouton') }))) return;
      mt.disabled = true; const prev = mt.textContent; mt.textContent = '…';
      try {
        const r = await API.post('/api/admin/labs/' + encodeURIComponent(lab.lab_id) + '/maintenance', { on: target });
        maint = !!r.maintenance; renderMaint();
      } catch (e) {
        toast(t('commun.echec', { e: e.message }), true); mt.textContent = prev;
      } finally { mt.disabled = false; }
    });
  }
  renderMaint();

  btn.addEventListener('click', async () => {
    if (btn.disabled) return;
    btn.disabled = true; btn.textContent = t('lab.demarrage');
    try {
      const s = await API.post('/api/sessions', { lab_id: lab.lab_id });
      location.href = 'lab-running.html?sid=' + encodeURIComponent(s.id);
    } catch (e) {
      if (e.status === 409 && e.data && e.data.detail && e.data.detail.session) {
        const sid = e.data.detail.session.id;
        if (await confirmer({ titre: t('conf.actif_titre'), texte: t('conf.actif_texte'), bouton: t('conf.actif_bouton'), danger: false })) {
          location.href = 'lab-running.html?sid=' + encodeURIComponent(sid); return;
        }
      } else if (e.status === 423) {
        maint = true; toast(t('lab.err_423'), true);
      } else { toast(t('lab.err_demarrer', { e: e.message }), true); }
      renderMaint();
    }
  });
}

/* ================================================================== Lab actif */
async function pageRunning() {
  let sid = qs('sid');
  const cfg = await API.get('/api/config');
  if (!sid) {
    const cur = await API.get('/api/sessions/current');
    if (cur.session) sid = cur.session.id; else { location.href = 'index.html'; return; }
  }
  const intervalle = cfg.thumb_interval_s || 10;
  $('#liveBadge').textContent = t('thumb.live', { s: intervalle });
  let labReady = false, accessLoaded = false, thumbTimer = null, docLoaded = false;

  async function loadDoc(labId) {
    if (docLoaded || !labId) return;
    docLoaded = true;
    try {
      const lab = await API.get('/api/catalog/' + encodeURIComponent(labId));
      const parts = [];
      if (lab.description) parts.push(`<p class="doc-desc">${esc(lab.description)}</p>`);
      if (lab.chips && lab.chips.length) parts.push(`<div class="chips">${lab.chips.map(c => `<span class="chip">${esc(c)}</span>`).join('')}</div>`);
      $('#docBody').innerHTML = parts.join('');
      montrer($('#docZone'), parts.length > 0);
      if (lab.specs && Object.keys(lab.specs).length) {
        $('#specsBody').innerHTML = Object.entries(lab.specs).map(([k, v]) =>
          `<div class="kpi"><div class="top">${esc(TEXTES['spec.' + k] ? t('spec.' + k) : k)}</div><div class="big">${esc(String(v))}</div></div>`).join('');
        montrer($('#specsZone'), true);
      }
      if (lab.documentation) {
        $('#guideBody').innerHTML = `<div class="doc-md">${mdLite(lab.documentation)}</div>`;
        montrer($('#guideZone'), true);
        $('#runCols').classList.add('avec-guide');
      }
    } catch (e) { docLoaded = false; /* nouvel essai au prochain message */ }
  }

  function fmtClock(sec) {
    if (sec == null) return '--:--:--';
    if (sec < 0) sec = 0;
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    return [h, m, s].map(x => String(x).padStart(2, '0')).join(':');
  }
  function bandeau(cle, p, genre) {
    const b = $('#queueBanner');
    b.className = 'note' + (genre ? ' note-' + genre : '');
    b.innerHTML = svg(genre ? ICO.alerte : ICO.info) + '<span></span>';
    $('span', b).textContent = t(cle, p);
  }

  function render(d) {
    const pret = d.status === 'ready' || d.status === 'running';
    document.title = (d.lab_title || d.lab_id) + ' — klab';
    $('#runTitle').textContent = d.lab_title || d.lab_id;
    loadDoc(d.lab_id);
    $('#runSub').textContent = t('run.session', { id: String(d.id).slice(0, 8) });
    montrer($('#runRight'), pret);
    montrer($('#snapRow'), pret);
    // Actions administrateur (Windows Update, capture) : administrateur et lab prêt.
    montrer($('#adminRow'), pret && !!(ME && ME.is_admin));

    const prep = $('#prepView'), ready = $('#readyView');
    const lbl = $('#prepLabel');
    if (d.status === 'queued') {
      montrer(prep, true); montrer(ready, false);
      lbl.textContent = t('run.file'); lbl.className = 'etat-lib warn-txt'; $('#statusDot').className = 'point pause';
      $('#pct').textContent = d.queue_position ? t('run.position', { n: d.queue_position }) : '…';
      $('#fill').style.width = '4%';
      $('#progressTrack').setAttribute('aria-valuenow', '0');
      bandeau('run.b_file');
    } else if (d.status === 'deploying') {
      montrer(prep, true); montrer(ready, false);
      lbl.textContent = t('run.prep'); lbl.className = 'etat-lib warn-txt'; $('#statusDot').className = 'point reco';
      $('#pct').textContent = d.progress + ' %';
      $('#fill').style.width = Math.max(d.progress, 4) + '%';
      $('#progressTrack').setAttribute('aria-valuenow', String(d.progress || 0));
      $('#stepLabel').textContent = d.step || t('run.etape_defaut');
      bandeau('run.b_prep');
    } else if (pret) {
      montrer(prep, false); montrer(ready, true);
      labReady = true;
      $('#clock').textContent = fmtClock(d.lease_remaining_s);
      bandeau('run.b_pret');
      if (!accessLoaded) { accessLoaded = true; loadAccess(); startThumb(); }
    } else if (d.status === 'error') {
      montrer(prep, true); montrer(ready, false);
      lbl.textContent = t('run.erreur'); lbl.className = 'etat-lib danger-txt'; $('#statusDot').className = 'point ko';
      montrer($('#progressWrap'), false);
      bandeau('run.b_echec', { e: d.error || t('run.erreur_inconnue') }, 'danger');
      stopThumb(); closeStream();   // état terminal : plus de vignette ni de flux d'événements
    } else if (d.status === 'destroyed' || d.status === 'destroying') {
      bandeau(d.status === 'destroying' ? 'run.b_destruction' : 'run.b_detruit', null, 'warn');
      stopThumb();   // plus de vignette dès la destruction
      if (d.status === 'destroyed') { closeStream(); setTimeout(() => { location.href = 'index.html'; }, 1500); }
    }
  }

  async function loadAccess() {
    try {
      const a = await API.get('/api/sessions/' + sid + '/access');
      const tb = $('#accessBody'); tb.innerHTML = '';
      a.access.forEach(r => {
        const tr = el('tr');
        const protoCls = { RDP: 'proto-rdp', SSH: 'proto-ssh', HTTPS: 'proto-https' }[r.access_proto] || '';
        tr.innerHTML =
          `<td><span class="vm-role${r.vm_role === 'rebond' ? ' role-rebond' : ''}">${esc(r.vm_role === 'rebond' ? t('col.rebond').toLowerCase() : r.vm_role)}</span></td>` +
          `<td>${esc(r.vm_name)}</td>` +
          `<td>${r.ip ? `<button type="button" class="cp mono" data-copy="${esc(r.ip)}">${esc(r.ip)}</button>` : '—'}</td>` +
          `<td>${r.access_user ? `<button type="button" class="cp mono" data-copy="${esc(r.access_user)}">${esc(r.access_user)}</button>` : '—'}</td>` +
          `<td><span class="pwd mono" data-pwd="${esc(r.access_pwd)}"><span class="mask" aria-label="${esc(t('acc.masque'))}">••••••••••</span></span></td>` +
          `<td><span class="proto ${protoCls}">${esc(r.access_proto || '')}</span></td>` +
          `<td class="num"><button type="button" class="btn btn-ghost btn-sm cp-btn" title="${esc(t('acc.copier_mdp'))}" aria-label="${esc(t('acc.copier_mdp'))} — ${esc(r.vm_name)}" data-copy="${esc(r.access_pwd)}">${svg(ICO.copier)}</button></td>`;
        tb.appendChild(tr);
      });
      wireCopy();
      montrer($('#accessZone'), true);
    } catch (e) { /* zone laissée masquée */ }
  }

  function startThumb() {
    const img = $('#thumbImg');
    function tick() { img.src = '/api/sessions/' + sid + '/thumbnail?t=' + Date.now(); }
    tick();
    thumbTimer = setInterval(tick, intervalle * 1000);
  }
  function stopThumb() { if (thumbTimer) { clearInterval(thumbTimer); thumbTimer = null; } }
  function closeStream() { try { if (window.__ev) window.__ev.close(); } catch (e) { /* déjà fermé */ } }

  function ouvrirRdp() {
    if (!labReady) return;
    window.open('rdp-window.html?sid=' + encodeURIComponent(sid), 'klab-rdp-' + sid,
      'width=1300,height=850,menubar=no,toolbar=no,location=no,status=no');
  }
  $('#thumb').addEventListener('click', ouvrirRdp);
  $('#thumb').addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); ouvrirRdp(); } });
  $('#togglePwd').addEventListener('click', e => togglePwd(e.currentTarget));

  $('#destroyBtn').addEventListener('click', async () => {
    if (!(await confirmer({ titre: t('conf.detruire_titre'), objet: $('#runTitle').textContent, texte: t('conf.detruire_texte'), bouton: t('conf.detruire_bouton') }))) return;
    try { await API.del('/api/sessions/' + sid); } catch (e) { toast(t('commun.erreur', { e: e.message }), true); }
  });

  // --- Snapshots de la vApp : créer / revenir / supprimer. Mêmes contrôles d'accès que « Détruire » côté backend ;
  // revenir et supprimer passent par une confirmation. Boutons désactivés pendant la tâche VCD, retour dans #snapFeedback.
  const snapBtns = ['snapCreateBtn', 'snapRevertBtn', 'snapDeleteBtn'].map(id => document.getElementById(id));
  function retour(zone, msg, cls) { zone.textContent = msg || ''; zone.className = 'retour' + (cls ? ' ' + cls : ''); }
  function snapSetBusy(busy, msg, cls) {
    snapBtns.forEach(b => { b.disabled = busy; });
    retour($('#snapFeedback'), msg, cls);
  }
  async function snapAction(url, pending, done, body) {
    snapSetBusy(true, pending, 'pending');
    try { await API.post(url, body || null); snapSetBusy(false, done, 'ok'); }
    catch (e) { snapSetBusy(false, t('commun.echec', { e: e.message }), 'err'); }
  }
  $('#snapCreateBtn').addEventListener('click', () =>
    snapAction('/api/sessions/' + sid + '/snapshot', t('snap.en_creation'), t('snap.cree'), { description: t('snap.description', { d: new Date().toISOString() }) }));
  $('#snapRevertBtn').addEventListener('click', async () => {
    if (!(await confirmer({ titre: t('conf.revert_titre'), objet: $('#runTitle').textContent, texte: t('conf.revert_texte'), bouton: t('conf.revert_bouton') }))) return;
    snapAction('/api/sessions/' + sid + '/snapshot/revert', t('snap.en_retour'), t('snap.retabli'));
  });
  $('#snapDeleteBtn').addEventListener('click', async () => {
    if (!(await confirmer({ titre: t('conf.snapdel_titre'), objet: $('#runTitle').textContent, texte: t('conf.snapdel_texte'), bouton: t('conf.snapdel_bouton') }))) return;
    snapAction('/api/sessions/' + sid + '/snapshot/delete', t('snap.en_suppression'), t('snap.supprime'));
  });

  // --- Capture vers le catalogue (administrateur) : éteint la vApp, régénère le modèle du même nom puis détruit
  // l'instance. Action longue attendue en direct par l'API ; bouton désactivé, retour dans #captureFeedback.
  const captureBtn = $('#captureBtn');
  captureBtn.addEventListener('click', async () => {
    if (!(await confirmer({ titre: t('conf.capture_titre'), objet: $('#runTitle').textContent, texte: t('conf.capture_texte'), bouton: t('conf.capture_bouton') }))) return;
    captureBtn.disabled = true;
    retour($('#captureFeedback'), t('cap.en_cours'), 'pending');
    try {
      const r = await API.post('/api/sessions/' + sid + '/capture', null);
      retour($('#captureFeedback'), t('cap.ok', { m: r.template || '' }), 'ok');
    } catch (e) {
      captureBtn.disabled = false;
      retour($('#captureFeedback'), t('commun.echec', { e: e.message }), 'err');
    }
  });

  // --- Windows Update (administrateur) : VM Windows de la vApp mises à jour par les opérations invité vCenter.
  const updWinBtn = $('#updateWinBtn');
  updWinBtn.addEventListener('click', async () => {
    if (!(await confirmer({ titre: t('conf.updwin_titre'), objet: $('#runTitle').textContent, texte: t('conf.updwin_texte'), bouton: t('conf.updwin_bouton'), danger: false }))) return;
    updWinBtn.disabled = true;
    retour($('#updateWinFeedback'), t('upd.en_cours'), 'pending');
    try {
      const r = await API.post('/api/sessions/' + sid + '/update-windows', null);
      const parts = (r.updated || []).map(v => v.vm + (LANGUE === 'en' ? ': ' : ' : ') + v.message);
      if (r.skipped && r.skipped.length) parts.push(t('upd.ignorees', { l: r.skipped.join(', ') }));
      const txt = parts.length ? parts.join(' · ') : (r.message || t('upd.aucune'));
      const anyErr = (r.updated || []).some(v => v.state === 'error' || v.state === 'timeout');
      retour($('#updateWinFeedback'), txt, anyErr ? 'err' : 'ok');
    } catch (e) {
      retour($('#updateWinFeedback'), t('commun.echec', { e: e.message }), 'err');
    } finally { updWinBtn.disabled = false; }
  });

  // Flux d'événements de progression (SSE)
  const ev = new EventSource('/api/sessions/' + sid + '/events?langue=' + LANGUE, { withCredentials: true });
  window.__ev = ev;
  ev.onmessage = (m) => { try { render(JSON.parse(m.data)); } catch (e) { console.error(e); } };
  ev.addEventListener('gone', () => { location.href = 'index.html'; });
  ev.onerror = () => { /* EventSource se reconnecte seul */ };
}

/* Afficher / masquer et copier (accès aux machines) */
function wireCopy() {
  $$('.cp').forEach(e => {
    if (e.__w) return; e.__w = 1; e.title = t('acc.copier');
    e.addEventListener('click', () => copyVal(e.dataset.copy, e));
  });
  $$('.cp-btn').forEach(b => {
    if (b.__w) return; b.__w = 1;
    b.addEventListener('click', () => copyVal(b.dataset.copy, b));
  });
}
function copyVal(v, e) {
  if (navigator.clipboard) navigator.clipboard.writeText(v).then(() => toast(t('acc.copie')), () => {});
  if (e) { e.classList.add('copied'); setTimeout(() => e.classList.remove('copied'), 900); }
}
function togglePwd(btn) {
  const show = btn.dataset.on !== '1'; btn.dataset.on = show ? '1' : '0';
  btn.setAttribute('aria-pressed', String(show));
  $('span', btn).textContent = show ? t('acc.masquer') : t('acc.afficher');
  $$('.pwd').forEach(p => {
    const m = $('.mask', p);
    m.textContent = show ? p.dataset.pwd : '••••••••••';
    if (show) m.removeAttribute('aria-label'); else m.setAttribute('aria-label', t('acc.masque'));
  });
}

/* ================================================================== Mes sessions et historique */
const SESSION_ACTIVE = new Set(['queued', 'deploying', 'ready', 'running']);

async function pageSessions() {
  function vue() {
    const hist = location.hash === '#historique';
    document.title = t(hist ? 'titre.historique' : 'titre.sessions') + ' — klab';
    $('#sessTitre').textContent = t(hist ? 'hist.titre' : 'sess.titre');
    $('#sessSub').textContent = t(hist ? 'hist.sub' : 'sess.sub');
    montrer($('#encours'), !hist);
    montrer($('#historique'), hist);
  }
  async function refresh() {
    let data;
    try { data = await API.get('/api/sessions'); }
    catch (e) {
      $('#sessActive').innerHTML = `<tr><td colspan="7" class="vide danger-txt">${esc(e.message)}</td></tr>`;
      return;
    }
    const sessions = data.sessions || [];
    fillRows('sessActive', sessions.filter(s => SESSION_ACTIVE.has(s.status)), true, 'sess.aucune', 7);
    fillRows('sessHistory', sessions.filter(s => !SESSION_ACTIVE.has(s.status)), false, 'hist.aucune', 6);
  }
  function row(s, withAction) {
    const tr = el('tr');
    const end = SESSION_ACTIVE.has(s.status) ? s.lease_end : s.destroyed_at;
    tr.innerHTML =
      `<td>${esc(s.lab_title || s.lab_id)}</td>` +
      `<td>${pillStatut(s.status)}</td>` +
      `<td>${s.vapp_name ? `<code>${esc(s.vapp_name)}</code>` : '—'}</td>` +
      `<td class="mono">${esc(s.rebond_ip || '—')}</td>` +
      `<td>${fmtDateTime(s.created_at)}</td>` +
      `<td>${fmtDateTime(end)}</td>` +
      (withAction ? `<td class="num"><a class="btn btn-primary btn-sm" href="lab-running.html?sid=${encodeURIComponent(s.id)}">${esc(t('commun.ouvrir'))}</a></td>` : '');
    return tr;
  }
  function fillRows(tbodyId, list, withAction, cleVide, cols) {
    const tb = document.getElementById(tbodyId); tb.innerHTML = '';
    if (!list.length) { tb.innerHTML = `<tr><td colspan="${cols}" class="vide">${esc(t(cleVide))}</td></tr>`; return; }
    list.forEach(s => tb.appendChild(row(s, withAction)));
  }
  window.addEventListener('hashchange', vue);
  vue();
  $('#sessRefresh').addEventListener('click', refresh);
  await refresh();
  setInterval(refresh, 8000);
}

/* ================================================================== Administration */
async function pageAdmin() {
  async function refresh() {
    let ov, ss, ce;
    try { ov = await API.get('/api/admin/overview'); ss = await API.get('/api/admin/sessions'); ce = await API.get('/api/admin/rebond-certs'); }
    catch (e) {
      $('#adminMain').innerHTML = `<div class="card"><div class="vide">${esc(e.status === 403 ? t('adm.refuse') : e.message)}</div></div>`;
      return false;
    }
    $('#kpiActive').innerHTML = `${esc(ov.active_labs)}<span class="unite">/ ${esc(ov.max_active_labs)}</span>`;
    $('#kpiActiveSub').textContent = t('kpi.actifs_sub', { max: ov.max_active_labs });
    const pct = ov.max_active_labs ? Math.min(100, Math.round(ov.active_labs / ov.max_active_labs * 100)) : 0;
    $('#kpiActiveBar').style.width = pct + '%';
    $('#kpiActiveTrack').setAttribute('aria-valuenow', String(pct));
    $('#kpiActiveBar').classList.toggle('plein', pct >= 100);
    $('#kpiQueued').textContent = ov.queued;

    const ab = $('#adminSessions'); ab.innerHTML = '';
    ss.sessions.forEach(s => ab.appendChild(sessionRow(s)));
    if (!ss.sessions.length) ab.innerHTML = `<tr><td colspan="8" class="vide">${esc(t('adm.aucune_session'))}</td></tr>`;
    const qb = $('#adminQueue'); qb.innerHTML = '';
    ss.queue.forEach((s, i) => qb.appendChild(queueRow(s, i + 1)));
    if (!ss.queue.length) qb.innerHTML = `<tr><td colspan="5" class="vide">${esc(t('adm.file_vide'))}</td></tr>`;
    $('#adminCertsCarte').hidden = !ce.approbations.length;
    $('#adminCerts').innerHTML = ce.approbations.map(a =>
      `<tr><td>${esc(fmtDateTime(a.le))}</td><td>${esc(a.auteur)}</td><td>${esc(a.user_upn)}</td><td>${esc(a.lab_id)}</td>` +
      `<td class="mono">${esc(a.rebond_ip || '—')}</td><td class="mono empreinte">${esc(a.nouvelle)}</td></tr>`).join('');
    wireCopy();
    return true;
  }
  // Certificat du rebond différent de celui relevé au déploiement : les deux empreintes sont montrées avant d'approuver.
  async function approuverCertificat(s) {
    const c = s.certificat_refuse;
    if (!(await confirmer({ titre: t('conf.cert_titre'), objet: s.user_upn + ' — ' + (s.lab_title || s.lab_id) + ' — ' + s.rebond_ip,
      texte: t('conf.cert_texte', { connue: c.connue, recue: c.recue }), bouton: t('conf.cert_bouton') }))) return;
    try { await API.post('/api/admin/sessions/' + s.id + '/rebond-cert', { empreinte: c.recue }); toast(t('adm.cert_fait')); }
    catch (e) { toast(t('commun.echec', { e: e.message }), true); }
    refresh();
  }
  function sessionRow(s) {
    const tr = el('tr');
    tr.innerHTML =
      `<td>${esc(s.user_upn)}</td><td>${esc(s.lab_title || s.lab_id)}</td>` +
      `<td>${s.vapp_name ? `<button type="button" class="cp mono" data-copy="${esc(s.vapp_name)}">${esc(s.vapp_name)}</button>` : '—'}</td>` +
      `<td><span class="mono">${esc(s.rebond_ip || '—')}</span>` +
      (s.certificat_refuse ? ` <button type="button" class="btn btn-sm cert-change" title="${esc(t('adm.cert_t'))}">${esc(t('adm.cert'))}</button>` : '') +
      `</td><td>${pillStatut(s.status)}</td>` +
      `<td>${fmtHeure(s.created_at)}</td><td>${fmtHeure(s.lease_end)}</td>` +
      `<td class="num"><button type="button" class="btn btn-danger btn-sm">${esc(t('adm.detruire'))}</button></td>`;
    if (s.certificat_refuse) $('.cert-change', tr).addEventListener('click', () => approuverCertificat(s));
    $('button.btn-danger', tr).addEventListener('click', async () => {
      if (!(await confirmer({ titre: t('conf.adm_detruire_titre'), objet: s.user_upn + ' — ' + (s.lab_title || s.lab_id), texte: t('conf.adm_detruire_texte'), bouton: t('conf.detruire_bouton') }))) return;
      try { await API.del('/api/admin/sessions/' + s.id); refresh(); } catch (e) { toast(t('commun.echec', { e: e.message }), true); }
    });
    return tr;
  }
  function queueRow(s, pos) {
    const tr = el('tr');
    const since = s.created_at ? Math.max(0, Math.round((Date.now() - new Date(s.created_at)) / 60000)) : 0;
    tr.innerHTML = `<td class="num">${pos}</td><td>${esc(s.user_upn)}</td><td>${esc(s.lab_title || s.lab_id)}</td><td>${esc(t('u.min', { n: since }))}</td>` +
      `<td class="num"><button type="button" class="btn btn-danger btn-sm">${esc(t('adm.retirer'))}</button></td>`;
    $('button', tr).addEventListener('click', async () => {
      if (!(await confirmer({ titre: t('conf.retirer_titre'), objet: s.user_upn + ' — ' + (s.lab_title || s.lab_id), texte: t('conf.retirer_texte'), bouton: t('conf.retirer_bouton') }))) return;
      try { await API.del('/api/admin/sessions/' + s.id); refresh(); } catch (e) { toast(t('commun.echec', { e: e.message }), true); }
    });
    return tr;
  }
  $('#adminRefresh').addEventListener('click', refresh);
  if (!(await refresh())) return;
  setInterval(refresh, 5000);
  try { await initLabEditor(); } catch (e) { console.error('éditeur de labs', e); }
}

/* ---------- Administration : édition et création de labs ---------- */
async function initLabEditor() {
  const modal = $('#labModal');
  const voile = $('#labVoile');
  const form = $('#labForm');
  const errBox = $('#labFormErr');
  const boxList = $('#boxList');
  const tpl = $('#boxRowTpl');
  const rebondTpl = $('#rebondRowTpl');
  let meta = { known: { accents: [], icons: [], protos: [], spec_keys: [] }, templates: [] };
  let editingId = null;   // null = création
  let precedent = null;
  const SPECS = ['vms', 'vcpu', 'ram_gb', 'storage_gb', 'lease_h'];

  function opt(sel, values, cur) {
    sel.innerHTML = values.map(v => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(v)}</option>`).join('');
  }
  function setField(name, val) { const e = form.elements[name]; if (e) e.value = (val == null ? '' : val); }
  function g(name) { return form.elements[name] ? form.elements[name].value.trim() : ''; }

  function newBox(b) {
    b = b || {};
    const node = tpl.content.firstElementChild.cloneNode(true);
    appliquerI18n(node);
    $('.b-role', node).value = b.vm_role || '';
    $('.b-name', node).value = b.vm_name || '';
    $('.b-ip', node).value = b.ip || '';
    $('.b-user', node).value = b.access_user || '';
    opt($('.b-proto', node), meta.known.protos.length ? meta.known.protos : ['RDP', 'SSH', 'HTTPS'], (b.access_proto || 'RDP'));
    $('.b-pwdenv', node).value = b.pwd_env || '';
    // Mot de passe littéral `pwd` : conservé sans jamais l'afficher (hors formulaire).
    if (!b.pwd_env && b.pwd) node._pwd = b.pwd;
    $('.box-del', node).addEventListener('click', () => node.remove());
    boxList.appendChild(node);
    return node;
  }
  // Ligne rebond : fixe, non supprimable, toujours en première position. Nom, utilisateur et mot de passe
  // modifiables (rebond_name / rebond_user / rebond_pass) ; rôle et protocole fixes, IP relue depuis VCD.
  function renderRebondRow(lab) {
    const node = rebondTpl.content.firstElementChild.cloneNode(true);
    appliquerI18n(node);
    $('.rb-name', node).value = lab.rebond_name || '';
    $('.rb-user', node).value = lab.rebond_user || '';
    $('.rb-pass', node).value = lab.rebond_pass || '';
    boxList.appendChild(node);
    return node;
  }

  function echap(e) { if (e.key === 'Escape') { e.stopPropagation(); closeModal(); } }
  function openModal(titre) {
    precedent = document.activeElement;
    errBox.hidden = true; errBox.textContent = '';
    $('#labModalTitle').textContent = titre;
    modal.hidden = false; voile.hidden = false;
    document.body.classList.add('dlg-ouvert');
    document.addEventListener('keydown', echap, true);
    $('#labModalBody').scrollTop = 0;
    const premier = form.elements.lab_id.readOnly ? form.elements.title : form.elements.lab_id;
    setTimeout(() => premier.focus(), 30);
  }
  function closeModal() {
    modal.hidden = true; voile.hidden = true;
    document.body.classList.remove('dlg-ouvert');
    document.removeEventListener('keydown', echap, true);
    if (precedent && precedent.focus) precedent.focus();
  }

  function fillForm(lab) {
    form.reset(); boxList.innerHTML = '';
    // L'état de maintenance n'est pas un champ du formulaire (il a son bouton) : conservé pour l'enregistrement.
    form.dataset.maintenance = lab.maintenance ? '1' : '';
    opt(form.elements.icon, meta.known.icons.length ? meta.known.icons : ['cube'], lab.icon || 'cube');
    opt(form.elements.accent, meta.known.accents.length ? meta.known.accents : ['cyan'], lab.accent || 'cyan');
    setField('lab_id', lab.lab_id || ''); setField('title', lab.title || '');
    setField('category_label', lab.category_label || ''); setField('brand', lab.brand || '');
    setField('wallpaper', lab.wallpaper || 'generic');
    setField('categories', (lab.categories || []).join(', '));
    setField('chips', (lab.chips || []).join(', '));
    setField('groups', (lab.groups || (lab.group ? [lab.group] : [])).join(', '));
    setField('rebond_domain', lab.rebond_domain || '');
    const sp = lab.specs || {};
    SPECS.forEach(k => setField('spec_' + k, sp[k]));
    setField('short', lab.short || ''); setField('description', lab.description || '');
    setField('documentation', lab.documentation || '');
    // Ligne rebond fixe en premier, puis les box internes du plan d'accès.
    renderRebondRow(lab);
    (lab.access_plan || []).forEach(newBox);
  }

  function collect() {
    const specs = {};
    SPECS.forEach(k => { const v = g('spec_' + k); if (v !== '') specs[k] = Number(v); });
    const list = s => s.split(',').map(x => x.trim()).filter(Boolean);
    const plan = [];
    // La ligne rebond est exclue du plan d'accès : ses champs remontent en rebond_name / rebond_user / rebond_pass.
    $$('.box-row:not(.box-row-rebond)', boxList).forEach(node => {
      const role = $('.b-role', node).value.trim();
      const name = $('.b-name', node).value.trim();
      if (!role && !name) return;   // ligne entièrement vide : ignorée
      const box = {
        vm_role: role, vm_name: name,
        ip: $('.b-ip', node).value.trim(),
        access_user: $('.b-user', node).value.trim(),
        access_proto: $('.b-proto', node).value,
      };
      const pe = $('.b-pwdenv', node).value.trim();
      if (pe) box.pwd_env = pe; else if (node._pwd) box.pwd = node._pwd;
      plan.push(box);
    });
    // Mot de passe du rebond non rogné ici (le backend le normalise) ; vide = valeurs globales.
    const rb = $('.box-row-rebond', boxList);
    return {
      lab_id: g('lab_id'), title: g('title'), category_label: g('category_label'), brand: g('brand'),
      icon: form.elements.icon.value, accent: form.elements.accent.value, wallpaper: g('wallpaper'),
      categories: list(g('categories')), chips: list(g('chips')), groups: list(g('groups')),
      rebond_domain: g('rebond_domain'),
      rebond_name: rb ? $('.rb-name', rb).value.trim() : '',
      rebond_user: rb ? $('.rb-user', rb).value.trim() : '',
      rebond_pass: rb ? $('.rb-pass', rb).value : '',
      specs,
      short: g('short'), description: g('description'), documentation: g('documentation'),
      access_plan: plan,
      maintenance: form.dataset.maintenance === '1',
    };
  }

  async function loadMeta() {
    const d = await API.get('/api/admin/labs');
    meta = { known: d.known || meta.known, templates: d.templates || [] };
    const tmpls = (d.templates_without_meta && d.templates_without_meta.length) ? d.templates_without_meta : (d.templates || []);
    $('#tmplList').innerHTML = tmpls.map(x => `<option value="${esc(x)}"></option>`).join('');
    const tb = $('#adminLabs'); tb.innerHTML = '';
    (d.labs || []).forEach(l => {
      const tr = el('tr');
      const src = l.source === 'override'
        ? `<span class="pill pill-ok">${esc(t('src.override'))}</span>`
        : `<span class="pill">${esc(t('src.image'))}</span>`;
      const maintBadge = l.maintenance ? ` <span class="pill pill-warn">${esc(t('src.maint'))}</span>` : '';
      tr.innerHTML =
        `<td><code>${esc(l.lab_id)}</code></td><td>${esc(l.title)}</td>` +
        `<td>${esc(l.category_label || '—')}</td><td>${esc(l.brand || '—')}</td>` +
        `<td class="num">${esc(l.box_count)}</td><td>${src}${maintBadge}</td>` +
        `<td class="num"><div class="actions-ligne">` +
        `<button type="button" class="btn btn-sm maint-btn${l.maintenance ? '' : ' btn-danger'}">${esc(t(l.maintenance ? 'adm.remettre' : 'adm.maint'))}</button>` +
        `<button type="button" class="btn btn-sm edit-btn">${svg(ICO.crayon)}${esc(t('adm.editer'))}</button></div></td>`;
      $('.edit-btn', tr).addEventListener('click', () => editLab(l.lab_id));
      $('.maint-btn', tr).addEventListener('click', async (ev) => {
        const b = ev.currentTarget; const target = !l.maintenance;
        if (target && !(await confirmer({ titre: t('conf.maint_titre'), objet: l.title || l.lab_id, texte: t('conf.maint_lab_texte'), bouton: t('conf.maint_bouton') }))) return;
        b.disabled = true;
        try { await API.post('/api/admin/labs/' + encodeURIComponent(l.lab_id) + '/maintenance', { on: target }); await loadMeta(); }
        catch (e) { toast(t('commun.echec', { e: e.message }), true); b.disabled = false; }
      });
      tb.appendChild(tr);
    });
    if (!(d.labs || []).length) tb.innerHTML = `<tr><td colspan="7" class="vide">${esc(t('adm.aucun_lab'))}</td></tr>`;
  }

  async function editLab(id) {
    try {
      const lab = await API.get('/api/admin/labs/' + encodeURIComponent(id));
      editingId = id;
      form.elements.lab_id.readOnly = true;
      fillForm(lab);
      openModal(t('lm.editer', { id }));
    } catch (e) { toast(t('lm.err_chargement', { e: e.message }), true); }
  }
  function createLab() {
    editingId = null;
    form.elements.lab_id.readOnly = false;
    fillForm({ icon: 'cube', accent: 'cyan', wallpaper: 'generic', access_plan: [{}] });
    openModal(t('lm.nouveau'));
  }

  async function save() {
    errBox.hidden = true;
    const data = collect();
    const btn = $('#labSave');
    btn.disabled = true; btn.textContent = t('commun.enregistrement');
    try {
      if (editingId) await API.put('/api/admin/labs/' + encodeURIComponent(editingId), data);
      else await API.post('/api/admin/labs', data);
      closeModal(); await loadMeta();
    } catch (e) {
      errBox.hidden = false;
      errBox.textContent = (e.status === 422 || e.status === 409) ? e.message : t('commun.erreur', { e: e.message });
      errBox.scrollIntoView({ block: 'nearest' });
    } finally { btn.disabled = false; btn.textContent = t('commun.enregistrer'); }
  }

  $('#labCreateBtn').addEventListener('click', createLab);
  $('#labModalClose').addEventListener('click', closeModal);
  $('#labCancel').addEventListener('click', closeModal);
  $('#labSave').addEventListener('click', save);
  form.addEventListener('submit', e => { e.preventDefault(); save(); });
  $('#boxAdd').addEventListener('click', () => { const n = newBox(); $('.b-role', n).focus(); });
  voile.addEventListener('click', closeModal);
  await loadMeta();
}

/* ================================================================== démarrage */
document.addEventListener('DOMContentLoaded', async () => {
  appliquerI18n(document);
  const titre = document.body.dataset.titre;
  if (titre) document.title = t(titre) + ' — klab';
  await initDisposition();
  const page = document.body.dataset.page;
  try {
    if (page === 'catalog') await pageCatalog();
    else if (page === 'lab') await pageLab();
    else if (page === 'running') await pageRunning();
    else if (page === 'sessions') await pageSessions();
    else if (page === 'admin') await pageAdmin();
  } catch (e) { console.error(e); }
});
