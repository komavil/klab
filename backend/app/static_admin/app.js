/* SPDX-License-Identifier: AGPL-3.0-or-later
   klab — démarrage de l'interface d'administration de l'appliance (port 5480) : état d'accès (assistant de premier
   démarrage, connexion : socle/socle.js), routage par ancre, barre du haut (utilisateur, menu, bouton Setup), colonne
   de gauche (Appliance, Infrastructure, Administration).
   Mises à jour et système : page commune « Système immuable » (#/immuable). Écran commun remplacé : Sauvegarde de l'application (#/appbackup : sauvegardes de l'appliance et
   planification ; la restauration commune est refusée par le serveur). Adresses à un seul segment (#/klab-portal…) :
   l'assistant de configuration de ksocle ne lit que le premier segment de la route d'une étape. */
'use strict';

window.SOCLE = {
  appli: 'klab',
  accueil: '#/tableau',
  /* menu d'aide : le serveur masque les entrées kapsule (klab n'a pas de page publique, app/admin_ctl.py AIDE) ;
     seule entrée : « Prérequis » vers la page locale Ports (flux réseau à ouvrir), adresse https de cette interface */
  aide: { site: null, prerequis: location.origin + '/#/ports', documentation: null, kb: null },
  marque: grand => `<span class="marque${grand ? ' marque-lg' : ''}"><img class="logo logo-s" src="/static/logo.svg" alt=""><img class="logo logo-c" src="/static/logo-clair.svg" alt=""><span class="product">klab</span><span class="kl-marque-sous">${esc(t('kl.marque_sous'))}</span></span>`,
  get fonctions() {
    return [`${ICK.portail}${esc(t('kl.f_portail'))}`, `${ICA.bouclier}${esc(t('kl.f_immuable'))}`, `${ICA.m_maj}${esc(t('kl.f_maj'))}`,
      `${ICA.m_sauvegarde}${esc(t('kl.f_sauvegarde'))}`, `${ICK.console}${esc(t('kl.f_maintenance'))}`];
  },
  /* écrans que l'assistant de configuration peut afficher dans ses étapes */
  ecrans: {
    'klab-portal': { fn: (a, c) => ecranPortail(a, c), role: 'admin' },
    immuable: { fn: (a, c) => ecranImmuable(a, c), role: 'admin' },
  },
};
/* écran commun remplacé (liens du socle : tuile Sauvegarde, assistant) */
SOCLE_ECRANS.appbackup = { fn: (a, c) => ecranSauvegardeKlab(a, c), titre: 'adm.sauvegarde', role: 'operator' };

/* textes communs à adapter à l'appliance (pas de conteneur : console de la machine) */
(function () {
  const fr = {
    'wiz.code_aide': "affiché à la console de l'appliance (bannière de démarrage) ; nouveau code : « klab-ctl enroll-code --new » à la console, en root",
    'sv.redemarrage_long': "klab ne répond pas après 5 minutes : regarder la console de l'appliance.",
    'sv.reglages': 'Planification et destination',
    'sv.aide_local': "Dossier du disque de données de l'appliance. Vide = dossier des sauvegardes de l'appliance (même disque : à compléter par une copie ailleurs, NAS ou partage).",
    'sv.d_dossier_local': "Dossier sur l'appliance",
  };
  const en = {
    'wiz.code_aide': 'shown at the appliance console (boot banner); new code: "klab-ctl enroll-code --new" at the console, as root',
    'sv.redemarrage_long': 'klab still does not answer after 5 minutes: look at the appliance console.',
    'sv.reglages': 'Schedule and destination',
    'sv.aide_local': 'Folder on the appliance data disk. Empty = appliance backup folder (same disk: add a copy elsewhere, NAS or share).',
    'sv.d_dossier_local': 'Folder on the appliance',
  };
  Object.assign(I18N.fr, fr);
  Object.assign(I18N.en, en);
})();
/* commandes de secours écrites en dur par l'assistant commun (« docker exec klab klab-ctl … ») : sur l'appliance,
   la commande se tape à la console, sans docker */
function corrigerCommandesConsole(racine) {
  $$('code', racine).forEach(c => {
    const m = /^docker exec klab (klab-ctl .+)$/.exec(c.textContent.trim());
    if (m) c.textContent = m[1];
  });
}
new MutationObserver(() => corrigerCommandesConsole($('#plein'))).observe($('#plein'), { childList: true, subtree: true });

/* étape Sauvegarde de l'assistant commun : la phrase saisie est remise au moteur root par une action confirmée
   (nom de la machine et mot de passe de l'appliance), comme dans Sauvegardes de l'appliance ; sans phrase, la
   planification et la destination partent seules */
const apiCommune = api;
api = async function (chemin, opts = {}) {
  const b = opts.body;
  if (chemin !== '/api/v1/setup/appbackup' || (opts.method || '').toUpperCase() !== 'PUT' || !b || !b.phrase) return apiCommune(chemin, opts);
  const r = await confirmerAction({ titre: t('kl.wiz_phrase_titre'), objet: t('kl.wiz_phrase_objet'), bouton: t('kl.wiz_phrase_bouton'),
    run: c => apiCommune(chemin, Object.assign({}, opts, { body: Object.assign({}, b, c) })) });
  if (!r) throw new ErreurApi(t('kl.wiz_phrase_annule'), 0);
  return r;
};

const ECRANS = Object.assign({
  tableau: { fn: ecranTableau, titre: 'kl.ecran_tableau', role: 'reader' },
  'klab-portal': { fn: ecranPortail, titre: 'kl.ecran_portail', role: 'admin' },
  ports: { fn: ecranPorts, titre: 'adm.ports', role: 'reader' },
}, SOCLE_ECRANS);
/* pages communes couvertes par « Système immuable » */
const ALIAS = { system: 'immuable', updates: 'immuable' };
const MENU_APPLIANCE = [
  { route: 'tableau', cle: 'kl.ecran_tableau', ico: ICK.tableau, role: 'reader', couleur: 'ico-cyan' },
  { route: 'klab-portal', cle: 'kl.ecran_portail', ico: ICK.portail, role: 'admin', couleur: 'ico-green' },
];
let _sortie = null;

function route() {
  if (document.body.classList.contains('mode-plein')) return;
  const brut = location.hash.replace(/^#\/?/, '');
  const i = brut.indexOf('?');
  let nom = (i < 0 ? brut : brut.slice(0, i)) || 'tableau';
  const qs = i < 0 ? '' : brut.slice(i + 1);
  if (ALIAS[nom]) { location.replace(`#/${ALIAS[nom]}${qs ? '?' + qs : ''}`); return; }
  if (!ECRANS[nom] || !aLeRole(ECRANS[nom].role)) { location.replace('#/tableau'); return; }

  if (_sortie) { _sortie(); _sortie = null; }
  masquerBandeau();
  const ctrl = new AbortController();
  const nettoyages = [];
  let actif = true;
  const ctx = {
    params: new URLSearchParams(qs), signal: ctrl.signal, actif: () => actif,
    surNettoyage: fn => nettoyages.push(fn),
    intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
  };
  _sortie = () => {
    actif = false;
    ctrl.abort();
    nettoyages.forEach(fn => { try { fn(); } catch (e) { console.error(e); } });
  };
  $$('#sidenav .nav-item').forEach(a => a.classList.toggle('active', a.dataset.route === nom));
  document.title = `${t(ECRANS[nom].titre)} · klab`;
  const app = $('#app');
  app.innerHTML = '';
  window.scrollTo(0, 0);
  try { ECRANS[nom].fn(app, ctx); } catch (e) { console.error(e); app.innerHTML = htmlErreur(e); }
}

function majNav() {
  const appliance = MENU_APPLIANCE.filter(m => aLeRole(m.role)).map(m => `<a class="nav-item" href="#/${m.route}" data-route="${m.route}">${m.ico.replace('class="ico"', `class="ico ${m.couleur}"`)}<span>${esc(t(m.cle))}</span></a>`).join('');
  const admin = htmlEntreesNav(SOCLE_MENU.filter(m => !['settings', 'system', 'updates'].includes(m.route)), 'ico-violet')
    + htmlEntreesNav([{ route: 'about', cle: 'adm.apropos', ico: 'm_apropos', role: 'reader' }], 'ico-violet');
  $('#nav-appliance').innerHTML = `<div class="nav-group-title">${esc(t('kl.nav_appliance'))}</div>${appliance}`;
  $('#nav-admin').innerHTML = `${socleNavInfra()}<div class="nav-group-title">${esc(t('adm.groupe'))}</div>${admin}`;
}
function majUtilisateur(moi) {
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  const role = moi ? libRole(moi.role) : '';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = role;
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').dataset.titre = $('#tb-user').title = t('menu.connecte', { u: nom + (role ? ' · ' + role : '') });
  majNav();
  remplirMenuUtilisateur($('#menu-user'), moi);
  signalMaj();
}
function majPied() {
  $('#nav-foot').innerHTML = `${esc(t('kl.pied_machine'))} <b class="mono">${esc(MACHINE || '—')}</b><br><a href="#/about">${esc(t('adm.apropos'))}</a> · klab <b>${esc((MAJ && MAJ.actuelle) || '')}</b>`;
  $('#tb-machine').textContent = MACHINE || '—';
}
function basculerMenu(ouvrir) {
  const menu = $('#menu-user'), bt = $('#tb-user');
  const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  bt.setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]:not([hidden])', menu); if (p) p.focus(); }
}
function initMenu() {
  $('#tb-user').addEventListener('click', e => { e.stopPropagation(); basculerMenu(); });
  $('#nav-maj').addEventListener('click', () => naviguer('#/immuable'));
  $('#menu-user').addEventListener('click', e => {
    e.stopPropagation();
    const a = e.target.closest('[data-act]');
    if (!a) return;
    basculerMenu(false);
    if (a.dataset.act === 'deconnexion') deconnecterSocle();
    else if (a.dataset.act === 'compte') ouvrirMonCompte();
    else if (a.dataset.act === 'apropos') naviguer('#/about');
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) basculerMenu(false); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#menu-user').hidden) { basculerMenu(false); $('#tb-user').focus(); } });
}

let _appliLancee = false, _ancreRetour = '';
async function entrerAppli(moi, ancre) {
  if (!moi) { afficherAcces(false, true); return; }
  SESSION_EXPIREE = false;
  majUtilisateur(moi);
  const plein = $('#plein');
  plein.innerHTML = '';
  plein.hidden = true;
  document.body.classList.remove('mode-plein');
  if (ancre && ancre !== '#' && ancre !== '#/' && location.hash !== ancre) history.replaceState(null, '', location.pathname + ancre);
  if (!_appliLancee) {
    _appliLancee = true;
    initMenu();
    window.addEventListener('hashchange', route);
    setInterval(() => { if (!SESSION_EXPIREE && estAdmin()) chargerMaj().then(majPied); }, 3600000);
  }
  if (!location.hash || location.hash === '#' || location.hash === '#/') history.replaceState(null, '', location.pathname + '#/tableau');
  await lireMachine();
  majPied();
  route();
  chargerMaj().then(majPied);
}
function sessionPerdue() {
  if (SESSION_EXPIREE) return;
  SESSION_EXPIREE = true;
  _ancreRetour = location.hash;
  if (_sortie) { _sortie(); _sortie = null; }
  $$('.voile, .dlg').forEach(x => x.remove());
  basculerMenu(false);
  afficherAcces(true);
}
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    plein.innerHTML = `<div class="plein-erreur">${htmlErreur(e)}<button type="button" class="btn btn-primary" id="b-reessayer">${esc(t('commun.reessayer'))}</button></div>`;
    $('#b-reessayer').addEventListener('click', () => afficherAcces(expiree));
    return;
  }
  if (etat.connecte) { entrerAppli(etat.connecte, _ancreRetour || location.hash); return; }
  const ancre = _ancreRetour || location.hash;
  document.title = `${t(statut ? 'wiz.titre_page' : 'cnx.titre')} · klab`;
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => entrerAppli(moi, vers || ancre) });
  else ecranConnexion(plein, etat, { ancre, expiree, surConnecte: moi => entrerAppli(moi, ancre) });
}
function demarrer() {
  definirLangue(kyLangue.actuelle());
  const qs = new URLSearchParams(location.search);
  const erreur = qs.get('erreur');
  if (erreur !== null) {
    ERREUR_RETOUR = erreur;
    history.replaceState(null, '', location.pathname + location.hash);
  }
  afficherAcces();
}
demarrer();
