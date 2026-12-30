/* SPDX-License-Identifier: AGPL-3.0-or-later
   klab — écrans propres à l'appliance dans l'interface d'administration (port 5480), sur l'interface commune ksocle :
     #/tableau        tableau de bord de l'appliance
     #/klab-portal    réglages du portail : groupes (base d'administration, mot de passe du compte redemandé) ; adresse, VCD,
                      vCenter, rebond, quotas, secrets (configuration signée par le moteur root, action confirmée)
     #/appbackup      sauvegardes de l'appliance (.kbak du moteur root : liste, création, envoi, récupération depuis la
                      destination, restauration) et planification / destination communes ; la restauration commune de
                      ksocle n'est pas proposée (refusée par le serveur)
     #/ports          flux réseau (composant commun ports-view.js, données ports-data.js)
   Système immuable, mises à jour, réseau, accès système : page commune #/immuable (/ksocle/appliance/immuable.js).
   Actions sensibles : confirmerAction (noyau.js) ajoute `confirm` (nom de la machine) et `password` (mot de passe de
   l'appliance) au corps JSON ; le moteur root les vérifie. */
'use strict';

/* ------------------------------------------------------------------ petits gabarits */
const aI18n = k => !!(I18N[LANGUE] && I18N[LANGUE][k] !== undefined);
const pill = (txt, genre = '') => `<span class="pill${genre ? ' pill-' + genre : ''}">${esc(txt)}</span>`;
const li = (k, v) => `<li><span class="k">${esc(k)}</span><span class="v">${v}</span></li>`;
const mono = v => (v === null || v === undefined || v === '' ? '<span class="faible">—</span>' : `<span class="mono">${esc(v)}</span>`);
const noteKl = (genre, html, role = '') => `<div class="note${genre ? ' note-' + genre : ''}"${role ? ` role="${role}"` : ''}>${genre === 'danger' || genre === 'warn' ? ICA.alerte : ICA.info}<span>${html}</span></div>`;
const resOk = html => `<div class="resultat ok">${ICA.coche}<span>${html}</span></div>`;
const resKo = html => `<div class="resultat ko" role="alert">${ICA.alerte}<span>${html}</span></div>`;
const resAtt = html => `<div class="resultat attention">${ICA.info}<span>${html}</span></div>`;
function carte(titre, ico, corps, { actions = '', id = '', flush = false } = {}) {
  return `<section class="card"${id ? ` id="${id}"` : ''}><div class="card-head">${ico || ''}<span class="card-title">${esc(titre)}</span>${actions ? `<div class="card-actions">${actions}</div>` : ''}</div>
    <div class="card-body${flush ? ' flush' : ''}">${corps}</div></section>`;
}
const tableau = (tetes, lignes) => `<div class="tbl-wrap"><table class="tbl"><thead><tr>${tetes.map(h => `<th scope="col"${h.num ? ' class="num"' : ''}>${h.sr ? `<span class="kl-sr">${esc(h.t)}</span>` : esc(h.t)}</th>`).join('')}</tr></thead><tbody>${lignes}</tbody></table></div>`;
const ICK = {
  portail: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="4.5" width="17" height="11" rx="1.5"/><path d="M8.5 19.5h7M12 15.5v4"/></svg>',
  tableau: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="7" height="7"/><rect x="13.5" y="3.5" width="7" height="7"/><rect x="3.5" y="13.5" width="7" height="7"/><rect x="13.5" y="13.5" width="7" height="7"/></svg>',
  envoyer: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 15V4M7 8.5l5-5 5 5M5 19.5h14"/></svg>',
  oeil: '<svg class="ico" viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  retour: '<svg class="ico" viewBox="0 0 24 24"><path d="M4 8v5h5"/><path d="M20 17a8 8 0 0 0-14.3-5L4 13"/></svg>',
  console: '<svg class="ico" viewBox="0 0 24 24"><rect x="2.5" y="4.5" width="19" height="15" rx="1.5"/><path d="M6.5 9.5l3 2.5-3 2.5M12 15h5.5"/></svg>',
  cle: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M12 9v4M12 16h.01"/></svg>',
  rafraichir: '<svg class="ico" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/></svg>',
};
/* ================================================================== tableau de bord */
function ecranTableau(app, ctx) {
  const admin = aLeRole('admin');
  app.innerHTML = `${entetePage(t('kl.ecran_tableau'))}<div class="grille grille-3">
      <section class="card"><div class="card-head">${ICK.portail}<span class="card-title">${esc(t('kl.ecran_portail'))}</span></div><div class="card-body" id="tb-portail">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('im.titre'))}</span></div><div class="card-body" id="tb-sys">${htmlChargement()}</div></section>
      ${htmlTuileSauvegarde()}</div>`;
  remplirTuileSauvegarde($('[data-tuile-sauvegarde]', app), ctx.signal);
  if (!admin) { ['#tb-portail', '#tb-sys'].forEach(z => { $(z).innerHTML = `<div class="vide">${esc(t('kl.tb_admin_seul'))}</div>`; }); return; }
  const remplir = (zone, chemin, html) => api(chemin, { signal: ctx.signal }).then(r => { if (ctx.actif()) $(zone).innerHTML = html(r); })
    .catch(e => { if (!estAnnulation(e) && ctx.actif()) $(zone).innerHTML = htmlErreur(e); });
  remplir('#tb-portail', '/api/v1/klab/portal', c => {
    const url = (c.portail || {}).url_publique, emetteur = (c.oidc || {}).emetteur, vcd = (c.vcd || {}).url;
    return `${url && emetteur && vcd ? resOk(esc(t('kl.tb_portail_ok'))) : resAtt(esc(t('kl.tb_portail_ko')))}<ul class="specs">
        ${li(t('kl.f_portail_url_publique'), mono(url))}${li(t('kl.tb_emetteur'), mono(emetteur))}${li(t('kl.f_vcd_url'), mono(vcd))}
        ${li(t('kl.f_quotas_max_active_labs'), esc(nf((c.quotas || {}).max_active_labs)))}</ul>
        <div class="btn-ligne"><a class="btn btn-sm" href="#/klab-portal">${esc(t('kl.ouvrir'))}</a></div>`;
  });
  remplir('#tb-sys', '/api/v1/immuable', s => {
    if (!s.actif) return `<div class="vide">${esc(t('im.inactif'))}</div>`;
    const n = Object.keys(s.alertes || {}).length;
    return `<ul class="specs">${((s.deux_images || {}).images || []).map(i => li(i.couche === 'socle' ? t('im.socle') : 'klab', mono(i.version))).join('')}
        ${li(t('kl.st_alertes'), n ? pill(nf(n), 'danger') : esc(t('kl.st_alertes_aucune')))}</ul>
        <div class="btn-ligne"><a class="btn btn-sm" href="#/immuable">${esc(t('kl.ouvrir'))}</a></div>`;
  });
}

/* ================================================================== Portail (configuration signée du portail)
   Champs : [section, clé, type] ; type = text | url | list | int | bool | pem |
   empreinte (certificat lu sur le serveur, puis approuvé). La section « acces » (groupes) est dans la base
   d'administration : enregistrée à part, avec le mot de passe du compte ; les autres, dans la configuration signée. */
const GROUPES_PORTAIL = [
  { id: 'portail', titre: 'kl.cs_portail', champs: [['portail', 'url_publique', 'url']] },
  { id: 'acces', titre: 'kl.cs_acces', acces: true, champs: [['acces', 'groupes_admin', 'list'], ['acces', 'groupes_lecture', 'list'], ['acces', 'prefixe_labs', 'text']] },
  { id: 'vcd', titre: 'kl.cs_vcd', champs: [['vcd', 'url', 'url'], ['vcd', 'api_version', 'text'], ['vcd', 'user', 'text'], ['vcd', 'org_login', 'text'], ['vcd', 'org', 'text'], ['vcd', 'vdc', 'text'], ['vcd', 'catalog', 'text'], ['vcd', 'catalog_exclude', 'list'], ['vcd', 'rebond_network', 'text'], ['vcd', 'empreinte', 'empreinte'], ['vcd', 'ca_pem', 'pem']] },
  { id: 'vcenter', titre: 'kl.cs_vcenter', champs: [['vcenter', 'host', 'text'], ['vcenter', 'user', 'text'], ['vcenter', 'empreinte', 'empreinte'], ['vcenter', 'ca_pem', 'pem']] },
  { id: 'rebond', titre: 'kl.cs_rebond', champs: [['rebond', 'rdp_user', 'text'], ['rebond', 'rdp_port', 'int']] },
  { id: 'quotas', titre: 'kl.cs_quotas', champs: [['quotas', 'max_active_labs', 'int'], ['quotas', 'one_lab_per_user', 'bool'], ['quotas', 'thumb_interval_s', 'int'], ['quotas', 'session_ttl', 'int']] },
];
const SECTIONS_ACCES = ['portail'];
const typeChamp = (s, k) => (GROUPES_PORTAIL.flatMap(g => g.champs).find(c => c[0] === s && c[1] === k) || [])[2];
/* groupe d'un secret selon son préfixe (noms des labs jamais écrits ici : ils viennent de la configuration) */
function groupeSecret(n) {
  if (/^(VCD|VCENTER)_/.test(n)) return 'infra';
  if (/^REBOND_/.test(n)) return 'rebond';
  if (/^LAB_/.test(n)) return 'labs';
  return 'autres';
}
function libelleSecret(n) {
  if (aI18n('kl.s_' + n)) return t('kl.s_' + n);
  const m = /^LAB_(.+?)(_PASSWORD)?$/.exec(n);
  return m ? t('kl.s_lab', { n: m[1].replace(/_/g, ' ').toLowerCase() }) : n;
}
const PORTAIL = { cfg: null, brouillon: null, ouverts: new Set(['portail']) };

function htmlChampPortail(sec, cle, type, src) {
  const id = `pf-${sec}-${cle}`;
  const v = ((src || {})[sec] || {})[cle];
  const lib = t(`kl.f_${sec}_${cle}`);
  const ka = `kl.h_${sec}_${cle}`;
  const aide = aI18n(ka) ? `<span class="aide" id="${id}-a">${esc(t(ka))}</span>` : '';
  const decrit = aI18n(ka) ? ` aria-describedby="${id}-a"` : '';
  if (type === 'bool') return `<div class="champ kl-champ-case"><label class="case"><input type="checkbox" id="${id}" data-pf="${sec}.${cle}"${v ? ' checked' : ''}${decrit}> ${esc(lib)}</label>${aide}</div>`;
  if (type === 'pem') return `<div class="champ kl-large"><label for="${id}">${esc(lib)}</label><textarea class="input mono" id="${id}" rows="4" spellcheck="false" data-pf="${sec}.${cle}"${decrit}>${esc(v || '')}</textarea>${aide}</div>`;
  if (type === 'empreinte') return `<div class="champ kl-large"><label for="${id}">${esc(lib)}</label><input class="input mono" id="${id}" value="${esc((v || '').replace(/(..)(?!$)/g, '$1:').toUpperCase())}" spellcheck="false" autocomplete="off" data-pf="${sec}.${cle}"${decrit}>${aide}
    <div class="btn-ligne"><button type="button" class="btn btn-sm" data-cert="${sec}">${esc(t('kl.cert_lire'))}</button></div><div data-cert-vu="${sec}" aria-live="polite"></div></div>`;
  const val = type === 'list' ? (Array.isArray(v) ? v.join(', ') : (v || '')) : (v === null || v === undefined ? '' : v);
  const extra = type === 'int' ? ' inputmode="numeric"' : '';
  return `<div class="champ"><label for="${id}">${esc(lib)}</label><input class="input${(type === 'text' || type === 'list') && /^groupes_/.test(cle) ? ' mono' : ''}" id="${id}" value="${esc(val)}" spellcheck="false" autocomplete="off" data-pf="${sec}.${cle}"${extra}${decrit}>${aide}</div>`;
}
/* lecture du formulaire ; strict : contrôle des entiers et des adresses */
function lirePortail(z, strict) {
  const out = JSON.parse(JSON.stringify(PORTAIL.cfg || {}));
  const erreurs = [];
  $$('[data-pf]', z).forEach(el => {
    const [s, k] = el.dataset.pf.split('.');
    const ty = typeChamp(s, k);
    let v;
    if (ty === 'bool') v = el.checked;
    else if (ty === 'list') v = el.value.split(',').map(x => x.trim()).filter(Boolean);
    else if (ty === 'int') {
      const x = el.value.trim();
      v = x === '' ? null : Number(x);
      if (strict && !(Number.isInteger(v) && v >= 0)) erreurs.push([el, t('kl.v_int', { f: t(`kl.f_${s}_${k}`) })]);
      if (!strict && !Number.isFinite(v)) v = x;
    } else if (ty === 'empreinte') v = el.value.replace(/[\s:]/g, '').toLowerCase();
    else v = el.value.trim();
    if (strict && ty === 'empreinte' && v && !/^[0-9a-f]{64}$/.test(v)) erreurs.push([el, t('kl.v_empreinte', { f: t(`kl.f_${s}_${k}`) })]);
    if (strict && ty === 'url' && v && !/^https?:\/\/\S+$/.test(v)) erreurs.push([el, t('kl.v_url', { f: t(`kl.f_${s}_${k}`) })]);
    out[s] = out[s] || {};
    out[s][k] = v;
  });
  return strict ? { out, erreurs } : out;
}
function lireSecrets(z) {
  const s = {};
  $$('[data-sec]', z).forEach(el => {
    const n = el.dataset.sec, x = $(`[data-secx="${n}"]`, z);
    if (x && x.checked) s[n] = null; else if (el.value) s[n] = el.value;
  });
  return s;
}
function sectionsChangees(out, z) {
  const presentes = [...new Set($$('[data-pf]', z).map(el => el.dataset.pf.split('.')[0]))];
  return presentes.filter(s => JSON.stringify((PORTAIL.cfg || {})[s] || {}) !== JSON.stringify(out[s] || {}));
}
const valeurLisible = v => (Array.isArray(v) ? (v.join(', ') || t('kl.vide_val')) : v === null || v === undefined || v === '' ? t('kl.vide_val') : typeof v === 'boolean' ? t(v ? 'kl.oui' : 'kl.non') : typeof v === 'object' ? JSON.stringify(v) : String(v));
function htmlSecrets(cfg) {
  const sec = cfg.secrets || {};
  const groupes = { infra: [], rebond: [], labs: [], autres: [] };
  Object.keys(sec).sort().forEach(n => groupes[groupeSecret(n)].push(n));
  const ligneSecret = n => {
    const st = sec[n] || {}, lib = libelleSecret(n), id = 'sec-' + n;
    return `<tr><th scope="row"><b>${esc(lib)}</b><div class="mono faible">${esc(n)}</div></th>
      <td>${st.defini ? pill(t('kl.b_defini'), 'ok') : pill(t('kl.b_non_defini'))}</td>
      <td><label class="kl-sr" for="${id}">${esc(t('kl.sec_nouvelle_pour', { n: lib }))}</label><input class="input" id="${id}" type="password" autocomplete="new-password" data-sec="${esc(n)}" aria-describedby="sec-vide"></td>
      <td><label class="case"><input type="checkbox" data-secx="${esc(n)}"${st.defini ? '' : ' disabled'}> ${esc(t('kl.sec_effacer'))}</label></td></tr>`;
  };
  const tables = ['infra', 'rebond', 'labs', 'autres'].filter(g => groupes[g].length).map(g => `<div class="card-sous">${esc(t('kl.sg_' + g))}</div>`
    + tableau([{ t: t('kl.th_secret') }, { t: t('kl.th_etat') }, { t: t('kl.th_nouvelle') }, { t: t('kl.sec_effacer'), sr: true }], groupes[g].map(ligneSecret).join(''))).join('');
  const gen = Object.entries(cfg.secrets_generes || {});
  return `<p class="faible">${esc(t('kl.csh_secrets'))}</p><p class="aide" id="sec-vide">${esc(t('kl.sec_vide'))}</p>
    ${noteKl('warn', esc(t('kl.cfg_acces_warn')))}${tables}
    <div class="card-sous">${esc(t('kl.sg_generes'))}</div><p class="faible">${esc(t('kl.csh_generes'))}</p>
    ${gen.length ? tableau([{ t: t('kl.th_secret') }, { t: t('kl.th_etat') }], gen.map(([n, st]) => `<tr><th scope="row"><b>${esc(libelleSecret(n))}</b><div class="mono faible">${esc(n)}</div></th><td>${st && st.defini ? pill(t('kl.b_defini'), 'ok') : pill(t('kl.b_non_defini'), 'warn')}</td></tr>`).join('')) : `<div class="vide">${esc(t('kl.aucun'))}</div>`}`;
}
/* formulaire du portail dans `z` ; groupes : ids de GROUPES_PORTAIL ; secrets : tableau des secrets */
function formPortail(z, ctx, { groupes, secrets }) {
  z.innerHTML = htmlChargement();
  api('/api/v1/klab/portal', { signal: ctx.signal }).then(c => {
    if (!ctx.actif()) return;
    if (PORTAIL.cfg && PORTAIL.brouillon && PORTAIL.cfg.n !== c.n) PORTAIL.brouillon = null;     // version changée entre-temps
    PORTAIL.cfg = c || {};
    dessiner();
  }).catch(e => { if (!estAnnulation(e) && ctx.actif()) z.innerHTML = htmlErreur(e); });
  function dessiner() {
    const src = PORTAIL.brouillon || PORTAIL.cfg;
    const gs = GROUPES_PORTAIL.filter(g => groupes.includes(g.id));
    z.innerHTML = `<form class="kl-portail" novalidate>${gs.map(g => `<details class="card kl-groupe" data-grp="${g.id}"${PORTAIL.ouverts.has(g.id) || gs.length === 1 ? ' open' : ''}>
        <summary class="card-head"><span class="card-title">${esc(t(g.titre))}</span><span class="pill pill-warn" data-modifie="${g.id}" hidden>${esc(t('kl.modifie'))}</span></summary>
        <div class="card-body"><p class="faible">${esc(t('kl.csh_' + g.id))}</p>${g.acces ? noteKl('warn', esc(t('kl.cfg_acces_warn'))) : ''}
          <div class="form-2 kl-espace">${g.champs.map(([s, k, ty]) => htmlChampPortail(s, k, ty, src)).join('')}</div></div></details>`).join('')}
      ${secrets ? `<details class="card kl-groupe" data-grp="secrets"${PORTAIL.ouverts.has('secrets') ? ' open' : ''}><summary class="card-head"><span class="card-title">${esc(t('kl.cs_secrets'))}</span><span class="pill pill-warn" data-modifie="secrets" hidden>${esc(t('kl.modifie'))}</span></summary>
        <div class="card-body">${htmlSecrets(PORTAIL.cfg)}</div></details>` : ''}
      <div class="kl-barre-enreg" data-barre><span class="kl-barre-etat" aria-live="polite" data-etat></span>
        <button type="button" class="btn btn-ghost" data-annuler disabled>${ICK.retour}${esc(t('kl.cfg_annuler'))}</button>
        <button type="submit" class="btn btn-primary" data-enreg disabled>${esc(t('commun.enregistrer'))}</button></div></form>`;
    const f = $('form', z);
    $$('details', f).forEach(d => d.addEventListener('toggle', () => { if (d.open) PORTAIL.ouverts.add(d.dataset.grp); else PORTAIL.ouverts.delete(d.dataset.grp); }));
    f.addEventListener('input', etat);
    f.addEventListener('change', etat);
    $$('[data-cert]', f).forEach(b => b.addEventListener('click', () => executer(b, () => lireCertificat(f, b.dataset.cert))));
    $('[data-annuler]', f).addEventListener('click', () => { PORTAIL.brouillon = null; dessiner(); toast(t('kl.cfg_annule')); });
    f.addEventListener('submit', e => { e.preventDefault(); enregistrer(f); });
    ctx.surNettoyage(() => { if (f.isConnected && sale(f)) PORTAIL.brouillon = lirePortail(f, false); });
    etat();
  }
  async function lireCertificat(f, sec) {
    const zc = $(`[data-cert-vu="${sec}"]`, f), champ = $(`[data-pf="${sec}.empreinte"]`, f);
    const adresse = $(`[data-pf="${sec}.${sec === 'vcd' ? 'url' : 'host'}"]`, f).value.trim();
    if (!adresse) { toast(t('kl.cert_adresse'), true); return; }
    let c;
    try { c = await api('/api/v1/klab/portal/certificate', { method: 'POST', body: { adresse, ca_pem: $(`[data-pf="${sec}.ca_pem"]`, f).value.trim() }, signal: ctx.signal }); }
    catch (e) { if (!estAnnulation(e) && ctx.actif()) zc.innerHTML = htmlErreur(e); return; }
    if (!ctx.actif()) return;
    zc.innerHTML = `${noteKl(c.verifie ? '' : 'warn', esc(t(c.verifie ? 'kl.cert_verifie' : 'kl.cert_a_comparer')))}
      <ul class="specs">${li(t('kl.cert_empreinte'), `<span class="mono kl-empreinte">${esc(c.empreinte)}</span>`)}${li(t('kl.cert_sujet'), esc(c.sujet || '—'))}${li(t('kl.cert_emetteur'), esc(c.emetteur || '—'))}${li(t('kl.cert_fin'), esc(c.fin ? new Date(c.fin * 1000).toLocaleDateString() : '—'))}</ul>
      <div class="btn-ligne"><button type="button" class="btn btn-sm" data-cert-ok>${esc(t('kl.cert_approuver'))}</button></div>`;
    $('[data-cert-ok]', zc).addEventListener('click', () => { champ.value = c.empreinte; champ.dispatchEvent(new Event('input', { bubbles: true })); champ.focus(); toast(t('kl.cert_pret')); });
  }
  function sale(f) { return sectionsChangees(lirePortail(f, false), f).length > 0 || Object.keys(lireSecrets(f)).length > 0; }
  function etat() {
    const f = $('form', z);
    if (!f) return;
    const out = lirePortail(f, false), ch = sectionsChangees(out, f), sec = lireSecrets(f);
    const gs = new Set();
    GROUPES_PORTAIL.forEach(g => { if (g.champs.some(c => ch.includes(c[0]))) gs.add(g.id); });
    if (Object.keys(sec).length) gs.add('secrets');
    $$('[data-modifie]', f).forEach(x => { x.hidden = !gs.has(x.dataset.modifie); });
    $('[data-etat]', f).textContent = gs.size ? t('kl.cfg_sale', { n: [...gs].map(id => t(id === 'secrets' ? 'kl.cs_secrets' : GROUPES_PORTAIL.find(g => g.id === id).titre)).join(', ') }) : t('kl.cfg_propre');
    $('[data-barre]', f).classList.toggle('sale', gs.size > 0);
    $('[data-enreg]', f).disabled = $('[data-annuler]', f).disabled = gs.size === 0;
    $$('[data-secx]', f).forEach(x => { const i = $(`[data-sec="${x.dataset.secx}"]`, f); if (i) { i.disabled = x.checked; if (x.checked) i.value = ''; } });
  }
  async function enregistrer(f) {
    const { out, erreurs } = lirePortail(f, true);
    $$('[data-pf]', f).forEach(el => el.removeAttribute('aria-invalid'));
    if (erreurs.length) {
      erreurs.forEach(([el]) => el.setAttribute('aria-invalid', 'true'));
      const el = erreurs[0][0], d = el.closest('details');
      if (d) d.open = true;
      el.focus();
      toast(erreurs[0][1], true);
      return;
    }
    const ch = sectionsChangees(out, f), sec = lireSecrets(f);
    if (!ch.length && !Object.keys(sec).length) { toast(t('kl.cfg_rien')); return; }
    if (ch.includes('acces')) {
      if (!await enregistrerAcces(out.acces)) return;
      PORTAIL.cfg.acces = out.acces;
      ch.splice(ch.indexOf('acces'), 1);
      if (!ch.length && !Object.keys(sec).length) { PORTAIL.brouillon = null; formPortail(z, ctx, { groupes, secrets }); return; }
    }
    const corps = {};
    ch.forEach(s => { corps[s] = out[s]; });
    if (Object.keys(sec).length) corps.secrets = sec;
    const diffs = [];
    ch.forEach(s => Object.keys(out[s] || {}).forEach(k => {
      const a = ((PORTAIL.cfg || {})[s] || {})[k], b = out[s][k];
      if (JSON.stringify(a) !== JSON.stringify(b) && typeChamp(s, k)) diffs.push([t(`kl.f_${s}_${k}`), typeChamp(s, k) === 'pem' ? t('kl.pem_long', { n: String(a || '').length }) : valeurLisible(a), typeChamp(s, k) === 'pem' ? t('kl.pem_long', { n: String(b || '').length }) : valeurLisible(b)]);
    }));
    Object.entries(sec).forEach(([n, v]) => diffs.push([libelleSecret(n), t((PORTAIL.cfg.secrets || {})[n] && PORTAIL.cfg.secrets[n].defini ? 'kl.b_defini' : 'kl.b_non_defini'), t(v === null ? 'kl.sec_efface' : 'kl.sec_nouvelle')]));
    const conseq = [t('kl.c_cfg_1')];
    if (ch.some(s => SECTIONS_ACCES.includes(s)) || Object.keys(sec).length) conseq.push(t('kl.c_cfg_acces'));
    if (Object.values(sec).some(v => v === null)) conseq.push(t('kl.c_cfg_eff'));
    const r = await confirmerAction({
      titre: t('kl.c_cfg_t'), bouton: t('commun.enregistrer'),
      objet: t('kl.c_cfg_o', { h: MACHINE, n: PORTAIL.cfg.n || '—' }),
      consequences: conseq,
      diff: { titre: t('kl.c_cfg_diff', { n: diffs.length }), tetes: [t('kl.th_reglage'), t('kl.th_actuel'), t('kl.th_nouveau')], lignes: diffs },
      run: c => api('/api/v1/klab/portal', { method: 'PUT', body: Object.assign({}, corps, c), signal: ctx.signal }),
    });
    if (!r) return;
    PORTAIL.brouillon = null;
    if (r.inchange) toast(t('kl.cfg_inchange'));
    else toast(t('kl.cfg_ok', { n: r.n || '?' }) + ((r.redemarres || []).length ? ' ' + t('kl.cfg_redem', { s: r.redemarres.join(', ') }) : ''));
    formPortail(z, ctx, { groupes, secrets });
  }
}
/* groupes du portail : ils ouvrent un accès, l'identité est redemandée comme sur la page Accès */
async function enregistrerAcces(acces) {
  try {
    await avecPreuve('/api/v1/klab/portal/access', 'PUT', acces);
    toast(t('kl.acces_ok'));
    return true;
  } catch (e) { if (!estAnnulation(e)) toast(texteRefus(e), true); return false; }
}
function ecranPortail(app, ctx) {
  if (!ctx.integre) app.innerHTML = `${entetePage(t('kl.ecran_portail'))}${noteKl('', esc(t('kl.cfg_info')))}<div id="pf-zone" class="kl-espace"></div>`;
  else app.innerHTML = `${noteKl('', esc(t('kl.cfg_info')))}<div id="pf-zone" class="kl-espace"></div>`;
  formPortail($('#pf-zone', app), ctx, { groupes: GROUPES_PORTAIL.map(g => g.id), secrets: true });
  releve();
}

/* ================================================================== Sauvegarde (appliance + planification) */
const NOM_KBAK = /^[A-Za-z0-9._-]{1,120}\.kbak$/;
function ecranSauvegardeKlab(app, ctx) {
  const onglet = ctx.params.get('onglet') === 'planification' ? 'planification' : 'appliance';
  const admin = aLeRole('admin');
  app.innerHTML = `${ctx.integre ? '' : entetePage(t('adm.sauvegarde'), admin ? `<button type="button" class="btn btn-primary" id="sv-run">${ICA.m_sauvegarde}${esc(t('sv.lancer'))}</button>` : '')}
    <div class="note">${ICA.info}<span><b>${esc(t('kl.bk_diff_t'))}</b> ${esc(t('kl.bk_diff_kbak'))} ${esc(t('kl.bk_diff_cfg'))}</span></div>
    <div class="kl-espace">${htmlOnglets('sv', [{ id: 'appliance', titre: t('kl.tab_bk_appliance') }, { id: 'planification', titre: t('kl.tab_bk_planif') }], onglet, t('adm.sauvegarde'))}
      ${htmlPanneau('sv', 'appliance', onglet, '<div id="svk-zone"></div>')}${htmlPanneau('sv', 'planification', onglet, '<div id="svp-zone"></div>')}</div>`;
  brancherOnglets(app, id => { if (!ctx.integre) history.replaceState(null, '', `#/appbackup?onglet=${id}`); });
  const br = $('#sv-run', app);
  if (br) br.addEventListener('click', () => executer(br, async () => {
    toast(t('sv.en_cours'));
    try {
      const r = await api('/api/v1/appbackup/run', { method: 'POST', body: {}, signal: ctx.signal });
      if (r.ok) toast(t('sv.run_ok', { n: r.nom, o: octets(r.taille) })); else toast(t('sv.run_ko', { e: r.erreur }), true);
      listeLocale(); planification();
    } catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  }));
  const zk = $('#svk-zone', app);
  zk.innerHTML = `<div class="grille grille-2">
    ${carte(t('kl.p_export'), ICA.m_sauvegarde, `<p>${esc(t('kl.ex_contenu'))}</p><ul class="kl-liste"><li>${esc(t('kl.ex_li1'))}</li><li>${esc(t('kl.ex_li2'))}</li><li>${esc(t('kl.ex_li3'))}</li><li>${esc(t('kl.ex_li4'))}</li></ul>
      ${noteKl('warn', esc(t('kl.ex_avert')))}
      ${admin ? `<form class="form-pile kl-espace" novalidate id="bk-creer"><div class="form-2">
        <div class="champ"><label for="bk-p1">${esc(t('kl.ex_p1'))}</label><input class="input" id="bk-p1" type="password" autocomplete="new-password"></div>
        <div class="champ"><label for="bk-p2">${esc(t('kl.ex_p2'))}</label><input class="input" id="bk-p2" type="password" autocomplete="new-password"></div></div>
        <div class="form-erreur" role="alert" data-err></div>
        <div class="btn-ligne"><button type="submit" class="btn btn-primary">${ICA.m_sauvegarde}${esc(t('kl.ex_go'))}</button></div></form><div id="bk-res" aria-live="polite"></div>` : ''}`)}
    ${carte(t('kl.p_bk_envoi'), ICK.envoyer, `<p class="faible">${esc(t('kl.up_aide'))}</p>
      ${admin ? `<div class="kl-espace">${htmlChampFichier('bk-fichier', t('kl.rs_fichier'), { accept: '.kbak' })}</div>
      <div id="bk-prog" class="kl-progs"></div>
      <div class="btn-ligne kl-espace"><button type="button" class="btn" id="bk-envoyer">${ICK.envoyer}${esc(t('kl.up_go'))}</button></div>` : ''}`)}</div>
    <div class="kl-espace">${carte(t('kl.p_phrase'), ICK.cle, `<p class="faible">${esc(t('kl.ph_aide'))}</p><ul class="specs">${li(t('kl.k_etat'), '<span data-etat-phrase>…</span>')}</ul>
      ${admin ? `<form class="form-pile kl-espace" novalidate id="bk-phrase"><div class="form-2">
        <div class="champ"><label for="bk-ph1">${esc(t('kl.ph_n1'))}</label><input class="input" id="bk-ph1" type="password" autocomplete="new-password"></div>
        <div class="champ"><label for="bk-ph2">${esc(t('kl.ph_n2'))}</label><input class="input" id="bk-ph2" type="password" autocomplete="new-password"></div></div>
        <div class="form-erreur" role="alert" data-err></div>
        <div class="btn-ligne"><button type="submit" class="btn btn-primary">${ICK.cle}${esc(t('kl.ph_go'))}</button></div></form>` : ''}`)}</div>
    ${carte(t('kl.p_bk_liste'), ICA.serveur, htmlChargement(), { id: 'bk-liste', flush: true, actions: `<button type="button" class="btn btn-sm" id="bk-relire">${ICK.rafraichir}${esc(t('kl.relire'))}</button>` })}
    ${carte(t('kl.p_bk_dest'), ICA.envoyer, `<p class="faible kl-pad">${esc(t('kl.dest_aide'))}</p><div id="bk-dest"></div>`, { flush: true, actions: admin ? `<button type="button" class="btn btn-sm" id="bk-lister">${esc(t('sv.lister_dest'))}</button>` : '' })}`;
  let LISTE = [];
  async function etatPhrase() {
    let d;
    try { d = await api('/api/v1/klab/backups', { signal: ctx.signal }); } catch (e) { if (estAnnulation(e)) return; d = null; }
    if (!ctx.actif()) return;
    const h = !d ? pill('?') : d.phrase_definie ? pill(t('sv.definie'), 'ok') : pill(t('sv.non_definie'), 'warn');
    $$('[data-etat-phrase]', app).forEach(x => { x.innerHTML = h; });
  }
  async function listeLocale() {
    const z = $('#bk-liste .card-body', app);
    let d;
    try { d = await api('/api/v1/klab/backups', { signal: ctx.signal }); } catch (e) { if (!estAnnulation(e) && ctx.actif()) z.innerHTML = htmlErreur(e); return; }
    if (!ctx.actif()) return;
    LISTE = (d.fichiers || []).slice().sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
    z.innerHTML = LISTE.length ? tableau([{ t: t('kl.th_fichier') }, { t: t('kl.th_date') }, { t: t('kl.th_taille'), num: true }, { t: t('kl.th_actions'), sr: true }],
      LISTE.map((f, i) => `<tr><td><span class="mono">${esc(f.nom)}</span></td><td class="nowrap">${htmlQuand(f.date)}</td><td class="num">${esc(octets(f.taille))}</td>
        <td class="num nowrap">${admin ? `<a class="btn btn-sm" href="/api/v1/klab/backups/${encodeURIComponent(f.nom)}" download="${esc(f.nom)}" aria-label="${esc(t('kl.bk_dl_v', { f: f.nom }))}">${ICA.telecharger}${esc(t('kl.bk_dl'))}</a>
          <button type="button" class="btn btn-sm" data-restaurer="${i}" aria-label="${esc(t('kl.bk_rs_v', { f: f.nom }))}">${ICK.retour}${esc(t('kl.bk_rs'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-supprimer="${i}" aria-label="${esc(t('kl.bk_del_v', { f: f.nom }))}">${ICA.poubelle}${esc(t('kl.bk_del'))}</button>` : ''}</td></tr>`).join(''))
      : `<div class="vide">${esc(t('kl.bk_aucune'))}</div>`;
    if (!ctx.integre) releve();
  }
  $('#bk-relire', app).addEventListener('click', ev => executer(ev.currentTarget, listeLocale));
  $('#bk-liste', app).addEventListener('click', async e => {
    const r = e.target.closest('[data-restaurer]'), s = e.target.closest('[data-supprimer]');
    if (r) restaurer(LISTE[Number(r.dataset.restaurer)]);
    if (s) {
      const f = LISTE[Number(s.dataset.supprimer)];
      const x = await confirmerAction({
        titre: t('kl.c_bkdel_t'), bouton: t('kl.bk_del'), objet: t('kl.c_bkdel_o', { f: f.nom, h: MACHINE, s: octets(f.taille), d: fmtDate(f.date) }), consequences: [t('kl.c_bkdel_1')],
        run: c => api(`/api/v1/klab/backups/${encodeURIComponent(f.nom)}`, { method: 'DELETE', body: c, signal: ctx.signal }),
      });
      if (!x) return;
      toast(t('kl.bkdel_ok', { f: f.nom }));
      listeLocale();
    }
  });
  if (admin) {
    brancherFichiers(zk);
    const fc = $('#bk-creer', app);
    fc.addEventListener('submit', async e => {
      e.preventDefault();
      const p1 = $('#bk-p1', fc), p2 = $('#bk-p2', fc), err = $('[data-err]', fc), res = $('#bk-res', app);
      err.textContent = '';
      if (p1.value.length < 12) { err.textContent = t('kl.ex_long'); p1.focus(); return; }
      if (p1.value !== p2.value) { err.textContent = t('kl.ex_diff'); p2.focus(); return; }
      const phrase = p1.value;
      const r = await confirmerAction({
        titre: t('kl.c_bkcr_t'), bouton: t('kl.ex_go'), objet: t('kl.c_bkcr_o', { h: MACHINE }), consequences: [t('kl.c_bkcr_1')],
        run: c => { res.innerHTML = htmlChargement(t('kl.ex_attente')); return api('/api/v1/klab/backups', { method: 'POST', body: Object.assign({ phrase }, c), signal: ctx.signal }).catch(ex => { res.innerHTML = ''; throw ex; }); },
      });
      if (!r) { res.innerHTML = ''; return; }
      p1.value = ''; p2.value = '';
      res.innerHTML = resOk(`${esc(t('kl.ex_ok', { f: r.nom }))} <span class="mono">${esc(octets(r.taille || 0))}</span> <a class="btn btn-sm" href="/api/v1/klab/backups/${encodeURIComponent(r.nom)}" download="${esc(r.nom)}">${ICA.telecharger}${esc(t('kl.bk_dl'))}</a>`);
      toast(t('kl.ex_ok', { f: r.nom }));
      listeLocale();
    });
    const fph = $('#bk-phrase', app);
    fph.addEventListener('submit', async e => {
      e.preventDefault();
      const p1 = $('#bk-ph1', fph), p2 = $('#bk-ph2', fph), err = $('[data-err]', fph);
      err.textContent = '';
      if (p1.value.length < 12) { err.textContent = t('kl.ex_long'); p1.focus(); return; }
      if (p1.value !== p2.value) { err.textContent = t('kl.ex_diff'); p2.focus(); return; }
      const phrase = p1.value;
      const r = await confirmerAction({
        titre: t('kl.c_ph_t'), bouton: t('kl.ph_go'), objet: t('kl.c_ph_o', { h: MACHINE }), consequences: [t('kl.c_ph_1'), t('kl.c_ph_2')],
        run: c => api('/api/v1/klab/backups/phrase', { method: 'PUT', body: Object.assign({ phrase }, c), signal: ctx.signal }),
      });
      if (!r) return;
      p1.value = ''; p2.value = '';
      toast(t('kl.ph_ok'));
      etatPhrase();
    });
    $('#bk-envoyer', app).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      const inp = $('#bk-fichier', app), prog = $('#bk-prog', app);
      const f = inp.files && inp.files[0];
      if (!f) { toast(t('kl.rs_choisir'), true); inp.focus(); return; }
      if (!NOM_KBAK.test(f.name)) { toast(t('kl.up_nom'), true); inp.focus(); return; }
      prog.innerHTML = `<div class="kl-prog"><span class="mono">${esc(f.name)}</span><progress class="kl-barre" id="bk-pb" max="100" value="0" aria-label="${esc(f.name)}"></progress><span class="mono" id="bk-pt">${esc(octets(0))} / ${esc(octets(f.size))}</span></div>`;
      try {
        const d = await envoyerFichier(`/api/v1/klab/backups/upload/${encodeURIComponent(f.name)}`, f, (a, tot) => {
          const b = $('#bk-pb', app), tt = $('#bk-pt', app);
          if (b) b.value = 100 * a / (tot || 1);
          if (tt) tt.textContent = `${octets(a)} / ${octets(tot)}`;
        });
        $('#bk-pb', app).value = 100;
        toast(t('kl.up_ok', { f: d.nom || f.name }));
        viderFichier(inp);
        listeLocale();
      } catch (e) { prog.innerHTML = resKo(esc(texteRefus(e))); }
    }));
    $('#bk-lister', app).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      const z = $('#bk-dest', app);
      z.innerHTML = htmlChargement();
      try {
        const l = await api('/api/v1/appbackup/destination/files', { method: 'POST', body: {}, signal: ctx.signal });
        const locaux = new Set(LISTE.map(x => x.nom));
        z.innerHTML = (l || []).length ? tableau([{ t: t('kl.th_fichier') }, { t: t('kl.th_date') }, { t: t('kl.th_taille'), num: true }, { t: t('kl.dest_recuperer'), sr: true }],
          l.map(f => `<tr><td class="mono">${esc(f.nom)}</td><td>${f.date ? htmlQuand(f.date) : '—'}</td><td class="num">${esc(octets(f.taille))}</td>
            <td class="num">${locaux.has(f.nom) ? pill(t('kl.dest_deja')) : `<button type="button" class="btn btn-sm" data-recuperer="${esc(f.nom)}">${ICA.telecharger}${esc(t('kl.dest_recuperer'))}</button>`}</td></tr>`).join(''))
          : `<div class="vide">${esc(t('sv.f_vide'))}</div>`;
      } catch (e) { if (!estAnnulation(e)) z.innerHTML = htmlErreur(e); }
    }));
    $('#bk-dest', app).addEventListener('click', e => {
      const b = e.target.closest('[data-recuperer]');
      if (!b) return;
      executer(b, async () => {
        try { await api('/api/v1/klab/backups/fetch', { method: 'POST', body: { nom: b.dataset.recuperer }, signal: ctx.signal }); toast(t('kl.dest_ok', { f: b.dataset.recuperer })); b.outerHTML = pill(t('kl.dest_deja')); listeLocale(); }
        catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
      });
    });
  }
  /* restauration : 1) phrase et aperçu, 2) portée, 3) confirmation, 4) attente du portail */
  function restaurer(f) {
    if (!f) return;
    let apercu = null;
    const dl = dialogueKl({ titre: t('kl.rs_t') });
    dl.el.innerHTML = `<p class="kl-objet">${esc(t('kl.rs_obj', { f: f.nom }))}</p>
      <form class="form-ligne kl-espace" novalidate><div class="champ"><label for="rs-phrase">${esc(t('kl.rs_phrase'))}</label><input class="input" id="rs-phrase" type="password" autocomplete="off"></div>
        <button type="submit" class="btn">${ICK.oeil}${esc(t('kl.rs_lire'))}</button></form>
      <div id="rs-res" class="kl-espace" aria-live="polite"></div>
      <div class="btn-ligne kl-espace"><button type="button" class="btn btn-ghost" data-non>${esc(t('commun.annuler'))}</button><button type="button" class="btn btn-danger-plein" data-go disabled>${ICK.retour}${esc(t('kl.rs_go'))}</button></div>`;
    const ph = $('#rs-phrase', dl.el), res = $('#rs-res', dl.el), go = $('[data-go]', dl.el), fl = $('form', dl.el);
    $('[data-non]', dl.el).addEventListener('click', () => dl.fermer());
    ph.addEventListener('input', () => { apercu = null; go.disabled = true; res.innerHTML = ''; });
    fl.addEventListener('submit', async e => {
      e.preventDefault();
      if (!ph.value) { res.innerHTML = resKo(esc(t('kl.rs_phrase_vide'))); ph.focus(); return; }
      await executer($('button[type="submit"]', fl), async () => {
        res.innerHTML = htmlChargement(t('kl.rs_lecture'));
        try {
          apercu = await api(`/api/v1/klab/backups/${encodeURIComponent(f.nom)}/preview`, { method: 'POST', body: { phrase: ph.value }, signal: ctx.signal });
          res.innerHTML = htmlApercu(apercu, f);
          go.disabled = false;
        } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resKo(esc(texteRefus(ex))); }
      });
    });
    focusDiffere(ph, dl.el);
    go.addEventListener('click', async () => {
      if (!apercu) return;
      const portee = (($('input[name="rs-portee"]:checked', dl.el) || {}).value) === 'donnees' ? 'donnees' : 'tout';
      const phrase = ph.value;
      dl.fermer();
      const r = await confirmerAction({
        titre: t('kl.c_rs_t'), bouton: t('kl.c_rs_b'),
        objet: t('kl.c_rs_o', { h: MACHINE, f: f.nom, v: apercu.version || '?', d: fmtDate(apercu.created), p: t(portee === 'tout' ? 'kl.portee_tout' : 'kl.portee_donnees') }),
        consequences: [t('kl.c_rs_1'), t(portee === 'tout' ? 'kl.c_rs_tout' : 'kl.c_rs_donnees'), t('kl.c_rs_2'), t('kl.c_rs_3')],
        run: c => api(`/api/v1/klab/backups/${encodeURIComponent(f.nom)}/restore`, { method: 'POST', body: Object.assign({ phrase, portee }, c), signal: ctx.signal }),
      });
      if (r) attendreRedemarrage(r);
    });
  }
  function htmlApercu(x, f) {
    const c = (x && x.contenu) || {};
    const autre = x.host && MACHINE && String(x.host).toLowerCase() !== MACHINE.toLowerCase();
    return `<div class="card-sous">${esc(t('kl.p_apercu'))}</div><ul class="specs">
      ${li(t('kl.k_app'), mono(x.app))}${li(t('kl.k_version'), mono(x.version))}${li(t('kl.k_creee'), esc(fmtDate(x.created)))}${li(t('kl.k_hote_src'), mono(x.host))}
      ${li(t('kl.k_base'), esc(c.base_octets ? octets(c.base_octets) : '—'))}${li(t('kl.k_labs_ov'), esc(nf(c.labs_overrides)))}
      ${li(t('kl.k_cfg_in'), c.config ? pill(t('kl.oui'), 'ok') : pill(t('kl.non')))}</ul>
      ${autre ? noteKl('warn', esc(t('kl.rs_autre_hote', { a: x.host, h: MACHINE }))) : ''}
      <fieldset class="kl-radios kl-espace"><legend>${esc(t('kl.portee_leg'))}</legend>
        <label class="case kl-portee"><input type="radio" name="rs-portee" value="tout"${c.config ? ' checked' : ' disabled'}> <span><b>${esc(t('kl.portee_tout'))}</b><span class="faible">${esc(t('kl.portee_tout_d'))}</span></span></label>
        <label class="case kl-portee"><input type="radio" name="rs-portee" value="donnees"${c.config ? '' : ' checked'}> <span><b>${esc(t('kl.portee_donnees'))}</b><span class="faible">${esc(t('kl.portee_donnees_d'))}</span></span></label></fieldset>
      ${noteKl('danger', `<b>${esc(t('kl.rs_avert'))}</b>`)}`;
  }
  function attendreRedemarrage(r) {
    const dl = dialogueVerrouille(t('kl.rw_t'));
    dl.el.innerHTML = `${resOk(`${esc(t('kl.rw_res'))} <span class="mono kl-coupe">${esc(r.sauvegarde_prealable || '—')}</span>`)}
      <div id="rw-etat" class="kl-espace" role="status" aria-live="polite">${htmlChargement(t('kl.rw_attente'))}</div>
      <div class="btn-ligne kl-espace"><button type="button" class="btn btn-primary" data-ok hidden>${esc(t('commun.fermer'))}</button></div>`;
    const ok = $('[data-ok]', dl.el), t0 = Date.now();
    ok.addEventListener('click', () => { dl.fermer(); listeLocale(); });
    const essai = async () => {
      let pret = false;
      try { const x = await fetch('/api/v1/health', { cache: 'no-store', credentials: 'same-origin' }); pret = x.ok; } catch (e) { pret = false; }
      const z = $('#rw-etat', dl.el), ecoule = (Date.now() - t0) / 1000;
      if (!z) return;
      if (pret && ecoule > 4) { z.innerHTML = resOk(esc(t('kl.rw_retour'))); ok.hidden = false; ok.focus(); return; }
      if (ecoule > 180) { z.innerHTML = resAtt(esc(t('kl.rw_long'))); ok.hidden = false; ok.focus(); return; }
      setTimeout(essai, 1500);
    };
    setTimeout(essai, 2000);
  }
  /* planification et destination (routes communes /api/v1/appbackup) ; la restauration passe par l'onglet
     Sauvegardes de l'appliance */
  async function planification() {
    const z = $('#svp-zone', app);
    let p;
    try { p = await api('/api/v1/appbackup', { signal: ctx.signal }); } catch (e) { if (!estAnnulation(e) && ctx.actif()) z.innerHTML = htmlErreur(e); return; }
    if (!ctx.actif()) return;
    const e = p.etat || {}, d = e.derniere, r = e.derniere_reussite;
    z.innerHTML = `${carte(t('sv.etat'), ICA.horloge, `<ul class="specs">
        ${li(t('sv.derniere_reussite'), r ? `${quand(r.ts)} · <span class="mono">${esc(r.nom)}</span> · ${esc(octets(r.taille))}` : pill(t('sv.aucune'), 'warn'))}
        ${li(t('sv.derniere'), `${libelleEtat(d)}${d ? ` ${quand(d.ts)} · ${esc(t(`sv.decl_${d.declencheur || 'manuel'}`))}${d.ok ? '' : `<br><span class="warn-txt">${esc(d.erreur || '')}</span>`}` : ''}`)}
        ${li(t('sv.planif'), p.planif.actif ? `${esc(t('sv.planif_tous', { h: p.planif.heure }))} · ${esc(t('sv.prochaine'))} ${quand(p.prochaine)}` : pill(t('sv.planif_off'), 'warn'))}
        ${li(t('sv.destination'), mono(p.destination_libelle))}${li(t('sv.retention'), esc(t('sv.retention_n', { n: p.retention })))}
        ${li(t('sv.phrase'), '<span data-etat-phrase>…</span>')}</ul>`)}
      <div class="kl-espace">${carte(t('sv.reglages'), ICA.m_reglages, '<div id="svp-form"></div>')}</div>`;
    etatPhrase();
    const zf = $('#svp-form', z);
    zf.innerHTML = `<form class="form-pile" novalidate>
      <div class="grille grille-2"><div class="form-pile">
        <label class="case case-forte"><input type="checkbox" id="sv-actif"${p.planif.actif ? ' checked' : ''}> ${esc(t('sv.planif_case'))}</label>
        <div class="form-2"><div class="champ"><label for="sv-heure">${esc(t('sv.heure'))}</label><input class="input mono" id="sv-heure" type="time" value="${esc(p.planif.heure)}" required></div>
          <div class="champ"><label for="sv-ret">${esc(t('sv.retention'))}</label><input class="input" id="sv-ret" inputmode="numeric" value="${esc(p.retention)}"><span class="aide">${esc(t('sv.retention_aide'))}</span></div></div>
        <div class="champ"><label for="sv-hote">${esc(t('sv.hote'))}</label><input class="input mono" id="sv-hote" value="${esc(p.hote)}" maxlength="63"><span class="aide">${esc(t('sv.hote_aide', { h: p.hote_effectif }))}</span></div>
        <div class="note">${ICA.info}<span>${esc(t('kl.ph_planif'))} <a href="#/appbackup?onglet=appliance" data-vers-phrase>${esc(t('kl.ph_lien'))}</a></span></div>
        ${champsOptions(p.options_schema, p.options)}
        <details class="avance"><summary>${esc(t('sv.syslog'))}</summary><div class="form-pile">
          <label class="case"><input type="checkbox" id="sv-sl"${p.syslog.actif ? ' checked' : ''}> ${esc(t('sv.syslog_case'))}</label>
          <div class="form-2"><div class="champ"><label for="sv-sls">${esc(t('sv.d_serveur'))}</label><input class="input mono" id="sv-sls" value="${esc(p.syslog.serveur)}"></div>
            <div class="champ"><label for="sv-slp">${esc(t('sv.d_port'))}</label><input class="input" id="sv-slp" inputmode="numeric" value="${esc(p.syslog.port)}"></div></div></div></details>
      </div><div><div class="card-sous">${esc(t('sv.destination'))}</div><div id="sv-dest"></div></div></div>
      <div data-essai></div><div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn" id="sv-test">${ICA.test}${esc(t('sv.tester'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    $('[data-vers-phrase]', zf).addEventListener('click', e => { e.preventDefault(); const b = $('#sv-t-appliance', app); if (b) b.click(); const c = $('#bk-ph1', app); if (c) c.focus(); });
    const formD = formDestination($('#sv-dest', zf), p.destination, p.mot_de_passe_defini, 'svd');
    const f = $('form', zf), err = $('[data-err]', f), essai = $('[data-essai]', f);
    $('#sv-test', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      essai.innerHTML = htmlChargement();
      try { resultatEssai(essai, null, formD, await api('/api/v1/appbackup/destination/test', { method: 'POST', body: formD.lire(), signal: ctx.signal })); }
      catch (ex) { if (!estAnnulation(ex)) resultatEssai(essai, ex, formD); }
    }));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      err.textContent = '';
      const corps = Object.assign(formD.lire(), {
        planif: { actif: $('#sv-actif', f).checked, heure: $('#sv-heure', f).value }, retention: parseInt($('#sv-ret', f).value, 10),
        hote: $('#sv-hote', f).value.trim(), options: lireOptions(f, p.options_schema),
        syslog: { actif: $('#sv-sl', f).checked, serveur: $('#sv-sls', f).value.trim(), port: parseInt($('#sv-slp', f).value, 10) || 514 } });
      await executer($('button[type="submit"]', f), async () => {
        try { await api('/api/v1/appbackup', { method: 'PUT', body: corps, signal: ctx.signal }); toast(t('sv.enregistre')); planification(); }
        catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      });
    });
  }
  listeLocale();
  etatPhrase();
  if (admin) planification(); else $('#svp-zone', app).innerHTML = `<div class="vide">${esc(t('kl.tb_admin_seul'))}</div>`;
}

/* ================================================================== Ports (composant commun ports-view.js) */
let portsVue = null;
const themePorts = () => (window.kyTheme && window.kyTheme.actuel() === 'clair' ? 'light' : 'dark');
if (window.kyTheme) {
  window.kyTheme.surChangement(() => {
    if (portsVue && portsVue.isConnected && window.PortsView) {
      portsVue.classList.remove('psv-auto', 'psv-light', 'psv-dark');
      portsVue.classList.add('psv-' + themePorts());
    }
  });
}
function ecranPorts(app) {
  if (!window.PORTS_DATA || !window.PortsView) { app.innerHTML = htmlErreur(new Error(t('kl.ports_absent'))); return; }
  app.innerHTML = `${entetePage(t('adm.ports'))}<p class="faible kl-sous-titre">${esc(t('kl.ports_sous'))}</p><section class="card kl-espace"><div class="card-body" id="ports-vue"></div></section>`;
  portsVue = $('#ports-vue', app);
  window.PortsView.render(portsVue, window.PORTS_DATA, LANGUE === 'fr' ? 'fr' : 'en', themePorts());
  releve();
}
