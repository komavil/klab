# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde .kbak de klab, faite par root : base PostgreSQL (pg_dump), labs modifiés, réglages du portail et leurs secrets,
réglages de connexion des utilisateurs. Fichier chiffré (ksocle.kbak), rangé dans le dossier de l'administration.

Les réglages de connexion (OIDC, groupes du portail) vivent dans la base d'administration : root les prend dans connexion.json, ce
que l'administration donne au portail, et les rend à l'administration après une restauration ; elle décide de les reprendre."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from ksocle.appliance import cycle
from ksocle.appliance import moteur as m

from . import PORTAIL
from . import configuration as c
from . import portail as p

FORMAT = 'klab-sauvegarde'
DOSSIER = os.path.join(m.DONNEES_APP, 'sauvegardes')
TRAVAIL = os.path.join(m.VAR, '.travail-root')                    # root 0700
PHRASE = os.path.join(m.ETC, 'sauvegarde-phrase')                 # phrase des sauvegardes planifiées, chiffrée par root
NOM = re.compile(r'[A-Za-z0-9._-]{1,120}\.kbak')
INTERVALLE = 600                                                  # sauvegarde planifiée : une toutes les 10 minutes au plus
_planifiee = [0.0]


def _kbak():
    from ksocle import kbak
    return kbak


@contextlib.contextmanager
def _travail():
    os.makedirs(TRAVAIL, mode=0o700, exist_ok=True)
    os.chmod(TRAVAIL, 0o700)
    w = tempfile.mkdtemp(prefix='kbak-', dir=TRAVAIL)
    try:
        yield w
    finally:
        shutil.rmtree(w, ignore_errors=True)


def _place(chemin: str, reserve: int) -> int:
    st = os.statvfs(chemin)
    libre = st.f_bavail * st.f_frsize - reserve
    if libre < 64 << 20:
        raise m.Refus('disque de données presque plein : sauvegarde refusée')
    return libre


def _nom(v) -> str:
    if not isinstance(v, str) or not NOM.fullmatch(v) or '..' in v:
        raise ValueError('nom de sauvegarde invalide')
    return v


def connexion() -> dict:
    """Réglages de connexion que l'administration donne au portail ; {} tant qu'aucun n'est posé."""
    return m.lire_json_sans_lien(p.CONNEXION, 1 << 20) or {}


# ============================================================================================== création
def creer(phrase: str, auteur: str, motif: str = 'manuelle') -> dict:
    kb = _kbak()
    kb.verifier_phrase(phrase)
    d = cycle.courante()
    hote = d['identite']['hostname']
    _place(m.VAR, 512 << 20)
    with _travail() as w:
        contenu = os.path.join(w, 'contenu')
        os.makedirs(contenu, mode=0o700)
        r = p.sous(PORTAIL, [f'{p.PG_BIN}/pg_dump', '-Fc', '--no-owner', '--no-privileges', '-h', p.PG_SOCK, '-U', 'klab', '-d', 'klab'],
                   900, brut=True)
        if r.returncode:
            raise RuntimeError(f'pg_dump : {r.stderr.decode("utf-8", "replace").strip()[-300:]}')
        labs = c.labs_clair(d)
        conf = {'format': FORMAT, 'version': 1, 'application': {k: d[k] for k in c.SECTIONS},
                'secrets': {k: c.secret_clair(d, k) for k in d['secrets']}, 'cle_base': p.cle_base(), 'connexion': connexion()}
        for nom, b in (('base.dump', r.stdout), ('labs-overrides.yaml', (labs or '').encode()),
                       ('config.json', json.dumps(conf, ensure_ascii=False, sort_keys=True).encode())):
            if b:
                with open(os.path.join(contenu, nom), 'wb') as f:
                    os.fchmod(f.fileno(), 0o600)
                    f.write(b)
        nom = kb.nom_fichier('klab', hote, m._version())
        sortie = os.path.join(w, nom)
        ent = kb.creer(sortie, appli='klab', version=m._version(), hote=hote, phrase=phrase, dossier=contenu,
                       extra={'commit': m._commit(), 'motif': motif, 'auteur': m._auteur(auteur)})
        with open(sortie, 'rb') as f:
            p.ecrire(m.UID, os.path.join(DOSSIER, nom), f.read(), m.DONNEES_APP)
    m.journal(f'sauvegarde {nom} créée par {m._auteur(auteur)}')
    return {'nom': nom, 'taille': ent.get('taille'), 'base_octets': len(r.stdout), 'labs': bool(labs),
            'entete': {k: ent.get(k) for k in ('app', 'version', 'created', 'host', 'sha256')}}


def phrase_definir(phrase: str, auteur: str) -> dict:
    """Phrase des sauvegardes planifiées, gardée par root : l'administration ne choisit pas seule la phrase d'un fichier qui
    contient tous les secrets du portail."""
    _kbak().verifier_phrase(phrase)
    m.ecrire_sur(PHRASE, c.chiffrer(phrase) + '\n', 0o600)
    m.journal(f'phrase des sauvegardes planifiées définie par {m._auteur(auteur)}', 'auth.notice')
    return {'definie': True}


def planifiee(auteur: str) -> dict:
    """Sans confirmation, mais chiffrée par la phrase de root : l'appelant obtient un fichier qu'il ne sait pas ouvrir, et une fois
    toutes les 10 minutes au plus, pour ne pas remplir le disque."""
    b = m.lire_sans_lien(PHRASE, 4096)
    if not b:
        raise m.Refus('phrase des sauvegardes planifiées non définie (Administration › Sauvegardes)')
    t, avant = time.monotonic(), _planifiee[0]
    if avant and t - avant < INTERVALLE:
        raise m.Refus('sauvegarde planifiée déjà faite il y a moins de 10 minutes')
    r = creer(c.dechiffrer(b.decode('ascii').strip()), auteur, 'planifiée')
    _planifiee[0] = t                                             # échec : un nouvel essai reste possible
    return r


# ============================================================================================== lecture
def _ouvrir(nom: str, phrase: str, w: str) -> tuple[dict, dict, dict, str]:
    """(en-tête, manifeste, config.json, dossier) d'une sauvegarde lue sous le compte de l'administration."""
    kb, local = _kbak(), os.path.join(w, 'fichier.kbak')
    with open(local, 'wb') as f:
        os.fchmod(f.fileno(), 0o600)
        r = subprocess.run(p.commande(m.UID, ['/usr/bin/python3', '-I', '-c', p.LIRE, os.path.join(DOSSIER, _nom(nom)), str(8 << 30)], 900),
                           stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.PIPE, timeout=900)
    if r.returncode:
        raise m.Refus(f'lecture de {nom} refusée : {r.stderr.decode("utf-8", "replace").strip()[-300:] or "fichier absent"}')
    ent = kb.lire_entete(local)
    kb.verifier_compatibilite(ent, 'klab', m._version())
    dossier = os.path.join(w, 'contenu')
    ent, manifeste = kb.ouvrir(local, phrase, dossier, min(16 << 30, _place(w, 1 << 30)))
    b = m.lire_sans_lien(os.path.join(dossier, 'config.json'), 4 << 20)
    try:
        conf = json.loads(b or b'')
    except ValueError:
        conf = None
    if not isinstance(conf, dict) or conf.get('format') != FORMAT or conf.get('version') != 1 \
            or any(not isinstance(conf.get(k, {}), dict) for k in ('application', 'secrets', 'connexion')):
        raise m.Refus(f'sauvegarde : config.json au format « {FORMAT} » 1 attendu')
    # contenu de la base jamais lu par root : seulement par pg_restore, sous le compte du portail
    base = os.path.join(dossier, 'base.dump')
    entete = b''
    if os.path.isfile(base) and not os.path.islink(base):
        with open(base, 'rb') as f:
            entete = f.read(5)
    if entete != b'PGDMP':
        raise m.Refus('sauvegarde : base.dump n\'est pas une sauvegarde pg_dump')
    return ent, manifeste, conf, dossier


def _labs(dossier: str) -> str | None:
    f = os.path.join(dossier, 'labs-overrides.yaml')
    if not os.path.lexists(f):
        return None
    b = m.lire_sans_lien(f, c.LABS_MAX)
    if b is None:
        raise m.Refus('sauvegarde : labs-overrides.yaml illisible ou trop grand')
    return c.valider_labs(b.decode('utf-8', 'replace'))


def apercu(nom: str, phrase: str) -> dict:
    import yaml
    with _travail() as w:
        ent, manifeste, conf, dossier = _ouvrir(nom, phrase, w)
        labs = _labs(dossier)
        return {**{k: ent.get(k) for k in ('app', 'version', 'created', 'host')}, 'extra': manifeste.get('extra'),
                'contenu': {'base_octets': os.path.getsize(os.path.join(dossier, 'base.dump')),
                            'labs_overrides': len((yaml.safe_load(labs) or {}).get('labs') or {}) if labs else 0,
                            'config': bool(conf.get('application')), 'connexion': bool(conf.get('connexion')),
                            'secrets': sorted(k for k in conf.get('secrets', {}) if c.nom_secret(k))}}


# ============================================================================================== restauration
def restaurer(nom: str, phrase: str, portee: str, auteur: str) -> dict:
    """Tout est contrôlé, puis l'état courant sauvegardé avec la même phrase, avant d'arrêter quoi que ce soit. La base est recréée
    et rejouée sous le rôle klab, jamais en superutilisateur."""
    if portee not in ('tout', 'donnees'):
        raise ValueError('portée : « tout » ou « donnees »')
    with _travail() as w:
        ent, _, conf, dossier = _ouvrir(nom, phrase, w)
        cle = conf.get('cle_base')
        if not isinstance(cle, str) or not 16 <= len(cle) <= 512 or any(x in cle for x in '\n\r\0'):
            raise m.Refus('sauvegarde sans clé de la base : mots de passe de lab indéchiffrables, refusée')
        nv = cycle.courante()
        if portee == 'tout':
            app = conf.get('application') or {}
            nv = m.FORMAT.modifier(nv, {**{k: app[k] for k in c.SECTIONS if k in app}, 'secrets': conf.get('secrets') or {}})
        nv = m.FORMAT.valider(c.avec_labs(nv, _labs(dossier)))
        prealable = creer(phrase, auteur, f'avant restauration de {nom}')['nom']
        m._run(['systemctl', 'stop', *p.SERVICES], 120)
        try:
            p.psql_admin('DROP DATABASE IF EXISTS klab WITH (FORCE)')
            p.psql_admin('ALTER ROLE klab RESET ALL')
            p.psql_admin('CREATE DATABASE klab OWNER klab ENCODING \'UTF8\' TEMPLATE template0')
            with open(os.path.join(dossier, 'base.dump'), 'rb') as f:
                r = p.sous(PORTAIL, [f'{p.PG_BIN}/pg_restore', '--no-owner', '--no-privileges', '--no-comments', '--no-security-labels',
                                     '--single-transaction', '--exit-on-error', '-h', p.PG_SOCK, '-U', 'klab', '-d', 'klab'],
                           1800, f.read(), brut=True)
            p.psql_admin('ALTER ROLE klab RESET ALL')             # réglages de rôle posés par le contenu rejoué
            if r.returncode:
                raise RuntimeError(f'pg_restore : {r.stderr.decode("utf-8", "replace").strip()[-500:]}')
            m.ecrire_sur(p.CLE_BASE, cle + '\n', 0o600)
            v = cycle.changer(nv, f'restauration de {nom} ({portee})', auteur)
            p.services(nv, False)                                 # clé de la base : hors de la configuration, donc jamais vue « changée »
        finally:
            m._run(['systemctl', 'start', *p.SERVICES], 120)
        n = (p.psql('SELECT (SELECT count(*) FROM lab_session), (SELECT count(*) FROM vm_access)', 30) or '').split()
    m.journal(f'sauvegarde {nom} restaurée ({portee}) par {m._auteur(auteur)}')
    return {'restaure': True, 'sauvegarde_prealable': prealable, 'n': v.get('n'),
            'base': dict(zip(('lab_session', 'vm_access'), map(int, n))) if len(n) == 2 else {},
            'depuis': {k: ent.get(k) for k in ('version', 'host', 'created')},
            # à l'administration seule, qui l'applique et ne le montre pas
            'connexion': conf.get('connexion') or {} if portee == 'tout' else {}}


def supprimer(nom: str, auteur: str) -> dict:
    r = m.en_compte(['/usr/bin/python3', '-I', '-c', 'import os, sys; os.unlink(sys.argv[1])', os.path.join(DOSSIER, _nom(nom))], 60)
    if r.returncode:
        raise m.Refus(f'suppression refusée : {r.stderr.strip()[-200:]}')
    m.journal(f'sauvegarde {nom} supprimée par {m._auteur(auteur)}')
    return {'supprime': nom}


def op(action: str, a: dict, confirmer):
    nom, phrase, auteur = str(a.get('nom') or ''), str(a.get('phrase') or ''), str(a.get('auteur') or '?')
    if action == 'sauvegarde_apercu':
        return apercu(nom, phrase)
    if action == 'sauvegarde_planifiee':
        return planifiee(auteur)
    if action == 'sauvegarde_creer':
        confirmer(a, 'sauvegarde de l\'application')
        return creer(phrase, auteur)
    if action == 'sauvegarde_phrase_definir':
        confirmer(a, 'phrase des sauvegardes planifiées')
        return phrase_definir(phrase, auteur)
    if action == 'sauvegarde_supprimer':
        confirmer(a, 'suppression d\'une sauvegarde')
        return supprimer(nom, auteur)
    if action == 'sauvegarde_restaurer':
        confirmer(a, 'restauration d\'une sauvegarde')
        return restaurer(nom, phrase, str(a.get('portee') or ''), auteur)
    return None
