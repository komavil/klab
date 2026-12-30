# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rien de l'appli ne dépend d'un fichier absent de ses deux images : chaque commande lancée, chaque module Python importé
et chaque unité exigée vient du socle (donnees/socle-0.0.1.txt : contenu relevé dans l'image du socle), de l'appli, ou
d'un paquet ou d'une roue nommés par build-appli.sh. Une commande nouvelle fait échouer ce test tant que son origine n'est
pas dite dans les tables ci-dessous."""
import ast
import re
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
DONNEES = Path(__file__).resolve().parent / 'donnees' / 'socle-0.0.1.txt'
BUILD = (RACINE / 'appliance/build-appli.sh').read_text()
CODE = ['backend/app', 'appliance/klab_socle']
UNITES = 'appliance/systemd'
UNITES_PAQUETS: set[str] = {'vmtoolsd.service',           # alias d'open-vm-tools, paquet du socle
                            'klab-echec.service', 'klab-premier.service', 'klab-socle.service', 'klab.service'}        # fabriquées par ksocle.appliance dans l'image
PROPRES = {'klab-ctl', 'socle', 'guacd'}               # image de klab (guacd : racine de l'image amont), pose du socle
COMMANDES = {'node': 'nodejs', 'nginx': 'nginx', 'postgres': 'postgresql-17'}
# commande -> paquet de l'image de klab
MODULES_PROPRES = {'app', 'ksocle', 'klab_socle'}
MODULES = {'httpx': 'python3-httpx', 'pyVmomi': 'python3-pyvmomi', 'pyVim': 'python3-pyvmomi', 'jwt': 'python3-jwt',
           'asyncpg': 'python3-asyncpg', 'defusedxml': 'python3-defusedxml', 'ldap3': 'python3-ldap3',
           'paramiko': 'python3-paramiko', 'smbprotocol': 'roue:smbprotocol', 'smbclient': 'roue:smbprotocol'}
TOLERES: set[str] = set()

SOCLE = {n: set(v.split()) for n, _, v in (l.partition(': ') for l in DONNEES.read_text().splitlines() if l[:1] != '#')}
PAQUETS = set(re.search(r'^PAQUETS="([^"]+)"', BUILD.replace('\\\n', ' '), re.M).group(1).split())
PAQUETS |= set(re.search(r'^PAQUETS_PG="([^"]+)"', BUILD, re.M).group(1).split())
FICHIERS = [p for d in CODE for p in ([RACINE / d] if (RACINE / d).is_file() else sorted((RACINE / d).rglob('*.py')))
            if '_vendor' not in p.parts and '__pycache__' not in p.parts]
LANCEURS = re.compile(r'(^|_)(run|sh|popen|call|check_call|check_output|executer|lancer|cmd|commande)$', re.I)


def _commandes():
    """(fichier, commande) : premier mot des listes passées à un lanceur (run, Popen…) et arguments de shutil.which."""
    for p in FICHIERS:
        for n in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
            if not isinstance(n, ast.Call) or not n.args:
                continue
            nom = getattr(n.func, 'attr', None) or getattr(n.func, 'id', '')
            a = n.args[0]
            while isinstance(a, ast.BinOp):
                a = a.left
            if nom == 'which' and isinstance(a, ast.Constant):
                yield p, a.value
            elif LANCEURS.search(nom) and isinstance(a, ast.List) and a.elts and isinstance(a.elts[0], ast.Constant) \
                    and isinstance(a.elts[0].value, str):
                yield p, a.elts[0].value


def test_paquets_absents_du_socle():
    assert not PAQUETS & {'openssh-server', 'chrony', 'ifupdown', 'dhcpcd', 'dkms'}
    assert not PAQUETS & SOCLE['paquets'] - TOLERES


def test_commandes_lancees():
    vues, manque = set(), []
    for p, c in _commandes():
        nom = c.rsplit('/', 1)[-1]
        vues.add(nom)
        if nom in SOCLE['commandes'] or nom in PROPRES:
            continue
        if COMMANDES.get(nom) in PAQUETS:
            continue
        manque.append(f'{p.relative_to(RACINE)} : {c}')
    assert not manque, manque
    assert vues & SOCLE['commandes'], 'aucune commande reconnue : le relevé ne marche plus'
    assert not {c for c in COMMANDES if c in SOCLE['commandes']}, 'commande maintenant dans le socle : table à revoir'


def test_modules_python():
    manque = set()
    for p in FICHIERS:
        for n in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
            noms = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                [n.module] if isinstance(n, ast.ImportFrom) and not n.level and n.module else []
            for m in {x.split('.')[0] for x in noms}:
                if m in sys.stdlib_module_names or m in SOCLE['modules'] or m in MODULES_PROPRES:
                    continue
                o = MODULES.get(m)
                if o and (o in PAQUETS or (o.startswith('roue:') and re.search(rf'^{o[5:]}-[0-9]', BUILD, re.M))):
                    continue
                manque.add(f'{p.relative_to(RACINE)} : {m}')
    assert not manque, sorted(manque)


def test_unites_systemd():
    livrees = {p.name for p in (RACINE / UNITES).iterdir()}
    for p in (RACINE / UNITES / n for n in sorted(livrees) if n.endswith('.service')):
        t = p.read_text()
        for l in re.findall(r'^(?:Requires|Wants|BindsTo|PartOf|OnFailure)=(.+)$', t, re.M):
            for u in l.split():
                if '%' not in u:
                    assert u in SOCLE['unites'] or u in livrees or u in UNITES_PAQUETS, f'{p.name} : {u}'
        for l in re.findall(r'^Exec(?!Paths)\w+=[-+!@:]*(\S+)', t, re.M):
            nom = l.rsplit('/', 1)[-1]
            assert nom in SOCLE['commandes'] or nom in PROPRES or COMMANDES.get(nom) in PAQUETS, f'{p.name} : {l}'
