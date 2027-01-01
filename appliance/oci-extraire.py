#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extrait la racine d'une image de conteneur publique (registre Docker Hub, API OCI « distribution »), épinglée par
son empreinte, dans un dossier : sert à figer guacd (guacamole/guacd 1.6.0, FreeRDP 2.11.7)
dans l'image de l'appliance. Debian 13 n'a ni guacd ni FreeRDP 2 .

Toute pièce est vérifiée : l'index (empreinte demandée), le manifeste linux de l'architecture (empreinte donnée par l'index), la
configuration et chaque couche (empreintes données par le manifeste). Couches appliquées dans l'ordre, fichiers
« whiteout » (.wh.*) traités, chemins hors du dossier, périphériques et bits SUID/SGID refusés (filtre « tar » de
tarfile + contrôles ici). Aucun outil de conteneur (docker, podman, skopeo) n'est nécessaire.

Usage : oci-extraire.py <dépôt> <sha256:empreinte de l'index ou du manifeste> <dossier> [--arch amd64|arm64] [--cache <dossier>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tarfile
import urllib.request

REGISTRE = 'https://registry-1.docker.io'
AUTH = 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:{depot}:pull'
VARIANTES = {'amd64': (None, ''), 'arm64': (None, '', 'v8')}        # v8 : le seul arm64 courant, nommé ou non
TYPES = ', '.join(('application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json',
                   'application/vnd.oci.image.manifest.v1+json',
                   'application/vnd.docker.distribution.manifest.v2+json'))


def jeton(depot: str) -> str:
    with urllib.request.urlopen(AUTH.format(depot=depot), timeout=60) as r:
        return json.load(r)['token']


def lire(depot: str, j: str, quoi: str, empreinte: str, accept: str | None = None, sortie: str | None = None) -> bytes:
    req = urllib.request.Request(f'{REGISTRE}/v2/{depot}/{quoi}/{empreinte}',
                                 headers={'Authorization': f'Bearer {j}', **({'Accept': accept} if accept else {})})
    algo, _, attendu = empreinte.partition(':')
    if algo != 'sha256' or len(attendu) != 64:
        raise SystemExit(f'empreinte sha256 attendue : {empreinte}')
    h = hashlib.sha256()
    morceaux = []
    with urllib.request.urlopen(req, timeout=600) as r:
        f = open(sortie + '.partiel', 'wb') if sortie else None
        try:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                h.update(b)
                if f:
                    f.write(b)
                else:
                    morceaux.append(b)
        finally:
            if f:
                f.close()
    if h.hexdigest() != attendu:
        if sortie:
            os.unlink(sortie + '.partiel')
        raise SystemExit(f'{quoi} {empreinte} : empreinte fausse ({h.hexdigest()})')
    if sortie:
        os.replace(sortie + '.partiel', sortie)
        return b''
    return b''.join(morceaux)


def appliquer(couche: str, dossier: str) -> int:
    n = 0
    racine = os.path.realpath(dossier)
    with tarfile.open(couche, 'r:*') as t:
        membres = []
        for m in t.getmembers():
            nom = os.path.normpath(m.name.lstrip('/'))
            if nom.startswith('..') or os.path.isabs(nom):
                raise SystemExit(f'chemin refusé : {m.name}')
            base, feuille = os.path.split(nom)
            if feuille == '.wh..wh..opq':                     # dossier opaque : contenu des couches précédentes retiré
                d = os.path.join(dossier, base)
                if os.path.isdir(d) and not os.path.islink(d):
                    for x in os.listdir(d):
                        p = os.path.join(d, x)
                        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
                continue
            if feuille.startswith('.wh.'):                    # fichier retiré par cette couche
                p = os.path.join(dossier, base, feuille[4:])
                if os.path.lexists(p):
                    shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
                continue
            if m.ischr() or m.isblk() or m.isfifo():
                continue                                      # périphériques : jamais dans l'image (PrivateDevices)
            m.mode &= ~(stat.S_ISUID | stat.S_ISGID)
            p = os.path.join(dossier, nom)
            if os.path.lexists(p) and not (os.path.isdir(p) and m.isdir()):
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
            reel = os.path.realpath(os.path.dirname(p))
            if reel != racine and not reel.startswith(racine + os.sep):
                raise SystemExit(f'chemin hors du dossier par un lien : {m.name}')
            m.uid = m.gid = 0
            m.uname = m.gname = 'root'
            membres.append(m)
            n += 1
        t.extractall(dossier, members=membres, filter='tar', numeric_owner=True)
    return n


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument('depot')
    a.add_argument('empreinte')
    a.add_argument('dossier')
    a.add_argument('--arch', choices=('amd64', 'arm64'), default='amd64')
    a.add_argument('--cache', default=None)
    o = a.parse_args()
    if os.path.exists(o.dossier) and os.listdir(o.dossier):
        raise SystemExit(f'{o.dossier} : dossier vide attendu')
    os.makedirs(o.dossier, exist_ok=True)
    cache = o.cache or os.path.join(os.path.dirname(os.path.abspath(o.dossier)), 'oci-cache')
    os.makedirs(cache, exist_ok=True)
    j = jeton(o.depot)
    m = json.loads(lire(o.depot, j, 'manifests', o.empreinte, TYPES))
    if m.get('manifests'):
        choix = [x for x in m['manifests'] if (x.get('platform') or {}).get('os') == 'linux'
                 and (x.get('platform') or {}).get('architecture') == o.arch
                 and (x.get('platform') or {}).get('variant') in VARIANTES[o.arch]]
        if len(choix) != 1:
            raise SystemExit(f'index : un seul manifeste linux/{o.arch} attendu')
        m = json.loads(lire(o.depot, j, 'manifests', choix[0]['digest'], TYPES))
        print(f'manifeste linux/{o.arch} : {choix[0]["digest"]}')
    conf = json.loads(lire(o.depot, j, 'blobs', m['config']['digest']))
    if conf.get('architecture') != o.arch or conf.get('os') != 'linux':
        raise SystemExit(f'configuration : linux/{o.arch} attendu')
    ids = conf.get('rootfs', {}).get('diff_ids') or []
    couches = m['layers']
    if len(ids) != len(couches):
        raise SystemExit('nombre de couches différent de la configuration')
    total = 0
    for c in couches:
        f = os.path.join(cache, c['digest'].replace(':', '-'))
        if not os.path.exists(f):
            lire(o.depot, j, 'blobs', c['digest'], sortie=f)
        else:
            h = hashlib.sha256()
            with open(f, 'rb') as x:
                for b in iter(lambda: x.read(1 << 20), b''):
                    h.update(b)
            if 'sha256:' + h.hexdigest() != c['digest']:
                raise SystemExit(f'cache : {c["digest"]} altéré')
        total += appliquer(f, o.dossier)
    with open(os.path.join(o.dossier, '.oci-image.json'), 'w') as f:
        json.dump({'depot': o.depot, 'empreinte': o.empreinte, 'config': m['config']['digest'],
                   'couches': [c['digest'] for c in couches], 'env': conf.get('config', {}).get('Env'),
                   'cmd': conf.get('config', {}).get('Cmd'), 'user': conf.get('config', {}).get('User')}, f, indent=1)
    print(f'{o.depot}@{o.empreinte} : {len(couches)} couches, {total} entrées extraites dans {o.dossier}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
