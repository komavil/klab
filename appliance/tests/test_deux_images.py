# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance à deux images (socle et klab) : contenu des scripts de construction et réglages de l'image de klab. Rien
n'est construit : syntaxe, refus avant tout travail, valeurs exigées."""
import os
import re
import subprocess
from pathlib import Path

import pytest

A = Path(__file__).resolve().parents[1]
lire = lambda *p: (A.joinpath(*p)).read_text(encoding='utf-8')  # noqa: E731


def test_scripts_valides_et_refus_avant_tout_travail(tmp_path):
    assert subprocess.run(['bash', '-n', str(A / 'build-appli.sh')]).returncode == 0
    for s in ('configurer-systeme.sh', 'controle-image.sh', 'klab-ctl'):
        if lire(s).startswith('#!/bin/sh'):
            assert subprocess.run(['sh', '-n', str(A / s)]).returncode == 0, s
    for args, mot in (([], 'usage'), (['image', '1.1'], 'x.y.z'), (['image', '1.1.0', '--inconnue'], 'option inconnue')):
        r = subprocess.run(['bash', str(A / 'build-appli.sh'), *args], capture_output=True, text=True, cwd=tmp_path)
        assert r.returncode == 2 and mot in r.stderr, r.stderr
    assert not [f for f in ('build-immuable.sh', 'configurer-appli.sh', 'suid-attendus.txt') if (A / f).exists()]


def test_construction_de_l_image():
    t = lire('build-appli.sh')
    assert t.index('systemd-sysusers') < t.index('apt-get install -y')               # numéros fixes avant les paquets
    assert "--passphrase ''" not in t and '--passphrase-fd 3' in t and 'COURANTE=$PAIRE' in t
    assert '--label KLAB' in t and '--repris "$ICI/socle/repris"' in t and '--cle-socle "$CLE_SOCLE"' in t
    assert ' archive ' in t and 'status --porcelain' in t                            # seulement le contenu du commit
    assert "-name '*.ko*'" in t and 'dkms' in t and '--socle-max "${SVER%.*}.999"' in t      # aucun module noyau
    assert re.search(r'FORMATS=iso,ova,usb$', t, re.M)
    # guacd : image amont épinglée par empreinte, sans gestionnaire de paquets ni interpréteur
    assert re.search(r'^GUACD_EMPREINTE="?sha256:[0-9a-f]{64}', t, re.M) and 'busybox' in t


def test_socle_avec_etats_scelles_exige():
    """klab scelle le mot de passe de l'appliance dans le socle (0.0.2) : un socle d'avant est refusé."""
    t = lire('build-appli.sh')
    assert "printf '%s\\n' 0.0.2" in t and '${PREC:+"$PREC"}' in t


def test_postgresql_sans_perl_ni_gestion_de_clusters():
    t = lire('build-appli.sh')
    paquets = re.search(r'^PAQUETS="([^"]+)"', t.replace('\\\n', ' '), re.M).group(1).split()
    assert not {'perl', 'locales', 'postgresql', 'postgresql-common', 'postgresql-client-common'} & set(paquets)
    assert re.search(r'^PAQUETS_PG="postgresql-17 postgresql-client-17"$', t, re.M) and 'dpkg --unpack' in t
    for p in (A / 'klab_socle').glob('*.py'):
        for n, ligne in enumerate(p.read_text().splitlines(), 1):       # enveloppes perl de Debian absentes
            assert not re.search(r"""['"]/usr/bin/(psql|pg_dump|pg_restore|pg_ctl)""", ligne), f'{p.name}:{n}'
    assert "listen_addresses = ''" in lire('conf', 'postgresql.conf')


def test_reglages_de_l_image():
    assert 'sudoers' not in lire('configurer-systeme.sh')
    app = lire('socle', 'app.conf')
    assert 'SOCLE_CMDLINE' not in app and re.search(r'^SOCLE_VERSION=@VERSION@$', app, re.M)
    assert re.search(r'^SOCLE_LABEL=KLAB$', app, re.M)
    assert re.search(r'^SOCLE_PERSISTE="/etc/klab /var/lib/klab /var/lib/klab-coupure"$', app, re.M)         # base et clés : disque de données


def test_fichiers_repris_declares():
    assert [x for x in lire('socle', 'repris').splitlines() if x and x[0] != '#'] == ['/etc/issue', '/etc/nftables.conf']


def test_comptes_a_identifiants_fixes():
    t = lire('sysusers.d', '00-klab.conf')
    assert not re.search(r'^u klab ', t, re.M)                    # à part, klab.conf : essais communs
    for nom, n in (('klab-portail', 962), ('postgres', 963), ('klab-guacd', 964), ('klab-tunnel', 965)):
        assert re.search(rf'^u {nom} {n}:{n} ', t, re.M) and re.search(rf'^g {nom} {n}$', t, re.M), nom
    assert re.search(r'^PORTAIL = 962$', lire('klab_socle', '__init__.py'), re.M)


def test_aucun_shell_pour_les_services_exposes():
    """/usr/lib est exécutable pour les services : le shell klibc du socle, qui s'y trouve, reste interdit."""
    for u in ('klab-portail', 'klab-worker', 'klab-tunnel'):
        t = lire('systemd', f'{u}.service')
        assert 'NoExecPaths=/ -/usr/lib/klibc' in t.splitlines(), u
        ex = re.search(r'^ExecPaths=(.+)$', t, re.M).group(1).split()
        assert not {'/', '/usr', '/usr/bin', '/bin/sh', '/usr/bin/sh', '/usr/bin/dash', '/usr/bin/bash'} & set(ex), u
    assert 'NoExecPaths=/ -/usr/lib/klibc' in lire('conf', 'nginx-durci.conf').splitlines()


def test_ovf_appele_comme_par_le_socle():
    r = subprocess.run(['python3', '-I', str(A / 'ovf.py'), '--version', '1.0.0', '--systeme', 'a', '--donnees',
                        '/nonexistent', '--sortie', 'x'], capture_output=True, text=True, cwd=os.sep)
    assert r.returncode and 'unrecognized' not in r.stderr
    assert '--systeme' in lire('socle-immuable', 'construction', 'construire.sh')


def test_signature_avec_phrase_de_passe(tmp_path):
    """--phrase-fd : la phrase passe par un tube ; bonne phrase = signature valable, mauvaise ou absente = échec. Clé
    jetable, créée ici : le bloc de signature exécuté est celui du script de construction."""
    import os
    import shutil
    import subprocess
    if not all(map(shutil.which, ('gpg', 'gpgv', 'bash'))):
        pytest.skip('gpg absent')
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), *'../build-appli.sh'.split('/'))
    with open(script, encoding='utf-8') as f:
        t = f.read()
    assert '--phrase-fd) PHRASE_FD="$2"; shift 2 ;;' in t and "--passphrase ''" not in t and '--passphrase ""' not in t
    debut = t.index('PHRASE=""\n')
    fin = t.index('\n}\n', t.index('\nsigner() {')) + 3
    h = tmp_path / 'gpg'
    h.mkdir(mode=0o700)
    phrase = 'phrase jetable « essai » 12'
    cle, manifeste = tmp_path / 'cle.gpg', tmp_path / 'manifeste'
    manifeste.write_text('essai\n')
    env = {**os.environ, 'GNUPGHOME': str(h), 'SIGN': str(h), 'SUDO_USER': 'essai', 'CLE': str(cle)}
    subprocess.run(['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0', '--quick-gen-key',
                    'ESSAI (jetable) <essai@exemple.lab>', 'ed25519', 'sign', '1d'], input=phrase.encode(), env=env, check=True,
                   capture_output=True)
    cle.write_bytes(subprocess.run(['gpg', '--export'], env=env, check=True, capture_output=True).stdout)
    # runuser demande root : remplacé par une exécution directe de la même commande
    bash = 'set -euo pipefail\nrunuser() { shift 3; "$@"; }\nPHRASE_FD=0\n' + t[debut:fin] + '\nsigner "$1" "$1.sig"\n'

    def signer(entree):
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)      # aucune phrase en mémoire
        (tmp_path / 'manifeste.sig').unlink(missing_ok=True)
        return subprocess.run(['bash', '-c', bash, 'x', str(manifeste)], input=entree.encode(), env=env, capture_output=True,
                              text=False, timeout=60)
    try:
        r = signer(phrase + '\n')
        assert r.returncode == 0 and (tmp_path / 'manifeste.sig').stat().st_size > 0, r.stderr.decode()
        assert phrase.encode() not in r.stdout + r.stderr
        assert signer('mauvaise phrase\n').returncode != 0 and not (tmp_path / 'manifeste.sig').exists()
        assert signer('').returncode == 2
    finally:
        subprocess.run(['gpgconf', '--kill', 'gpg-agent'], env=env, capture_output=True)


def test_copie_du_socle_conforme():
    """appliance/socle-immuable = copie du socle du workspace à la même étape (quand il est à côté du dépôt)."""
    for ref in (A.parent.parent / '.wt-socle-separe', A.parent.parent / 'socle-immuable'):
        if (ref / 'bin' / 'socle_couches.py').exists():
            break
    else:
        pytest.skip('socle à deux images absent du workspace (dépôt cloné seul)')
    for f in ('bin/socle.py', 'bin/socle_couches.py', 'bin/socle_voies.py', 'bin/socle-suite', 'bin/socle_console.py',
              'bin/socle-disque', 'bin/socle-installateur',
              'construction/construire.sh', 'construction/integrer.sh', 'construction/build-socle.sh',
              'construction/construire-couche.sh', 'construction/garde_fou_couche.py', 'initramfs/socle',
              'initramfs/socle-couches', 'initramfs/hook', 'outils/paires.py', 'outils/banc-deux-images.py'):
        assert (A / 'socle-immuable' / f).read_bytes() == (ref / f).read_bytes(), f
