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


def bloc(debut: str, fin: str) -> str:
    """Lignes du script de construction, exécutées telles quelles dans les essais."""
    t = lire('build-appli.sh')
    i = t.index(debut)
    return t[i:t.index(fin, i) + len(fin)]


@pytest.mark.parametrize('env, suffixe, machine, autre', [('', '', 'x86_64', 'aarch64'), ('ARCH=amd64\n', '', 'x86_64', 'aarch64'),
                                                          ('ARCH="arm64"\n', '-arm64', 'aarch64', 'x86_64')])
def test_architecture_du_socle_et_roues(tmp_path, env, suffixe, machine, autre):
    """Architecture lue dans socle.env ; roues compilées de cette architecture seulement, les mêmes versions des deux côtés."""
    (tmp_path / 'socle.env').write_text('VERSION=0.0.2\n' + env)
    s = (f'set -euo pipefail\nDSOCLE={tmp_path}\ntelecharger() {{ :; }}\n' + bloc('ARCH="$(sed', 'esac\n') + bloc('WHEELS_LISTE=', '<<< "$WHEELS_LISTE"\n')
         + 'echo "$SUFFIXE"; printf "%s\\n" $WHEELS')
    r = subprocess.run(['bash', '-c', s], capture_output=True, text=True, check=True).stdout.splitlines()
    assert r[0] == suffixe and not [x for x in r if autre in x]
    roues = sorted(re.match(r'([a-z]+-[\d.]+)-.*\.whl:[0-9a-f]{64}$', x).group(1) for x in r[1:])
    assert roues == ['cffi-2.0.0', 'cryptography-51.0.1', 'pyspnego-0.13.0', 'smbprotocol-1.18.0']
    assert len([x for x in r if x.split(':')[0].endswith(f'_{machine}.whl')]) == 2


def test_architecture_inconnue_refusee(tmp_path):
    (tmp_path / 'socle.env').write_text('ARCH=armhf\n')
    r = subprocess.run(['bash', '-c', f'DSOCLE={tmp_path}\n' + bloc('ARCH="$(sed', 'esac\n')], capture_output=True, text=True)
    assert r.returncode == 2 and 'armhf' in r.stderr
    t = lire('build-appli.sh')
    assert 'mv "$OUT/klab-$V$SUFFIXE.SHA256SUMS"' in t and '"$G" --arch "$ARCH"' in t


def test_unites_sur_les_deux_architectures():
    """/lib64 et les dossiers de bibliothèques d'une architecture manquent sur l'autre : sans « - », systemd refuse l'unité."""
    for p in [*(A / 'systemd').glob('*.service'), A / 'conf' / 'nginx-durci.conf']:
        for x in re.findall(r'^(?:ExecPaths|ReadOnlyPaths|BindReadOnlyPaths)=(.+)$', p.read_text(), re.M):
            assert not [c for c in x.split() if re.match(r'/(usr/)?lib(64|/[a-z0-9_]+-linux-gnu)', c)], f'{p.name} : {x}'


def test_guacd_sans_shell_ni_autorite(tmp_path):
    """Une autorité publique ferait accepter par FreeRDP un autre certificat que celui retenu pour le lab."""
    g = tmp_path / 'guacd'
    for f in ('bin/busybox', 'sbin/apk', 'etc/ssl/certs/ca-certificates.crt', 'etc/ssl/certs/ca-cert-NetLock_Arany.pem', 'etc/ca-certificates.conf',
              'usr/share/ca-certificates/mozilla/x.crt', 'etc/ssl/openssl.cnf', 'opt/guacamole/lib/libfreerdp2.so.2.11.7'):
        (g / f).parent.mkdir(parents=True, exist_ok=True)
        (g / f).write_text('')
    (g / 'bin' / 'sh').symlink_to('/bin/busybox')
    (g / 'etc' / 'ssl' / 'cert.pem').symlink_to('certs/ca-certificates.crt')
    (g / 'etc' / 'ssl1.1').mkdir()
    (g / 'etc' / 'ssl1.1' / 'cert.pem').symlink_to('/etc/ssl/cert.pem')
    controles = bloc('NOMS="$(find', "l'image : $AUTORITES\" >&2; exit 1; }\n")
    lancer = lambda s: subprocess.run(['bash', '-c', f'set -euo pipefail\nG={g}\n{s}'], capture_output=True, text=True)  # noqa: E731
    assert 'autorités' in lancer(controles).stderr
    r = lancer(bloc('rm -rf "$G/sbin/apk"', 'cert.pem\n') + controles)
    assert r.returncode == 0, r.stderr
    assert sorted(str(p.relative_to(g)) for p in g.rglob('*') if not p.is_dir()) == ['etc/ssl/openssl.cnf', 'opt/guacamole/lib/libfreerdp2.so.2.11.7']


def test_guacd_meme_image_partout():
    """Conteneurs et appliance : la même image amont, par la même empreinte d'index (amd64 et arm64)."""
    e = re.search(r'^GUACD_EMPREINTE=(sha256:[0-9a-f]{64})', lire('build-appli.sh'), re.M).group(1)
    assert f'image: guacamole/guacd:1.6.0@{e}\n' in (A.parent / 'backend' / 'docker-compose.yml').read_text()
    assert '"1.6.0"' in lire('sbom.py') and "b'cert-fingerprints'" in lire('controle-image.sh')


@pytest.mark.parametrize('arch', ['amd64', 'arm64'])
def test_image_de_guacd_de_la_bonne_architecture(tmp_path, monkeypatch, arch):
    import importlib.util
    import json
    spec = importlib.util.spec_from_file_location('oci_extraire', A / 'oci-extraire.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    pieces = {'index': {'manifests': [{'digest': a, 'platform': {'os': 'linux', 'architecture': a, **v}} for a, v in
                                      (('amd64', {}), ('arm64', {'variant': 'v8'}), ('arm', {'variant': 'v7'}), ('386', {}))]}}
    for a in ('amd64', 'arm64'):
        pieces |= {a: {'config': {'digest': f'c-{a}'}, 'layers': []}, f'c-{a}': {'architecture': a, 'os': 'linux'}}
    monkeypatch.setattr(m, 'jeton', lambda depot: '')
    monkeypatch.setattr(m, 'lire', lambda depot, j, genre, e, types='', sortie=None: json.dumps(pieces[e]))
    monkeypatch.setattr('sys.argv', ['x', 'd/i', 'index', str(tmp_path / 'r'), '--arch', arch])
    assert m.main() == 0 and json.loads((tmp_path / 'r' / '.oci-image.json').read_text())['config'] == f'c-{arch}'
    pieces[f'c-{arch}']['architecture'] = 'autre'
    monkeypatch.setattr('sys.argv', ['x', 'd/i', 'index', str(tmp_path / 's'), '--arch', arch])
    with pytest.raises(SystemExit, match=f'linux/{arch} attendu'):
        m.main()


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
