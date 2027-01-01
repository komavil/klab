# SPDX-License-Identifier: AGPL-3.0-or-later
"""Services du portail klab vus par root : base PostgreSQL, environnements et certificats (/run), labs modifiés, travaux qu'un
redémarrage couperait, contrôle de santé.

Règle : root ne suit jamais un lien dans un dossier d'un compte de service ; il lit et écrit SOUS ce compte (`commande`)."""
from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import subprocess
import threading
import time

from ksocle.appliance import moteur as m
from ksocle.appliance import voie

from . import PORTAIL
from . import configuration as c

POSTGRES = 963
DONNEES = os.path.join(m.VAR, 'portail')                          # compte klab-portail : labs modifiés, vignettes, travaux
LABS = os.path.join(DONNEES, 'labs-overrides.yaml')
PGDATA = os.path.join(m.VAR, 'pgdata')
PG_SOCK = '/run/klab-pg'
PG_BIN = '/usr/lib/postgresql/17/bin'
RUN_CONF = m._p('RUN_CONF', '/run/klab-conf')                     # root:klab-portail 0750 : certificats d'autorité
RUN_ACCES = m._p('RUN_ACCES', '/run/klab-acces')                  # klab:klab-portail 2750 : connexion.json, lu par le portail
CONNEXION = os.path.join(RUN_ACCES, 'connexion.json')
ENV_PORTAIL = os.path.join(m.RUN_ENV, 'portail.env')
ENV_TUNNEL = os.path.join(m.RUN_ENV, 'tunnel.env')
CLE_BASE = os.path.join(m.ETC, 'cle-base')                        # chiffre les mots de passe de lab en base ; suit la sauvegarde
CERTIFICATS = {'vcd': 'vcd-ca.pem', 'vcenter': 'vcenter-ca.pem'}
SERVICES = ('klab-portail.service', 'klab-worker.service')
BATTEMENT = m._p('BATTEMENT', '/run/klab-worker/battement')       # touché par le worker à chaque tour réussi
BATTEMENT_MAX = 120
PROC = '/proc'

ETATS = {'deploying': ('lab en cours de déploiement', 'lab being deployed'),
         'destroying': ('lab en cours de destruction', 'lab being destroyed')}
LAB_MAX = 3 * 3600                                                # secondes sans nouvelle : tenu pour bloqué
BUREAU = ('bureau à distance ouvert', 'open remote desktop')
BUREAU_MAX = 12 * 3600                                            # onglet oublié
VAPP = ('opération sur une vApp en cours (capture, snapshot ou mise à jour Windows)',
        'vApp operation in progress (capture, snapshot or Windows update)')
VAPP_MAX = 2 * 3600

ECRIRE = r'''
import os, sys
chemin = sys.argv[1]
os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
tmp = chemin + ".ecriture-root"
if os.path.lexists(tmp):
    os.unlink(tmp)
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "wb") as f:
    while b := sys.stdin.buffer.read(1 << 20):
        f.write(b)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, chemin)
'''
LIRE = r'''
import os, stat, sys
chemin, maxi = sys.argv[1], int(sys.argv[2])
try:
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except FileNotFoundError:
    sys.exit(66)
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_size > maxi:
    sys.exit("fichier ordinaire attendu, taille bornée")
with os.fdopen(fd, "rb") as f:
    while b := f.read(1 << 20):
        sys.stdout.buffer.write(b)
'''
ABSENT = 66


# ============================================================================================== sous un compte de service
# initdb lance postgres et « locale -a » par /bin/sh (popen) ; postgres, psql, pg_dump et pg_restore n'en ont pas besoin
EXEC_INITDB = '/usr/bin/env /usr/bin/dash /usr/bin/locale /usr/lib /lib -/lib64'


def commande(uid: int, cmd: list[str], timeout: float = 60, ecrit: str = '', exe: str = '', attendu: int = 0) -> list[str]:
    """Ligne de commande d'une unité éphémère sous le compte `uid`, aussi enfermée que les services, sans réseau, qui n'écrit que
    dans `ecrit` ; `exe` : ses seuls programmes, à la place de ceux des services ; `attendu` : code de sortie qui n'est pas un échec au journal. m.en_compte ne connaît que le compte de l'administration."""
    return ['systemd-run', '--quiet', '--pipe', '--wait', '--collect', '--expand-environment=no', f'--uid={uid}', f'--gid={uid}',
            '--property=DefaultDependencies=no', f'--property=RuntimeMaxSec={int(timeout) + 5}',
            *([f'--property=ReadWritePaths={ecrit}'] if ecrit else []), *(f'--property={x}' for x in m.ENFERMEMENT if not (exe and x.startswith('ExecPaths='))),
            *([f'--property=ExecPaths={exe}'] if exe else []), *([f'--property=SuccessExitStatus={attendu}'] if attendu else []),
            '--property=PrivateNetwork=yes', '--property=RestrictAddressFamilies=AF_UNIX', '--',
            '/usr/bin/env', '-i', 'PATH=/usr/sbin:/usr/bin', 'LC_ALL=C.UTF-8', 'HOME=/nonexistent', *cmd]


def sous(uid: int, cmd: list[str], timeout: float = 60, entree=None, ecrit: str = '', brut: bool = False, exe: str = '', attendu: int = 0):
    return m._run(commande(uid, cmd, timeout, ecrit, exe, attendu), timeout, entree, brut)


def ecrire(uid: int, chemin: str, donnees: bytes, ecrit: str) -> None:
    p = sous(uid, ['/usr/bin/python3', '-I', '-c', ECRIRE, chemin], 600, donnees, ecrit, True)
    if p.returncode:
        raise RuntimeError(f'écriture de {chemin} refusée : {m.raison(p)}')


def psql(sql: str, timeout: float = 60, borne: int = 65536) -> str | None:
    """Réponse de la base au rôle klab, sous le compte du portail ; None si elle ne répond pas. Le portail peut avoir piégé sa
    base : `borne` octets gardés, arrêtée au délai."""
    cmd = commande(PORTAIL, [f'{PG_BIN}/psql', '-X', '-A', '-t', '-F', ' ', '-h', PG_SOCK, '-U', 'klab', '-d', 'klab', '-c', sql], timeout)
    try:
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
            garde = threading.Timer(timeout, p.kill)
            garde.start()
            try:
                b = p.stdout.read(borne + 1)
                if len(b) > borne:
                    p.kill()
                return b[:borne].decode('utf-8', 'replace') if p.wait() == 0 else None
            finally:
                garde.cancel()
                p.kill()
    except OSError:
        return None


def psql_admin(sql: str, base: str = 'postgres') -> str:
    p = sous(POSTGRES, [f'{PG_BIN}/psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', PG_SOCK, '-U', 'postgres', '-d', base,
                        '-c', sql], 120)
    if p.returncode:
        raise RuntimeError(f'base : {m.raison(p)}')
    return p.stdout.strip()


# ============================================================================================== démarrage
def premier(config: dict, etat: dict) -> None:
    """Dossiers du disque de données et de /run, base créée une fois. Une erreur ici empêche les services de démarrer."""
    for chemin, uid, gid, mode in ((DONNEES, PORTAIL, PORTAIL, 0o700), (PGDATA, POSTGRES, POSTGRES, 0o700),
                                   (os.path.join(m.DONNEES_APP, 'sauvegardes'), None, None, 0o700),
                                   # setgid : les fichiers de klab y appartiennent au groupe du portail, qui ne fait que lire
                                   (RUN_ACCES, m.UID, PORTAIL, 0o2750)):
        if uid is None:                                           # dans un dossier du compte : créé sous ce compte
            p = m.en_compte(['/usr/bin/python3', '-I', '-c', 'import os, sys; os.makedirs(sys.argv[1], 0o700, exist_ok=True)', chemin], 30)
            if p.returncode:
                raise RuntimeError(f'{chemin} : {m.raison(p)}')
            continue
        if os.path.islink(chemin):
            raise RuntimeError(f'{chemin} est un lien symbolique : refusé')
        os.makedirs(chemin, mode=0o700, exist_ok=True)
        os.lchown(chemin, uid, gid)
        os.chmod(chemin, mode)
    if not os.path.exists(os.path.join(PGDATA, 'PG_VERSION')):
        p = sous(POSTGRES, [f'{PG_BIN}/initdb', '-D', PGDATA, '-U', 'postgres', '--auth=peer', '-E', 'UTF8', '--locale=C.UTF-8',
                            '--data-checksums'], 300, ecrit=PGDATA, exe=EXEC_INITDB)
        if p.returncode:
            raise RuntimeError(f'initdb : {m.raison(p)}')
        m.journal('base PostgreSQL créée')


def pg_init() -> int:
    """klab-ctl pg-init (unité klab-pg-init) : rôle et base « klab » créés s'ils manquent, sans superutilisateur."""
    for _ in range(60):
        if os.path.exists(os.path.join(PG_SOCK, '.s.PGSQL.5432')):
            break
        time.sleep(1)
    if psql_admin("SELECT count(*) FROM pg_roles WHERE rolname='klab'") == '0':
        psql_admin('CREATE ROLE klab LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION')
    if psql_admin("SELECT count(*) FROM pg_database WHERE datname='klab'") == '0':
        psql_admin("CREATE DATABASE klab OWNER klab ENCODING 'UTF8' TEMPLATE template0")
    psql_admin('REVOKE ALL ON DATABASE postgres FROM PUBLIC')
    return 0


# ============================================================================================== environnements
def cle_base() -> str:
    """Clé des mots de passe de lab en base : tirée une fois, remplacée par celle d'une sauvegarde restaurée."""
    b = m.lire_sans_lien(CLE_BASE, 4096)
    if b and b.strip():
        return b.decode('utf-8').strip('\n')
    import secrets
    v = secrets.token_urlsafe(48)
    m.ecrire_sur(CLE_BASE, v + '\n', 0o600)
    return v


def environnements(d: dict) -> tuple[dict, dict]:
    """(portail et worker, tunnel). La base est jointe par socket Unix, sans mot de passe ; aucun réglage de connexion des
    utilisateurs : le portail le lit dans connexion.json, écrit par l'administration."""
    url = d['portail']['url_publique']
    guac = m.secret('guac')[:32]                                  # AES-256 : 32 caractères exactement
    env = {**c.vers_env(d),
           'KLAB_EDITION': 'immuable', 'KLAB_HOST': re.sub(r'^https://', '', url).split(':')[0], 'KLAB_COOKIE_SECURE': 'true',
           'KLAB_DATABASE_URL': f'postgresql://klab@/klab?host={PG_SOCK}', 'KLAB_LABS_YAML': f'{m.APP_DIR}/labs.yaml',
           'KLAB_LABS_OVERRIDES': LABS, 'KLAB_THUMB_DIR': os.path.join(DONNEES, 'thumbnails'),
           'KLAB_GUAC_TUNNEL_WS': '/guac/ws', 'KLAB_GUAC_LIB_URL': '/guac/guacamole-common.js', 'KLAB_GUAC_SECRET': guac,
           'KLAB_SESSION_SECRET': m.secret('session-portail'), 'KLAB_SECRET_KEY': cle_base(), 'KLAB_CONNEXION': CONNEXION,
           'KLAB_SOCLE_SOCK': m.sock_appelant(PORTAIL), 'KLAB_PAUSE': os.path.join(m.run_appelant(PORTAIL), 'pause.json'),
           **{f'KLAB_{k}': c.secret_clair(d, k) for k in d['secrets']},
           **{f'KLAB_{s.upper()}_CA_BUNDLE': os.path.join(RUN_CONF, f) for s, f in CERTIFICATS.items() if d[s]['ca_pem']}}
    return env, {'KLAB_GUAC_SECRET': guac, 'PORT': '8081', 'HOST': '127.0.0.1', 'GUACD_HOST': '127.0.0.1', 'GUACD_PORT': '4822',
                 'KLAB_GUAC_WS_PATH': '/guac/ws', 'KLAB_GUAC_LIB_PATH': '/guac/guacamole-common.js'}


def services(d: dict, relancer: bool) -> bool:
    """Environnements, certificats et labs du portail remis à la configuration donnée ; ses services relancés s'ils changent. Rend
    « l'administration est à relancer » : jamais."""
    os.makedirs(RUN_CONF, mode=0o750, exist_ok=True)
    os.chown(RUN_CONF, 0, PORTAIL)
    os.chmod(RUN_CONF, 0o750)
    change = False
    for s, nom in CERTIFICATS.items():
        f = os.path.join(RUN_CONF, nom)
        if d[s]['ca_pem']:
            change |= m.ecrire_sur(f, d[s]['ca_pem'], 0o640, PORTAIL)
        elif os.path.lexists(f):
            os.unlink(f)
            change = True
    env, tunnel = environnements(d)
    change |= m.ecrire_env(env, ENV_PORTAIL)
    change_tunnel = m.ecrire_env(tunnel, ENV_TUNNEL)
    try:
        change |= remettre_labs(d)
    except Exception as e:  # noqa: BLE001 - le portail démarre avec les labs de l'image : le dire
        m.alerte('klab-labs-remis', 'warning', f'labs modifiés non réécrits : {str(e)[:300]}',
                 f'changed labs not written again: {m.erreur_en_anglais(e)[:300]}')
    regle = bool(d['vcd']['url'] and d['portail']['url_publique'])
    m.alerte('klab-a-configurer', 'ok' if regle else 'info', 'renseigner l\'adresse du portail et VCD dans Portail, ou restaurer une '
             'sauvegarde', 'fill in the portal address and VCD in Portal, or restore a backup')
    if relancer:
        u = (*(SERVICES if change else ()), *(('klab-tunnel.service',) if change_tunnel else ()))
        if u and (p := m._run(['systemctl', 'try-restart', '--no-block', *u], 60)).returncode:
            raise RuntimeError(f'services du portail non relancés : {m.raison(p)}')
    return False


# ============================================================================================== labs modifiés
def lire_labs() -> str | None:
    p = sous(PORTAIL, ['/usr/bin/python3', '-I', '-c', LIRE, LABS, str(c.LABS_MAX)], 60, brut=True, attendu=ABSENT)
    if p.returncode == ABSENT:
        return None
    if p.returncode:
        raise ValueError(f'fichier des labs modifiés illisible : {m.raison(p)}')
    return p.stdout.decode('utf-8', 'replace') or None


def remettre_labs(d: dict) -> bool:
    """Fichier des labs remis à la version signée ; alerte s'il avait été changé hors de l'interface. Rend « il a changé »."""
    voulu = c.labs_clair(d)
    try:
        ici = lire_labs()
    except ValueError:
        ici = ''
    if ici == voulu:
        return False
    if ici is not None and voulu is not None:
        m.alerte('klab-labs-remis', 'warning', 'fichier des labs modifiés différent de la version signée (changé hors de '
                 'l\'interface ?) : remis à la version signée', 'file of changed labs different from the signed version (changed '
                 'outside the interface?): put back to the signed version')
    # sans labs signés : fichier vide, que le portail lit comme « aucun lab modifié »
    ecrire(PORTAIL, LABS, (voulu or '').encode('utf-8'), DONNEES)
    return True


_SIGNES: list[float] = []


def _quota() -> None:
    """Signature sans confirmation, demandée par le portail : 10 en 10 minutes et 60 en 24 heures, pour qu'un portail compromis ne
    fasse pas sortir de l'historique signé toutes les versions d'avant."""
    t = time.monotonic()
    _SIGNES[:] = [x for x in _SIGNES if t - x < 86400]
    if len(_SIGNES) >= 60 or sum(t - x < 600 for x in _SIGNES) >= 10:
        raise m.Refus('trop d\'enregistrements de labs en peu de temps : ils restent dans le portail et seront signés au prochain '
                      'enregistrement accepté')
    _SIGNES.append(t)


def op(action: str, a: dict, confirmer):
    """labs_enregistrer : seule action du portail, faite par un de ses administrateurs."""
    from ksocle.appliance import cycle
    if action != 'labs_enregistrer':
        return None
    _quota()
    t, auteur = c.valider_labs(a.get('texte')), m._auteur(a.get('auteur'))
    # le verrou global protège la lecture puis l'écriture de la configuration, comme un changement fait depuis l'administration
    with m.verrou():
        r = cycle.changer(c.avec_labs(cycle.courante(), t), f'labs modifiés par {auteur}', auteur)
    return {'n': r.get('n'), 'inchange': r.get('inchange')}


# ============================================================================================== réglages en service
_ENV = re.compile(r'^(KLAB_[A-Z0-9_]+)="((?:[^"\\]|\\.)*)"$', re.M)


def reels(signee: dict) -> dict:
    b = m.lire_sans_lien(ENV_PORTAIL, 1 << 20)
    if b is None:
        raise ValueError(f'{ENV_PORTAIL} : réglages du portail illisibles')
    env = {k: re.sub(r'\\(.)', r'\1', v) for k, v in _ENV.findall(b.decode('utf-8'))}
    try:
        out = c.depuis_env(env)
    except (KeyError, ValueError) as e:
        raise ValueError(f'{ENV_PORTAIL} : {e} illisible') from None
    for s, nom in CERTIFICATS.items():
        out[s]['ca_pem'] = (m.lire_sans_lien(os.path.join(RUN_CONF, nom), 1 << 17) or b'').decode('utf-8')
    out['secrets'] = c.secrets_reels(signee, {k.removeprefix('KLAB_'): v for k, v in env.items() if c.nom_secret(k.removeprefix('KLAB_'))})
    out['labs'] = c.cle_labs_reels(signee, lire_labs())
    return out


# ============================================================================================== travaux
def _labs() -> tuple[list, list]:
    """Labs que le worker déploie ou détruit : (en cours, bloqués). Pendant la pause il ne commence rien : une destruction demandée
    depuis attend, elle n'est pas en cours."""
    if m._etat_service('klab-worker.service') in ('inactive', 'failed') or m._etat_service('klab-postgres.service') != 'active':
        return [], []
    p = voie.en_pause()
    depuis = int(voie._horloge() - float(p['debut'])) if p else 0
    r = psql("SELECT status, extract(epoch FROM now() - updated_at)::bigint, pg_catalog.left(lab_id::text, 60) FROM lab_session WHERE "
             f"status = 'deploying' OR (status = 'destroying' AND updated_at < now() - interval '{depuis} seconds') "
             'ORDER BY updated_at LIMIT 50', 20)
    ici, bloques = [], []                                         # base muette : le contrôle de santé le dit
    for ligne in (r or '').splitlines():
        x = ligne.split(' ', 2)
        if len(x) == 3 and x[0] in ETATS and re.fullmatch(r'-?\d{1,12}', x[1]):
            nom = ''.join(k for k in x[2] if k.isprintable())[:60]
            (ici if -60 <= int(x[1]) <= LAB_MAX else bloques).append(tuple(f'{t} ({nom})' for t in ETATS[x[0]]))
    return ici, bloques


def _bureaux() -> tuple[list, list]:
    """Bureaux RDP ouverts : guacd garde un processus par connexion."""
    pere = m._run(['systemctl', 'show', '-P', 'MainPID', 'klab-guacd.service'], 10).stdout.strip()
    if not pere.isdigit() or pere == '0':
        return [], []
    n = vieux = 0
    maintenant = time.clock_gettime(time.CLOCK_BOOTTIME)
    for pid in filter(str.isdigit, os.listdir(PROC)):
        try:
            with open(f'{PROC}/{pid}/stat', encoding='utf-8', errors='replace') as f:
                x = f.read().rsplit(')', 1)[1].split()            # après le nom, qui peut contenir n'importe quoi
            if x[1] != pere or x[0] in 'ZX':
                continue
            age = maintenant - int(x[19]) / os.sysconf('SC_CLK_TCK')
        except (OSError, IndexError, ValueError):                 # processus fini entre-temps
            continue
        vieux, n = (vieux + 1, n) if age > BUREAU_MAX else (vieux, n + 1)
    return tuple([tuple(f'{t} ({k})' for t in BUREAU)] if k else [] for k in (n, vieux))


def _vapp() -> tuple[list, list]:
    """Opérations longues annoncées par le portail (ksocle.appliance.travaux) : noms et dates seulement, lien refusé."""
    if m._etat_service('klab-portail.service') in ('inactive', 'failed'):
        return [], []
    ages = []
    with contextlib.suppress(OSError):
        fd = os.open(os.path.join(DONNEES, 'travaux'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with os.scandir(fd) as it:
                for _, e in zip(range(1000), it):
                    if e.name.startswith('vapp-'):
                        with contextlib.suppress(OSError):
                            ages.append(time.time() - e.stat(follow_symlinks=False).st_mtime)
        finally:
            os.close(fd)
    vivants = [x for x in ages if -60 <= x <= VAPP_MAX]
    return [VAPP] if vivants else [], [VAPP] if len(ages) > len(vivants) else []


def occupe(complet: bool) -> tuple[list, list]:
    ici, bloques = zip(_labs(), _bureaux(), _vapp())
    return [x for k in ici for x in k], [x for k in bloques for x in k]


# ============================================================================================== santé
def guacd_repond(timeout: float = 5) -> bool:
    """Poignée de main Guacamole : « select rdp » → instruction « args » (greffon RDP chargé)."""
    with contextlib.suppress(OSError):
        with socket.create_connection(('127.0.0.1', 4822), timeout=timeout) as s:
            s.sendall(b'6.select,3.rdp;')
            b = b''
            while b';' not in b and len(b) < 65536 and (x := s.recv(4096)):
                b += x
        return b.startswith(b'4.args,')
    return False


def _api(nom: str, url: str) -> None:
    import ssl
    import urllib.error
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                               # 127.0.0.1, certificat de cette machine
    try:
        with urllib.request.urlopen(url, context=ctx if url.startswith('https') else None, timeout=5) as r:
            d = json.loads(r.read(65536))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'{nom} : HTTP {e.code}') from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f'{nom} : {type(e).__name__}') from None
    if not isinstance(d, dict) or d.get('status') != 'ok':
        raise RuntimeError(f'{nom} : état non « ok »')
    if d.get('version') and m._version() != '?' and d['version'] != m._version():
        raise RuntimeError(f'{nom} : version servie différente de l\'image en service ({m._version()})')


def sante() -> None:
    """Portail en direct et derrière nginx, tour du worker, guacd ; l'administration est contrôlée par le moteur commun."""
    _api('portail', 'http://127.0.0.1:8080/api/health')
    _api('portail (443)', 'https://127.0.0.1/api/health')
    try:
        age = time.time() - os.stat(BATTEMENT, follow_symlinks=False).st_mtime
    except OSError:
        raise RuntimeError('worker : aucun tour réussi depuis son démarrage') from None
    if age > BATTEMENT_MAX:
        raise RuntimeError(f'worker : aucun tour réussi depuis {int(age)} s')
    if not guacd_repond():
        raise RuntimeError('guacd : pas de réponse à « select rdp »')
