# SPDX-License-Identifier: AGPL-3.0-or-later
"""Partie propre à klab (appliance/klab_socle) : configuration signée, services du portail, travaux, santé, sauvegarde .kbak. Le
moteur commun est essayé par appliance/tests/commun. Rien n'est lancé ici : ni systemd, ni base, ni VM.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import importlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

import pytest

from test_appliance import APPLIANCE, D, N, NOM, RACINE, SYSTEMD, app_conf, env, module, signer, unite  # noqa: F401  (fixture env)

SITE = RACINE / 'backend'
PORTAIL = 962
OIDC = 'https://sso.exemple.test/realms/labs'


@pytest.fixture
def k(env, monkeypatch):  # noqa: F811
    """Moteur de l'essai avec, en attributs : p (portail), c (configuration), b (sauvegarde), s (socle), t (dossier)."""
    m, s, t = env
    m.s, m.t = s, t
    m.p, m.c, m.b = (importlib.import_module(f'klab_socle.{x}') for x in ('portail', 'configuration', 'sauvegarde'))
    monkeypatch.setattr(m.p, 'DONNEES', str(t / 'portail'))
    monkeypatch.setattr(m.p, 'RUN_CONF', str(t / 'run-conf'))
    monkeypatch.setattr(os, 'chown', lambda *a, **x: None)
    for x in (m.ETC, m.VAR):
        os.makedirs(x, exist_ok=True)
    return m


def conf(m, **plus):
    return m.FORMAT.valider(m.FORMAT.modifier(m.FORMAT.usine() if hasattr(m.FORMAT, 'usine') else m.FORMAT.valider({}), plus))


# ============================================================================================== déclaration
def test_declaration():
    assert (D.nom, D.uid, D.entree, app_conf()['SOCLE_LABEL']) == ('klab', 966, 'admin_main', 'KLAB')
    assert D.redirections == {('tcp', 5480): 8443} and set(D.appelants) == {PORTAIL}
    assert set(D.actions_intouchables) == {'sauvegarde_restaurer'}


def test_unites_du_portail_declarees():
    """Une unité oubliée continuerait à exécuter l'ancienne version après un remplacement à chaud."""
    propres = {p.name for p in (APPLIANCE / 'systemd').glob('*.service')}
    communes = {p.name for p in SYSTEMD.glob('*.service')} - {f'{NOM}-echec.service'}
    declares = app_conf()['SOCLE_SERVICES'].split()
    assert propres | communes <= set(declares) and set(declares) - propres - communes == {'nginx.service'}
    assert set(D.unites) <= set(declares)


def test_unite_de_l_administration():
    s = unite('klab.service')['Service']
    assert (s['User'], s['Group'], s['ProtectSystem'], s['CapabilityBoundingSet'], s['NoNewPrivileges']) == ('klab', 'klab', 'strict', '', 'yes')
    assert set(s['ReadWritePaths'].split()) == {'/var/lib/klab/data', '/var/lib/klab/maj', '/run/klab-acces'}
    assert '-m app._vendor.ksocle.serveur app.admin_main:app ' in s['ExecStart'] and '--port 8443' in s['ExecStart']


def test_portail_enferme():
    """Le portail et le worker, exposés, ne voient ni les données de l'administration ni la base ni les secrets de root."""
    for u in ('klab-portail', 'klab-worker'):
        t = (APPLIANCE / 'systemd' / f'{u}.service').read_text()
        s = unite(f'{u}.service')['Service'] if (SYSTEMD / f'{u}.service').is_file() else dict(re.findall(r'(?m)^(\w+)=(.*)$', t))
        assert s['User'] == 'klab-portail' and s['EnvironmentFile'].endswith('/portail.env'), u
        for x in ('NoNewPrivileges=yes', 'ProtectSystem=strict', 'CapabilityBoundingSet=', 'MemoryDenyWriteExecute=yes'):
            assert x in t.splitlines(), (u, x)
        assert all(d in s['InaccessiblePaths'] for d in ('/var/lib/klab/data', '/var/lib/klab/pgdata', '/etc/klab')), u


def test_systemd_run_accepte_la_ligne_du_portail(k):
    from test_revue_securite import analyse_systemd_run
    assert analyse_systemd_run(k.p.commande(962, ['/usr/bin/true'], ecrit='/var/lib/x')) == ''


PG = '/usr/lib/postgresql/17/bin'


def test_initdb_seul_a_lancer_un_shell(k, tmp_path):
    """initdb lance postgres et locale par /bin/sh ; aucune autre commande ni aucun service de la base n'y a droit."""
    from test_revue_securite import analyse_systemd_run
    def exe(cmd):
        return [x.split('=', 2)[2].split() for x in cmd if x.startswith('--property=ExecPaths=')]
    autres, init = exe(k.p.commande(962, ['x'])), exe(k.p.commande(963, ['x'], exe=k.p.EXEC_INITDB))
    assert len(autres) == len(init) == 1 and init[0] == k.p.EXEC_INITDB.split()
    assert not {'/usr/bin/dash', '/usr/bin/sh', '/bin/sh'} & set(autres[0]) and '/usr/bin/python3' not in init[0]
    assert analyse_systemd_run(k.p.commande(963, ['/usr/bin/true'], ecrit='/var/lib/x', exe=k.p.EXEC_INITDB)) == ''
    source = (APPLIANCE / 'klab_socle' / 'portail.py').read_text() + (APPLIANCE / 'klab_socle' / 'sauvegarde.py').read_text()
    assert source.count('exe=EXEC_INITDB') == 1
    for u in (APPLIANCE / 'systemd').glob('*.service'):
        assert not re.search(r'^ExecPaths=.*/(da)?sh\b', u.read_text(), re.M), u.name


def borne(*cmd, delai=120, input=None, **k):
    """Commande bornée, tout son groupe arrêté ensuite : refusé (Docker), « unshare --map-auto » laisse un enfant qui garde la sortie
    ouverte, et subprocess.run n'en revient jamais."""
    with subprocess.Popen([str(x) for x in cmd], stdin=subprocess.DEVNULL if input is None else subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **k) as p:
        try:
            sortie, erreurs = p.communicate(input, timeout=delai)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
    return subprocess.CompletedProcess(cmd, p.returncode, sortie, erreurs)


def espaces() -> bool:
    """Espaces de noms permis ici : d'abord sans --map-auto, qui répond tout de suite."""
    return (borne('unshare', '--map-root-user', '-m', 'true', delai=20).returncode == 0
            and borne('unshare', '--map-root-user', '--map-auto', '-m', 'true', delai=20).returncode == 0)


@pytest.mark.skipif(not os.path.exists(f'{PG}/initdb') or os.geteuid() == 0, reason='PostgreSQL 17 absent, ou root')
@pytest.mark.parametrize('permis', [True, False])
def test_initdb_enferme(k, permis, tmp_path):
    """Le bloc de controle-image.sh, avec le vrai initdb : base créée, et refusée avec les programmes des services (le contrôle voit le défaut)."""
    t = (APPLIANCE / 'controle-image.sh').read_text()
    bloc = t[t.index('unshare -m sh'):t.index('sed -e "s#/var/lib')]
    # compte ordinaire : mêmes montages dans un espace de noms (newuidmap), et nobody à la place de postgres
    bloc = bloc.replace('963', '65534').replace('unshare -m sh -ec \'', 'unshare -m --map-root-user --map-auto sh -ec \'chown 65534:65534 "$1/../pgdata"; ')
    chemins = k.p.EXEC_INITDB if permis else k.p.EXEC_INITDB.replace('/usr/bin/dash /usr/bin/locale ', '')
    (tmp_path / 'racine').mkdir()
    (tmp_path / 'pgdata').mkdir(mode=0o700)
    if not espaces():
        pytest.skip('espaces de noms refusés ici')
    for d in (tmp_path, tmp_path.parent):
        d.chmod(0o755)
    r = borne('sh', '-euc', f'C={tmp_path}; PG={PG}; EXE="{chemins}"\n{bloc}', text=True)
    assert borne('unshare', '--map-root-user', '--map-auto', '-m', 'chown', '-R', '0:0', tmp_path / 'pgdata').returncode == 0
    assert (r.returncode == 0) is permis, r.stderr
    assert (tmp_path / 'pgdata' / 'PG_VERSION').exists() is permis
    assert permis or 'Permission denied' in r.stderr


def test_reponse_config_courante(k, monkeypatch):
    """Ce que lit l'interface (admin_main._publique) : {n, etat, config}, avec toutes ses sections."""
    r = k.op('config_courante')
    sections = re.search(r'^SECTIONS = \((.*?)\)', (SITE / 'app' / 'admin_main.py').read_text(), re.M)[1]
    assert set(r) == {'n', 'etat', 'config'}
    assert {*re.findall(r'"(\w+)"', sections), 'labs', 'identite'} <= set(r['config'])


def test_portail_ne_demande_que_la_signature_des_labs(k):
    for a in ('etat', 'config_ecrire', 'config_courante', 'sauvegarde_creer', 'sauvegarde_planifiee', 'maj_activer', 'acces_sceller',
              'redemarrage_complet'):
        assert a not in D.appelants[PORTAIL], a
    assert D.appelants[PORTAIL] == {'labs_enregistrer', 'apropos'}


# ============================================================================================== configuration signée
def test_aucun_acces_dans_la_configuration_signee(k):
    """Fournisseur OIDC, groupes et secret du client vivent dans la base d'administration."""
    for x in ({'oidc': {'issuer': OIDC}}, {'acces': {'admin_groups': ['x']}}, {'connexion': {}}):
        with pytest.raises(ValueError, match='inconnue'):
            k.FORMAT.valider(x)
    with pytest.raises(ValueError):
        k.FORMAT.modifier(conf(k), {'secrets': {'OIDC_CLIENT_SECRET': 'x'}})


def test_refus_cles_et_valeurs(k):
    for mauvais in ({'vcd': {'url': 'https://a/b\nc'}}, {'vcd': {'url': 'http://vcd.exemple.test'}}, {'quotas': {'max_active_labs': True}},
                    {'rebond': {'rdp_port': 0}}, {'secrets': {'PAS_UN_SECRET': 'x' * 50}}, {'vcd': {'inconnue': 1}},
                    {'vcenter': {'empreinte': 'ab'}}, {'portail': {'url_publique': 'javascript:alert(1)'}},
                    {'vcd': {'ca_pem': '-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----'}}):
        with pytest.raises(ValueError):
            k.FORMAT.modifier(conf(k), mauvais)


def test_secrets_jamais_montres(k):
    d = conf(k, secrets={'VCD_PASSWORD': 'motdepasse-vcd'})
    assert 'motdepasse-vcd' not in json.dumps(d) and k.c.secret_clair(d, 'VCD_PASSWORD') == 'motdepasse-vcd'
    pub = k.FORMAT.publique(d)
    assert pub['secrets']['VCD_PASSWORD'] == {'defini': True} and d['secrets']['VCD_PASSWORD'] not in json.dumps(pub)
    assert pub['secrets']['VCENTER_PASSWORD'] == {'defini': False}
    e = conf(k, secrets={'VCD_PASSWORD': 'un-autre'})
    for x in (k.FORMAT.diff(d, e), k.FORMAT.diff(pub, k.FORMAT.publique(conf(k)))):
        assert x and 'gAAAA' not in json.dumps(x)


def test_reglages_reels_egaux_a_la_version_signee(k, monkeypatch):
    """Ce que les services du portail reçoivent, relu, redonne la configuration : l'enregistrement à l'arrêt ne crée rien pour rien."""
    d = conf(k, portail={'url_publique': 'https://labs.exemple.test'}, vcd={'url': 'https://vcd.exemple.test', 'catalog_exclude': ['a', 'b']},
             quotas={'one_lab_per_user': False, 'max_active_labs': 3}, secrets={'VCD_PASSWORD': 'a"b\\c d$e'})
    monkeypatch.setattr(k.p, 'lire_labs', lambda: None)
    monkeypatch.setattr(k.p, 'ecrire', lambda *a: None)
    os.makedirs(k.RUN_ENV, exist_ok=True)
    assert k.p.services(d, False) is False
    r = k.p.reels(d)
    assert {x: r[x] for x in k.c.SECTIONS} == {x: d[x] for x in k.c.SECTIONS}
    assert r['secrets'] == d['secrets'] and r['labs'] == {}


def test_environnement_du_portail_sans_reglage_de_connexion(k):
    e, tunnel = k.p.environnements(conf(k, portail={'url_publique': 'https://labs.exemple.test'}))
    assert not [x for x in {**e, **tunnel} if 'OIDC' in x or 'GROUP' in x]
    assert e['KLAB_CONNEXION'].endswith('/connexion.json') and e['KLAB_SOCLE_SOCK'] == k.sock_appelant(PORTAIL)


def test_acces_retire_puis_retour_en_arriere_il_reste_retire(k, monkeypatch):
    """Essai concret : version 1 avec un mot de passe VCD et un lab ; accès retirés en version 2 ; retour à la 1 par la page et par le
    crochet du menu de démarrage : les réglages techniques reviennent, ni le secret ni le lab."""
    labs = 'labs:\n  lab-a:\n    title: A\n'
    v1 = k.c.avec_labs(conf(k, vcd={'url': 'https://ancien.exemple.test'}, secrets={'VCD_PASSWORD': 'ancien', 'LAB_VSAN_PASSWORD': 'x'}), labs)
    v2 = {**k.FORMAT.modifier(v1, {'vcd': {'url': 'https://neuf.exemple.test'}, 'secrets': {'VCD_PASSWORD': 'neuf', 'LAB_VSAN_PASSWORD': None}}),
          'labs': {}}
    cycle, ctl = module('cycle'), module('ctl')
    r = cycle.revenir(v2, v1)
    assert r['vcd']['url'] == 'https://ancien.exemple.test'
    assert k.c.secret_clair(r, 'VCD_PASSWORD') == 'neuf' and 'LAB_VSAN_PASSWORD' not in r['secrets'] and r['labs'] == {}
    for n, d in (('v1', v1), ('v2', v2)):
        (k.t / n).write_text(k.FORMAT.texte(d))
    monkeypatch.setattr(ctl.os, 'geteuid', lambda: 0)
    assert ctl.main(['socle-config-revenir', str(k.t / 'v2'), str(k.t / 'v1'), str(k.t / 'sortie')]) == 0
    assert k.FORMAT.lire((k.t / 'sortie').read_text()) == r
    assert app_conf()['SOCLE_CONFIG_REVENIR'] == '/usr/sbin/klab-ctl socle-config-revenir'


# ============================================================================================== labs modifiés
def test_aucun_lab_livre():
    import yaml
    assert yaml.safe_load((SITE / 'labs.yaml').read_text(encoding='utf-8'))['labs'] == {}


def test_labs_controles(k):
    ok = 'labs:\n  lab-a:\n    access_plan:\n      - {vm_role: dc, pwd_env: KLAB_LAB_AD3SITES_PASSWORD}\n'
    d = k.c.avec_labs(conf(k), ok)
    assert ok not in json.dumps(d) and k.c.labs_clair(d) == ok
    for v in ('KLAB_VCD_PASSWORD', 'KLAB_SECRET_KEY', 'KLAB_SESSION_SECRET', 'PATH'):
        with pytest.raises(ValueError):
            k.c.valider_labs(ok.replace('KLAB_LAB_AD3SITES_PASSWORD', v))
    for t in ('a: [', 'x' * (k.c.LABS_MAX + 1), 'labs: []', 'autre: {}', 'labs: {"../x": {}}'):
        with pytest.raises(ValueError):
            k.c.valider_labs(t)


def test_labs_enregistres_par_le_portail_bornes(k, monkeypatch):
    """Dix signatures en dix minutes au plus : un portail compromis ne vide pas l'historique signé."""
    signer(k, conf(k))
    cycle = module('cycle')
    monkeypatch.setattr(cycle, '_appliquer', lambda r, d: r)
    for i in range(10):
        assert k.p.op('labs_enregistrer', {'texte': f'labs:\n  lab-{i}: {{}}\n', 'auteur': 'portail:x'}, None)['n']
    with pytest.raises(k.Refus, match='trop'):
        k.p.op('labs_enregistrer', {'texte': 'labs:\n  z: {}\n', 'auteur': 'portail:x'}, None)
    assert k.p.op('autre', {}, None) is None


# ============================================================================================== travaux
@pytest.fixture
def occ(k, monkeypatch):
    """k.labs : lignes que psql rendrait ; k.proc : faux /proc où guacd est le processus 100."""
    k.labs, k.requetes, k.proc = [], [], k.t / 'proc'
    k.proc.mkdir()
    monkeypatch.setattr(k.p, 'PROC', str(k.proc))
    monkeypatch.setattr(k, '_etat_service', lambda u='': 'active')
    monkeypatch.setattr(k, '_run', lambda cmd, *a, **x: subprocess.CompletedProcess(cmd, 0, '100\n' if 'MainPID' in cmd else '', ''))
    monkeypatch.setattr(k.p, 'psql', lambda sql, *a, **x: k.requetes.append(sql) or '\n'.join(k.labs) + '\n')
    return k


def bureau(k, pid, age, pere=100, etat='S'):
    """Processus de guacd commencé il y a `age` secondes, au nom piégé."""
    debut = int((time.clock_gettime(time.CLOCK_BOOTTIME) - age) * os.sysconf('SC_CLK_TCK'))
    (k.proc / str(pid)).mkdir(exist_ok=True)
    (k.proc / str(pid) / 'stat').write_text(f'{pid} (guacd) S 1 () {etat} {pere} ' + ' '.join(['0'] * 17) + f' {debut} 0 0\n')


def test_labs_en_deploiement_ou_en_destruction(occ):
    occ.labs = ['deploying 2 veeam 13', 'destroying 40 ad-3sites']
    assert occ.p.occupe(False)[0] == [('lab en cours de déploiement (veeam 13)', 'lab being deployed (veeam 13)'),
                                      ('lab en cours de destruction (ad-3sites)', 'lab being destroyed (ad-3sites)')]
    for ligne in (f'deploying {occ.p.LAB_MAX + 5} veeam', 'deploying -90000000 veeam'):       # worker figé, date dans le futur
        occ.labs = [ligne]
        ici, bloques = occ.p.occupe(False)
        assert not ici and len(bloques) == 1
    occ.labs = ['n\'importe quoi', '', 'deploying x y']
    assert occ.p.occupe(True) == ([], [])


def test_destruction_demandee_pendant_la_pause_non_attendue(occ, monkeypatch):
    v = module('voie')
    monkeypatch.setattr(occ.p, 'voie', v)
    monkeypatch.setattr(v, '_horloge', lambda: 1007.0)
    monkeypatch.setattr(v, 'en_pause', lambda: None)
    occ.p.occupe(False)
    assert "interval '0 seconds'" in occ.requetes[-1]
    monkeypatch.setattr(v, 'en_pause', lambda: {'debut': 1000})
    occ.p.occupe(False)
    assert "updated_at < now() - interval '7 seconds'" in occ.requetes[-1]


def test_bureaux_ouverts(occ):
    bureau(occ, 100, 9000, pere=1)
    bureau(occ, 201, 60, pere=1), bureau(occ, 202, 60, etat='Z')       # autre processus, connexion finie
    assert occ.p.occupe(False) == ([], [])
    bureau(occ, 203, 60), bureau(occ, 204, 3600)
    assert occ.p.occupe(False)[0] == [('bureau à distance ouvert (2)', 'open remote desktop (2)')]
    for x in (203, 204):
        bureau(occ, x, occ.p.BUREAU_MAX + 60)                           # onglet oublié
    assert occ.p.occupe(False) == ([], [('bureau à distance ouvert (2)', 'open remote desktop (2)')])


def test_operation_de_vapp_annoncee(occ):
    d = occ.t / 'portail' / 'travaux'
    d.mkdir(parents=True)
    (d / 'vapp-1').touch()
    assert occ.p.occupe(False)[0] == [occ.p.VAPP]
    os.utime(d / 'vapp-1', (time.time() - occ.p.VAPP_MAX - 60,) * 2)
    assert occ.p.occupe(False) == ([], [occ.p.VAPP])
    (d / 'vapp-1').unlink()
    os.rename(d, occ.t / 'ailleurs')
    (occ.t / 'ailleurs' / 'vapp-2').touch()
    os.symlink(occ.t / 'ailleurs', d)                                   # lien posé par un portail compromis : pas suivi
    assert occ.p.occupe(False) == ([], [])


def test_worker_ou_base_arretes_rien_a_attendre(occ, monkeypatch):
    occ.labs = ['deploying 2 veeam']
    for u, e in (('klab-worker.service', 'failed'), ('klab-postgres.service', 'inactive')):
        monkeypatch.setattr(occ, '_etat_service', lambda x='', u=u, e=e: e if x == u else 'active')
        assert occ.p.occupe(True) == ([], [])


def test_reponse_de_la_base_bornee(k, monkeypatch):
    def rend(code):
        monkeypatch.setattr(k.p, 'commande', lambda *a, **x: [sys.executable, '-c', code])
    rend('import sys\nwhile True: sys.stdout.write("x" * 65536)')
    t = time.monotonic()
    assert k.p.psql('x', 20, 1000) in (None, 'x' * 1000) and time.monotonic() - t < 15
    rend('print("deploying 1 veeam")')
    assert k.p.psql('x', 20, 1000) == 'deploying 1 veeam\n'
    rend('import signal; signal.pause()')
    t = time.monotonic()
    assert k.p.psql('x', 1, 1000) is None and time.monotonic() - t < 10


# ============================================================================================== santé
def test_repond_interroge_chaque_service(k, monkeypatch):
    """Portail en direct et derrière nginx (vraies réponses HTTP), worker vivant, guacd ; un seul en défaut suffit."""
    import urllib.request
    rep, vus = {}, []

    class G(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            vus.append(self.path)
            self.send_response(rep[self.path][0])
            self.end_headers()
            self.wfile.write(rep[self.path][1])

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), G)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    vrai, adresses = urllib.request.urlopen, {'http://127.0.0.1:8080/api/health': '/direct', 'https://127.0.0.1/api/health': '/nginx'}
    monkeypatch.setattr(urllib.request, 'urlopen', lambda u, context=None, timeout=5: vrai(
        f'http://127.0.0.1:{srv.server_port}{adresses[u]}', timeout=timeout))
    battement, guacd = k.t / 'battement', [True]
    monkeypatch.setattr(k.p, 'BATTEMENT', str(battement))
    monkeypatch.setattr(k.p, 'guacd_repond', lambda: guacd[0])
    ok = (200, b'{"status": "ok", "version": "9.9.9"}')

    def refuse(motif):
        with pytest.raises(RuntimeError, match=motif):
            k.p.sante()
    try:
        rep.update({x: ok for x in adresses.values()})
        refuse('worker : aucun tour')
        battement.touch()
        k.p.sante()
        for x in adresses.values():
            for r, motif in (((503, b'{"status": "degraded"}'), 'HTTP 503$'), ((200, b'{"status": "ok", "version": "9.9.8"}'), 'version servie'),
                             ((200, b'{"status": "degraded"}'), 'non « ok »'), ((200, b'[]'), 'non « ok »')):
                rep[x] = r
                refuse(motif)
            rep[x] = ok
        os.utime(battement, (time.time() - k.p.BATTEMENT_MAX - 5,) * 2)
        refuse('worker : aucun tour réussi depuis')
        battement.touch()
        guacd[0] = False
        refuse('guacd')
    finally:
        srv.shutdown()
        srv.server_close()
    assert set(vus) == set(adresses.values())


def test_preuve_de_vie_du_worker_au_bon_endroit(k):
    u = (APPLIANCE / 'systemd' / 'klab-worker.service').read_text()
    assert f'\nEnvironment=KLAB_BATTEMENT={k.p.BATTEMENT}\n' in u and '\nRuntimeDirectory=klab-worker\n' in u
    assert 'RuntimeDirectoryPreserve' not in u              # effacée à l'arrêt : jamais celle de la version précédente


# ============================================================================================== sauvegarde .kbak
def test_sauvegarde_et_restauration(k, monkeypatch):
    """Fichier réel, chiffré : base, labs, réglages, secrets et connexion rendus ; rien n'est lu en clair ; la restauration demande
    d'abord une sauvegarde de l'état courant."""
    b, base, ecrits = k.b, b'PGDMP' + os.urandom(64), {}
    d = k.c.avec_labs(conf(k, vcd={'url': 'https://vcd.exemple.test'}, secrets={'VCD_PASSWORD': 'motdepasse-vcd'}), 'labs:\n  a: {}\n')
    cnx = {'emetteur': OIDC, 'client_id': 'klab', 'secret': 'secret-client', 'groupes_admin': ['adm']}
    monkeypatch.setattr(b, 'DOSSIER', str(k.t / 'sv'))
    monkeypatch.setattr(b, 'connexion', lambda: cnx)
    monkeypatch.setattr(k.p, 'sous', lambda uid, cmd, *a, **x: subprocess.CompletedProcess(cmd, 0, base, b''))
    monkeypatch.setattr(k.p, 'ecrire', lambda uid, chemin, donnees, ecrit: ecrits.__setitem__(os.path.basename(chemin), donnees))
    monkeypatch.setattr(b.cycle, 'courante', lambda: d)
    phrase = 'phrase-de-passe-longue'
    r = b.creer(phrase, 'essai')
    fichier = ecrits[r['nom']]
    assert b'motdepasse-vcd' not in fichier and b'secret-client' not in fichier and OIDC.encode() not in fichier
    (k.t / 'sv').mkdir()
    (k.t / 'sv' / r['nom']).write_bytes(fichier)
    monkeypatch.setattr(k.p, 'commande', lambda uid, cmd, *a, **x: [sys.executable, *cmd[1:]])
    a = b.apercu(r['nom'], phrase)
    assert a['contenu']['config'] and a['contenu']['connexion'] and a['contenu']['labs_overrides'] == 1
    assert 'motdepasse-vcd' not in json.dumps(a) and 'secret-client' not in json.dumps(a)
    with pytest.raises(Exception):
        b.apercu(r['nom'], 'mauvaise-phrase-longue')
    # restauration sur une machine neuve
    neuve, faits = conf(k), []
    monkeypatch.setattr(b.cycle, 'courante', lambda: neuve)
    monkeypatch.setattr(b.cycle, 'changer', lambda nv, motif, auteur: faits.append(nv) or {'n': 2})
    monkeypatch.setattr(k.p, 'psql_admin', lambda sql, *a: faits.append(sql) or '')
    monkeypatch.setattr(k.p, 'services', lambda *a: False)
    monkeypatch.setattr(k.p, 'psql', lambda *a, **x: '4 2')
    x = b.restaurer(r['nom'], phrase, 'tout', 'essai')
    assert len(ecrits) == 2 or x['sauvegarde_prealable'] in ecrits
    nv = next(f for f in faits if isinstance(f, dict))
    assert nv['vcd']['url'] == 'https://vcd.exemple.test' and k.c.secret_clair(nv, 'VCD_PASSWORD') == 'motdepasse-vcd'
    assert k.c.labs_clair(nv) == 'labs:\n  a: {}\n' and x['connexion'] == cnx and x['base'] == {'lab_session': 4, 'vm_access': 2}
    assert nv['identite'] == neuve['identite']                  # l'identité de la machine n'est jamais celle de la sauvegarde
    assert b.restaurer(r['nom'], phrase, 'donnees', 'essai')['connexion'] == {}


def test_sauvegarde_planifiee_phrase_de_root(k, monkeypatch):
    with pytest.raises(k.Refus, match='phrase'):
        k.b.planifiee('planification')
    k.b.phrase_definir('phrase-de-passe-longue', 'essai')
    assert 'phrase-de-passe-longue' not in open(k.b.PHRASE).read()
    vues = []
    monkeypatch.setattr(k.b, 'creer', lambda phrase, auteur, motif: vues.append(phrase) or {'nom': 'x.kbak'})
    k.b._planifiee[0] = 0.0
    k.b.planifiee('planification')
    assert vues == ['phrase-de-passe-longue']
    with pytest.raises(k.Refus, match='10 minutes'):
        k.b.planifiee('planification')


# ============================================================================================== base PostgreSQL
def test_format_de_postgresql():
    """Le retour arrière remet l'ancienne version devant une base que la nouvelle a ouverte (migrations appliquées au démarrage,
    jamais défaites). Tables ou colonnes ajoutées (NULL ou valeur par défaut) : remettre l'empreinte à jour. Colonne retirée ou
    renommée, sens changé : retirer aussi « services » de SOCLE_VOIES (docs/systeme-immuable.md)."""
    sql = {p.name: hashlib.sha256(re.sub(r'\s+', ' ', re.sub(r'--[^\n]*', '', p.read_text())).encode()).hexdigest()
           for p in (SITE / 'migrations').glob('*.sql')}
    f = json.loads((APPLIANCE / 'tests' / 'donnees' / 'format-base.json').read_text())
    assert f['migrations'] == sql, f'format de la base changé : {sql}'


def test_ancienne_version_ignore_les_migrations_qu_elle_ne_connait_pas():
    t = (SITE / 'app' / 'db.py').read_text()
    corps = t[t.index('async def apply_migrations'):]
    assert 'MIGRATIONS_DIR.glob("*.sql")' in corps and 'raise' not in corps[:corps.index('return applied')]


def test_insertions_avec_les_noms_des_colonnes():
    fautes = [f'{p.name} : {x}' for p in (SITE / 'app').glob('*.py')
              for x in re.findall(r'(?i)INSERT (?:OR \w+ )?INTO (?!main\.)[a-z_]+ (?:VALUES|SELECT)', p.read_text())]
    assert not fautes


def test_reinitialisation_incomplete_443_ferme():
    assert '\nConditionPathExists=!/run/socle/conf/reinit.json\n' in (APPLIANCE / 'conf' / 'nginx-durci.conf').read_text().split('[Service]')[0]


@pytest.mark.parametrize('u', ['portail', 'worker', 'tunnel'])
def test_reinitialisation_incomplete_ni_portail_ni_labs(u):
    """Comme le service commun : rien ne démarre avec les anciens comptes."""
    assert unite(f'klab-{u}.service')['Unit']['ConditionPathExists'] == '!/run/socle/conf/reinit.json'


# ============================================================================================== arrêt et journal
def test_arret_du_tunnel_borne():
    assert '\nTimeoutStopSec=10s\n' in (SYSTEMD / 'klab-tunnel.service').read_text()


def test_labs_absents_pas_un_echec_au_journal(k, tmp_path, monkeypatch):
    """Fichier des labs jamais écrit : la lecture réussit sans rien rendre, l'unité éphémère n'est pas « en échec »."""
    sorties = []

    def joue(cmd, *a):
        p = subprocess.run([sys.executable, *cmd[cmd.index('-I'):]], capture_output=True, timeout=30)
        sorties.append(p.returncode)
        return p
    monkeypatch.setattr(k.p.m, '_run', joue)
    monkeypatch.setattr(k.p, 'LABS', str(tmp_path / 'labs-overrides.yaml'))
    assert k.p.lire_labs() is None
    (tmp_path / 'labs-overrides.yaml').write_text('labs: {}\n')
    assert k.p.lire_labs() == 'labs: {}\n' and sorties == [0, 0]
    (tmp_path / 'labs-overrides.yaml').unlink()
    (tmp_path / 'labs-overrides.yaml').symlink_to('/etc/hostname')
    with pytest.raises(ValueError, match='illisible'):
        k.p.lire_labs()


def test_sonde_de_guacd_hors_du_journal():
    motif = re.search(r'(?m)^LogFilterPatterns=~(.+)$', (SYSTEMD / 'klab-guacd.service').read_text())[1]
    assert re.search(motif, 'guacd[1]: ERROR: Handshake failed, "connect" instruction was not received.')
    assert not re.search(motif, 'guacd[1]: ERROR: Error connecting to RDP server')
