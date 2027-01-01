#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Contrôle bloquant de l'image klab, lancé dans la racine (chroot) par build-appli.sh : la base, l'API, le
# worker, le tunnel Guacamole et guacd de l'image démarrent vraiment, avec les comptes et l'environnement de
# l'appliance (édition immuable, base par socket Unix en « peer »), et répondent comme attendu. Rien n'est gardé.
set -eu
umask 022
C=/tmp/controle
rm -rf "$C"; install -d -m 0755 "$C"
PG=/usr/lib/postgresql/17/bin
install -d -o postgres -g postgres -m 0700 "$C/pgdata"
install -d -o postgres -g postgres -m 0755 "$C/pgsock"
# comme klab-premier : seuls les programmes d'EXEC_INITDB (portail.py) sont exécutables
EXE="$(sed -n "s/^EXEC_INITDB = '\(.*\)'$/\1/p" /usr/lib/klab-socle/klab_socle/portail.py)"
[ -n "$EXE" ] || { echo "EXEC_INITDB introuvable dans portail.py" >&2; exit 1; }
install -d "$C/racine"
# shellcheck disable=SC2016,SC2086
unshare -m sh -ec 'n=$1; shift; mount --rbind / "$n"; mount -o remount,bind,noexec "$n"
  while [ "$1" != -- ]; do p=${1#-}; shift; if [ -e "$p" ]; then mount --bind "$p" "$n$p"; mount -o remount,bind,exec "$n$p"; fi; done; shift
  exec /usr/sbin/chroot "$n" "$@"' sh "$C/racine" $EXE /usr/bin/setpriv -- \
  /usr/bin/setpriv --reuid=963 --regid=963 --clear-groups -- /usr/bin/env -i PATH=/usr/bin LC_ALL=C.UTF-8 \
  "$PG/initdb" -D "$C/pgdata" -U postgres --auth=peer -E UTF8 --locale=C.UTF-8 --data-checksums >/dev/null
sed -e "s#/var/lib/klab/pgdata#$C/pgdata#" -e "s#/run/klab-pg#$C/pgsock#" \
  /usr/lib/klab/conf/postgresql.conf > "$C/postgresql.conf"
setpriv --reuid=963 --regid=963 --init-groups -- env -i PATH=/usr/bin LC_ALL=C.UTF-8 \
  "$PG/postgres" -D "$C/pgdata" -c config_file="$C/postgresql.conf" > "$C/pg.log" 2>&1 &
PGPID=$!
i=0; while [ ! -S "$C/pgsock/.s.PGSQL.5432" ] && [ $i -lt 60 ]; do i=$((i+1)); sleep 1; done
[ -S "$C/pgsock/.s.PGSQL.5432" ] || { cat "$C/pg.log" >&2; echo "PostgreSQL ne démarre pas" >&2; exit 1; }
psqlp() { setpriv --reuid=963 --regid=963 --clear-groups -- env -i PATH=/usr/bin "$PG/psql" -X -A -t -v ON_ERROR_STOP=1 -h "$C/pgsock" -U postgres -d postgres -c "$1"; }
psqlp 'CREATE ROLE klab LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION' >/dev/null
psqlp "CREATE DATABASE klab OWNER klab ENCODING 'UTF8' TEMPLATE template0" >/dev/null
# aucun port TCP de la base
[ "$(psqlp 'SHOW listen_addresses')" = "" ] || { echo "PostgreSQL écoute en TCP" >&2; exit 1; }
# un autre compte que klab-portail ne peut pas se connecter au rôle klab (peer)
if setpriv --reuid=965 --regid=965 --clear-groups -- env -i PATH=/usr/bin "$PG/psql" -X -h "$C/pgsock" -U klab -d klab -c 'select 1' >/dev/null 2>&1; then
  echo "base : un autre compte que klab-portail se connecte au rôle klab" >&2; exit 1
fi
install -d -o klab-portail -g klab-portail -m 0700 "$C/data" "$C/data/thumbnails" "$C/run"
SECRET="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-32)"
ENVA="PATH=/usr/bin HOME=$C/run TMPDIR=$C/run PYTHONPATH=/usr/lib/klab:/usr/lib/klab/site-packages PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
KLAB_EDITION=immuable KLAB_DATABASE_URL=postgresql://klab@/klab?host=$C/pgsock
KLAB_LABS_YAML=/usr/lib/klab/labs.yaml KLAB_LABS_OVERRIDES=$C/data/labs-overrides.yaml
KLAB_THUMB_DIR=$C/data/thumbnails KLAB_SECRET_KEY=$SECRET KLAB_SESSION_SECRET=$SECRET
KLAB_GUAC_SECRET=$SECRET KLAB_COOKIE_SECURE=true KLAB_PUBLIC_BASE_URL=https://klab.invalid
KLAB_SOCLE_SOCK=$C/absent.sock"
cd /usr/lib/klab
setpriv --reuid=962 --regid=962 --clear-groups --no-new-privs -- env -i $ENVA \
  python3 -P -s -m uvicorn app.main:app --host 127.0.0.1 --port 18080 --no-server-header > "$C/api.log" 2>&1 &
APIPID=$!
# interface d'administration (ksocle) sous le compte klab, sans moteur root
install -d -o klab -g klab -m 0700 "$C/admin" "$C/admin-run"
setpriv --reuid=966 --regid=966 --clear-groups --no-new-privs -- env -i PATH=/usr/bin HOME=$C/admin-run \
  TMPDIR=$C/admin-run PYTHONPATH=/usr/lib/klab:/usr/lib/klab/site-packages PYTHONDONTWRITEBYTECODE=1 \
  PYTHONNOUSERSITE=1 KLAB_DONNEES=$C/admin KLAB_SOCLE_SOCK=$C/absent.sock \
  KLAB_SBOM=/usr/lib/klab/sbom.cdx.json KLAB_VEX=/usr/share/klab/vex.cdx.json \
  python3 -P -s -m uvicorn app.admin_main:app --host 127.0.0.1 --port 18082 --no-server-header > "$C/admin.log" 2>&1 &
ADMPID=$!
setpriv --reuid=962 --regid=962 --clear-groups --no-new-privs -- env -i $ENVA KLAB_VCD_URL= \
  timeout 8 python3 -P -s -m app.worker > "$C/worker.log" 2>&1 || true
cd /usr/lib/klab/guac-tunnel
setpriv --reuid=965 --regid=965 --clear-groups --no-new-privs -- env -i PATH=/usr/bin HOME=/nonexistent NODE_ENV=production \
  KLAB_GUAC_SECRET="$SECRET" PORT=18081 HOST=127.0.0.1 GUACD_HOST=127.0.0.1 GUACD_PORT=14822 \
  node --disallow-code-generation-from-strings server.js > "$C/tunnel.log" 2>&1 &
TUNPID=$!
# variables posées avant le chroot : la racine de guacd n'a ni busybox ni « env »
env -i PATH=/usr/sbin:/usr/bin LD_LIBRARY_PATH=/opt/guacamole/lib HOME=/tmp LC_ALL=C.UTF-8 \
  chroot --userspec=964:964 /usr/lib/klab/guacd /opt/guacamole/sbin/guacd -b 127.0.0.1 -l 14822 -L info -f > "$C/guacd.log" 2>&1 &
GPID=$!
cd /
python3 -I - "$C" <<'PY'
import json, socket, sys, time, urllib.error, urllib.request
C = sys.argv[1]
# version attendue : celle de la copie figée dans l'image (_vendor/KSOCLE, « ksocle-<v>-py3-none-any.whl »)
KSOCLE = open('/usr/lib/klab/app/_vendor/KSOCLE').read().split('-')[1]
def get(url, data=None, headers=None, methode=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=methode)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
fin = time.time() + 90
while True:
    try:
        st, _, b = get('http://127.0.0.1:18080/api/health')
        if st == 200:
            break
    except OSError:
        pass
    if time.time() > fin:
        print(open(C + '/api.log').read()[-3000:]); sys.exit('API : /api/health ne répond pas')
    time.sleep(1)
assert json.loads(b)['status'] == 'ok', b
print('API : /api/health ok (base jointe par socket Unix, rôle klab en peer, migrations appliquées)')
st, _, b = get('http://127.0.0.1:18080/api/me'); assert st == 401, ('/api/me', st)
st, _, b = get('http://127.0.0.1:18080/api/catalog'); assert st == 401, ('/api/catalog', st)
st, _, b = get('http://127.0.0.1:18080/api/appliance/session'); assert st == 404, ('ancienne interface dans le portail', st)
print('API : portail fermé sans session OIDC (401), plus d\'interface d\'administration dans le portail')
fin = time.time() + 90
while True:
    try:
        st, _, b = get('http://127.0.0.1:18082/api/v1/health')
        if st == 200:
            break
    except OSError:
        pass
    if time.time() > fin:
        print(open(C + '/admin.log').read()[-3000:]); sys.exit('administration : /api/v1/health ne répond pas')
    time.sleep(1)
st, _, b = get('http://127.0.0.1:18082/api/v1/immuable'); assert st == 401, ('système sans session', st)
st, _, b = get('http://127.0.0.1:18082/api/v1/klab/portal', b'{}', {'Content-Type': 'application/json'}, 'PUT')
assert st == 403, ('écriture sans en-tête CSRF', st)
st, _, b = get('http://127.0.0.1:18082/api/v1/setup/status')
s = json.loads(b); assert st == 200 and s['needs_enrollment'] is True and s['restore'] is False, s
st, _, b = get('http://127.0.0.1:18082/api/v1/about')
a = json.loads(b); assert a['licence'] == 'AGPL-3.0-or-later' and a['ksocle'] == KSOCLE, a
st, h, b = get('http://127.0.0.1:18082/')
assert st == 200 and b'<html' in b.lower(), ('page d\'administration', st)
csp = h.get('content-security-policy', '')
assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp, csp
st, _, b = get('http://127.0.0.1:18082/static/socle/socle.js'); assert st == 200, ('socle.js', st)
print(f'administration : santé, 401 sans session, CSRF, enrôlement, À propos (ksocle {KSOCLE}), page servie avec CSP')
fin = time.time() + 30
while True:
    try:
        st, _, b = get('http://127.0.0.1:18081/guac/guacamole-common.js')
        break
    except OSError:
        if time.time() > fin:
            print(open(C + '/tunnel.log').read()[-2000:]); sys.exit('tunnel : ne répond pas')
        time.sleep(1)
assert st == 200 and b'Guacamole' in b, ('bibliothèque Guacamole', st)
print(f'tunnel : guacamole-common.js servi ({len(b)} octets)')
fin = time.time() + 30
while True:
    try:
        s = socket.create_connection(('127.0.0.1', 14822), timeout=5)
        break
    except OSError:
        if time.time() > fin:
            print(open(C + '/guacd.log').read()[-2000:]); sys.exit('guacd : ne répond pas')
        time.sleep(1)
s.sendall(b'6.select,3.rdp;')
r = b''
while b';' not in r:
    r += s.recv(65536)
assert r.startswith(b'4.args,13.VERSION_1_5_0,'), r[:80]
for p in (b'resize-method', b'server-layout', b'normalize-clipboard', b'disable-copy', b'cert-fingerprints', b'cert-tofu'):
    assert p in r, p
print('guacd : greffon RDP chargé (protocole 1.5.0 ; resize-method, server-layout, presse-papier, empreinte du certificat)')
PY
grep -q 'worker' "$C/worker.log" || { cat "$C/worker.log" >&2; echo "worker : aucun démarrage" >&2; exit 1; }
! grep -qi 'Traceback' "$C/worker.log" || { cat "$C/worker.log" >&2; echo "worker : exception" >&2; exit 1; }
echo "worker : démarré (sans VCD réglé), sans exception"
# outils PostgreSQL des sauvegardes : à leur vrai emplacement, exécutables par le compte klab-portail
for f in pg_dump pg_restore; do
  setpriv --reuid=962 --regid=962 --clear-groups --no-new-privs -- env -i PATH=/usr/bin "$PG/$f" --version
done
kill -KILL "$APIPID" "$ADMPID" "$TUNPID" "$GPID" 2>/dev/null || true   # node ignore SIGTERM tant qu une socket reste ouverte
kill -INT "$PGPID" 2>/dev/null || true
wait "$PGPID" 2>/dev/null || true
wait 2>/dev/null || true
rm -rf "$C"
echo "contrôle de l'image : ok"
