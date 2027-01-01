# klab — worker asynchrone : déploiement / destruction des labs
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Modèle à écrivain unique vers VCD : le backend ne fait QUE changer le statut en
# base (queued → à déployer ; running/… → destroying). Le worker lit la base,
# exécute les actions VCD et écrit la progression. SSE côté backend lit la base.
from __future__ import annotations

import asyncio
import datetime as dt
import os
from pathlib import Path

import asyncpg
import httpx

from ksocle.appliance import travaux

from . import db, rebond
from .catalog import lab_meta, load_metadata
from .config import settings
from .labstore import pwd_env_autorise, pwd_env_valeur
from .security import encrypt_secret
from .vcd import VcdClient, VcdError

ACTIVE = ("deploying", "ready", "running")

# Sessions dont la destruction est DÉJÀ en vol dans ce process : évite que le reaper
# (qui re-sélectionne status='destroying' à chaque tick) relance N destructions
# concurrentes sur le même href (cause des « DESTROY ERROR » en rafale).
_destroying: set = set()
# Déploiements en vol : leur destruction attend qu'ils aient vu la demande et rendu l'adresse de la vApp créée.
_deploying: set = set()
# Références fortes des tâches de fond (sinon le GC peut les annuler en vol).
_tasks: set = set()


def _spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def _log(msg: str) -> None:
    print(f"[worker] {dt.datetime.now().isoformat(timespec='seconds')} {msg}", flush=True)


class Annule(Exception):
    """La session n'est plus « en déploiement » : destruction demandée entre-temps."""


async def _set(con: asyncpg.Connection, sid, si: str | None = None, **fields) -> bool:
    """`si` : n'écrit que si la session a encore ce statut (relu et écrit d'un seul geste). Faux : rien n'a été écrit."""
    fields["updated_at"] = dt.datetime.now(dt.timezone.utc)
    cols = ", ".join(f"{k} = ${i+2}" for i, k in enumerate(fields))
    vals = [sid, *fields.values()]
    ou = ""
    if si:
        vals.append(si)
        ou = f" AND status = ${len(vals)}::lab_status"
    return await con.execute(f"UPDATE lab_session SET {cols} WHERE id = $1{ou}", *vals) != "UPDATE 0"


async def _etape(con, sid, **fields) -> None:
    """Écriture du déploiement : refusée dès que la session n'est plus « en déploiement »."""
    if not await _set(con, sid, si="deploying", **fields):
        raise Annule


async def _progress(con, sid, pct: int, step: str) -> None:
    await _etape(con, sid, progress=pct, step=step)
    _log(f"{sid} {pct}% {step}")


# --------------------------------------------------------------------------- #
#  Déploiement d'une session
# --------------------------------------------------------------------------- #
async def deploy_session(row: asyncpg.Record) -> None:
    sid = row["id"]
    lab_id = row["lab_id"]
    pool = db.pool()
    vcd = VcdClient()
    cree = False
    _deploying.add(sid)
    try:
        async with pool.acquire() as con:
            # nouveau déploiement : le certificat d'un rebond précédent est oublié
            await _etape(con, sid, rebond_cert=None, rebond_cert_refuse=None, rebond_cert_refuse_le=None)
            await _progress(con, sid, 5, "Connexion à VMware Cloud Director")
        await vcd.login()

        # Nom de vApp DÉTERMINISTE (dérivé de l'id de session) : réutilisé à
        # l'identique si cette session est redéployée (worker redémarré en vol →
        # re-queue, ou relance d'une session en erreur). On conserve le nom déjà
        # enregistré lors d'une tentative précédente s'il existe.
        vapp_name = row["vapp_name"] or f"vapp-{_slug(lab_id)}-{_slug(row['user_upn'])}-{str(sid)[:8]}"
        async with pool.acquire() as con:
            # nom écrit avant la création : si la réponse de VCD se perd, la destruction retrouve la vApp par son nom
            await _etape(con, sid, vapp_name=vapp_name)
            await _progress(con, sid, 8, "Instanciation du template VCD")

        # instantiate() est IDEMPOTENT : il crée la vApp (cas nominal) ou, si une
        # tentative précédente l'a déjà créée (VCD répondrait 400 DUPLICATE_NAME),
        # il ADOPTE la vApp existante au lieu d'échouer. Auto-réparant : si la vApp
        # a été supprimée hors-bande, une nouvelle est créée.
        inst = await vcd.instantiate(lab_id, vapp_name)
        async with pool.acquire() as con:
            # adresse gardée même si la destruction vient d'être demandée : elle en a besoin
            cree = await _set(con, sid, vapp_id=inst["vapp_id"], vapp_href=inst["vapp_href"],
                              vapp_name=inst["vapp_name"])
            await _etape(con, sid)

        # vApp fraîchement créée → suivre la tâche d'instanciation (deploy+powerOn).
        # vApp adoptée (reprise) → garantir son déploiement + sa mise sous tension,
        # une tentative précédente ayant pu la laisser éteinte ou partielle.
        if inst.get("task_href"):
            await _wait_task(vcd, sid, inst["task_href"], 8, 55, "Création de la vApp (clonage des disques)")
        elif inst.get("adopted"):
            _log(f"{sid} reprise : vApp existante adoptée {vapp_name}")
            vapp = await vcd.get_vapp(inst["vapp_href"])
            if vapp["status"] != "4":  # 4 = POWERED_ON
                async with pool.acquire() as con:
                    await _progress(con, sid, 40, "Reprise : mise sous tension des VM")
                t = await vcd.deploy_power_on(inst["vapp_href"])
                if t:
                    await _wait_task(vcd, sid, t, 40, 55, "Création de la vApp (clonage des disques)")

        # Bail d'exécution : fixé à specs.lease_h (le VDC lab est à 0 = jamais, sinon
        # lease_end reste nul → échéance « --:--:-- » et pas de destruction auto).
        lease_h = ((lab_meta(lab_id) or {}).get("specs", {}) or {}).get("lease_h")
        if lease_h:
            try:
                lt = await vcd.set_lease(inst["vapp_href"], int(lease_h) * 3600)
                # ATTENDRE la tâche : sinon `lease_end` est relu AVANT que VCD applique
                # le bail → stocké NULL → échéance « --:--:-- » (course, selon la vitesse
                # du DHCP du rebond). Awaité ici, l'expiration est lue juste après.
                if lt:
                    await _wait_task(vcd, sid, lt, 55, 58, "Bail d'exécution (lease)")
            except VcdError as e:
                _log(f"{sid} set_lease: {e}")

        # Attente de l'IP du rebond (DHCP) : c'est le boot du système invité du rebond,
        # la phase la plus longue. On fait avancer la barre en continu (progression
        # temporelle asymptotique) pour qu'elle reflète que « ça démarre », plutôt que
        # de la laisser figée.
        rebond_ip, lease_end = await _await_rebond_ip(
            vcd, inst["vapp_href"], sid, 58, 88, "Démarrage du rebond (attente DHCP)")
        if not rebond_ip:
            raise VcdError("IP du rebond non obtenue (DHCP) dans le délai imparti")

        async with pool.acquire() as con:
            await _etape(con, sid, rebond_ip=rebond_ip, rebond_user=settings.REBOND_RDP_USER,
                         rebond_pwd_ref="env:KLAB_REBOND_RDP_PASSWORD", lease_end=lease_end,
                         guac_connection_id=f"rdp:{sid}")
            await _progress(con, sid, 90, "Création de la connexion Guacamole")
            await _populate_vm_access(con, sid, lab_id, rebond_ip)
        # Les VM doivent d'abord être « sous tension » (POWERED_ON) côté VCD. La barre
        # suit le ratio réel de VM allumées (signal fidèle), hors connexion DB persistante.
        if not await _await_vms_powered_on(
                vcd, inst["vapp_href"], sid, 90, 96, "Mise sous tension des machines"):
            raise VcdError("toutes les VM de la vApp ne sont pas sous tension dans le délai imparti")
        # MAIS POWERED_ON ≠ bureau utilisable : l'état VCD bascule au tout début du boot.
        # On ne passe `ready` (bouton « Ouvrir le bureau ») QUE lorsque le RDP du rebond
        # RÉPOND réellement (port ouvert = Windows assez avancé pour accepter la session).
        if not await _await_rebond_rdp(
                rebond_ip, sid, 96, 99, "Démarrage de Windows (attente du bureau)"):
            raise VcdError("le bureau distant du rebond (RDP) ne répond pas dans le délai imparti")
        await _retenir_certificat(sid, rebond_ip)
        async with pool.acquire() as con:
            await _etape(con, sid, status="ready", progress=100, step="Lab prêt",
                         ready_at=dt.datetime.now(dt.timezone.utc))
        _log(f"{sid} READY rebond={rebond_ip}")
    except Annule:
        _log(f"{sid} déploiement arrêté : destruction demandée")
        if cree:                             # déjà dite détruite, mais la vApp existe : elle est à détruire
            async with pool.acquire() as con:
                await _set(con, sid, si="destroyed", status="destroying", destroyed_at=None)
    except Exception as e:  # noqa: BLE001
        _log(f"{sid} ERROR {e!r}")
        async with pool.acquire() as con:
            await _set(con, sid, si="deploying", status="error", error=str(e)[:500])
    finally:
        _deploying.discard(sid)
        await vcd.aclose()


async def _wait_task(vcd: VcdClient, sid, task_href: str, p0: int, p1: int, step: str) -> None:
    pool = db.pool()
    deadline = asyncio.get_event_loop().time() + settings.DEPLOY_TIMEOUT_S
    while True:
        st = await vcd.task_status(task_href)
        status = (st["status"] or "").lower()
        pct = p0 + int((p1 - p0) * min(st.get("progress", 0), 100) / 100)
        async with pool.acquire() as con:
            await _progress(con, sid, pct, step)
        if status in ("success",):
            return
        if status in ("error", "aborted", "canceled"):
            raise VcdError(f"tâche VCD en échec: {st.get('error') or status}")
        if asyncio.get_event_loop().time() > deadline:
            raise VcdError("délai de déploiement dépassé")
        await asyncio.sleep(settings.WORKER_POLL_S)


# Constante de temps (s) de la progression temporelle asymptotique de l'attente DHCP :
# à t=TAU la barre a parcouru la moitié de la bande, à t=3·TAU les trois quarts, sans
# jamais atteindre le plafond tant que l'IP n'est pas obtenue (honnête : pas de « 100 %
# puis on attend »). Calé sur le temps de boot typique d'un rebond Windows.
_DHCP_CREEP_TAU_S = 90.0


async def _await_rebond_ip(vcd: VcdClient, vapp_href: str, sid=None,
                           p0: int = 0, p1: int = 0, step: str = ""):
    pool = db.pool()
    start = asyncio.get_event_loop().time()
    deadline = start + settings.DEPLOY_TIMEOUT_S
    while True:
        vapp = await vcd.get_vapp(vapp_href)
        ip = vcd.rebond_ip(vapp)
        if ip:
            return ip, vapp.get("lease_end")
        now = asyncio.get_event_loop().time()
        if sid is not None and p1 > p0:
            elapsed = now - start
            pct = p0 + int((p1 - p0) * (elapsed / (elapsed + _DHCP_CREEP_TAU_S)))
            async with pool.acquire() as con:
                await _progress(con, sid, pct, step)
        if now > deadline:
            return None, vapp.get("lease_end")
        await asyncio.sleep(settings.WORKER_POLL_S)


async def _await_vms_powered_on(vcd: VcdClient, vapp_href: str, sid=None,
                                p0: int = 0, p1: int = 0, step: str = "") -> bool:
    """Attend que TOUTES les VM composant la vApp soient à l'état « sous tension »
    (status VCD = 4, POWERED_ON). C'est cette condition — et non la seule fin de la
    tâche de déploiement — qui autorise l'ouverture du bureau. La barre suit le ratio
    réel de VM allumées, et le libellé indique « n/total ».
    """
    pool = db.pool()
    deadline = asyncio.get_event_loop().time() + settings.DEPLOY_TIMEOUT_S
    while True:
        vapp = await vcd.get_vapp(vapp_href)
        vms = vapp.get("vms") or []
        on = sum(1 for vm in vms if vm.get("status") == "4")
        if vms and on == len(vms):
            if sid is not None and p1 > p0:
                async with pool.acquire() as con:
                    await _progress(con, sid, p1, f"{step} ({on}/{len(vms)})")
            return True
        if sid is not None and p1 > p0 and vms:
            pct = p0 + int((p1 - p0) * on / len(vms))
            async with pool.acquire() as con:
                await _progress(con, sid, pct, f"{step} ({on}/{len(vms)})")
        if asyncio.get_event_loop().time() > deadline:
            return False
        await asyncio.sleep(settings.WORKER_POLL_S)


async def _await_rebond_rdp(rebond_ip: str, sid=None, p0: int = 0, p1: int = 0,
                            step: str = "") -> bool:
    """Attend que le port RDP du rebond (settings.REBOND_RDP_PORT) ACCEPTE une connexion
    TCP : c'est le vrai « bureau prêt », bien après le POWERED_ON VCD. Jusque-là, la barre
    progresse par creep temporel asymptotique (même principe que l'attente DHCP) ; elle
    n'atteint le plafond qu'une fois le port ouvert. Le worker a une route vers le réseau des rebonds.
    """
    pool = db.pool()
    port = settings.REBOND_RDP_PORT
    start = asyncio.get_event_loop().time()
    deadline = start + settings.DEPLOY_TIMEOUT_S
    while True:
        try:
            fut = asyncio.open_connection(rebond_ip, port)
            reader, writer = await asyncio.wait_for(fut, timeout=3)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            return True
        except Exception:  # noqa: BLE001 — port fermé / inatteignable : on patiente
            pass
        now = asyncio.get_event_loop().time()
        if sid is not None and p1 > p0:
            elapsed = now - start
            pct = p0 + int((p1 - p0) * (elapsed / (elapsed + _DHCP_CREEP_TAU_S)))
            async with pool.acquire() as con:
                await _progress(con, sid, pct, step)
        if now > deadline:
            return False
        await asyncio.sleep(settings.WORKER_POLL_S)


async def _retenir_certificat(sid, rebond_ip: str, essais: int = 5) -> None:
    """Premier contact : certificat RDP du rebond retenu avant que le lab soit ouvert à l'utilisateur. Illisible : le lab est
    rendu quand même, le portail le relèvera à la première ouverture du bureau, avant tout envoi de mot de passe."""
    for n in range(essais):
        try:
            vue, _ = await rebond.relever(rebond_ip, settings.REBOND_RDP_PORT)
        except rebond.RebondSansTls:
            _log(f"{sid} rebond sans TLS ni NLA : certificat non relevé")
            return
        except rebond.RebondInjoignable as e:
            _log(f"{sid} certificat du rebond illisible ({n + 1}/{essais}) : {e}")
            await asyncio.sleep(settings.WORKER_POLL_S)
            continue
        async with db.pool().acquire() as con:
            await rebond.retenir(con, sid, vue)
        return


async def _populate_vm_access(con, sid, lab_id: str, rebond_ip: str) -> None:
    """Remplit vm_access : rebond (IP relue) + VM internes (plan du template)."""
    md = load_metadata()
    meta = lab_meta(lab_id) or {}
    reb = (md.get("defaults", {}) or {}).get("rebond", {})
    # Compte/mot de passe RDP du rebond éditables par lab (override /data) : prioritaires
    # sur les valeurs globales. Cohérent avec guac_token/build_rdp_token (la connexion
    # ouverte et la table d'accès affichée décrivent le même compte).
    reb_user = meta.get("rebond_user") or reb.get("access_user", settings.REBOND_RDP_USER)
    reb_pwd_env = reb.get("pwd_env", "KLAB_REBOND_RDP_PASSWORD")
    if not pwd_env_autorise(reb_pwd_env):
        reb_pwd_env = "KLAB_REBOND_RDP_PASSWORD"
    # Lab à forêt dédiée : la session du rebond s'ouvre en compte DOMAINE (cf. build_rdp_token),
    # on l'affiche pareil dans la table (ex. palo\Administrateur, mdp du domaine). Si l'admin
    # a saisi un compte explicite (rebond_user), on le respecte tel quel, sans préfixer.
    dom = meta.get("rebond_domain")
    if dom:
        reb_pwd_env = "KLAB_REBOND_DOMAIN_PASSWORD"
        if not meta.get("rebond_user"):
            reb_user = f"{dom.lower()}\\{reb_user}"
    # Mot de passe édité par lab prioritaire ; sinon repli sur la variable d'env.
    reb_pwd = meta.get("rebond_pass") or pwd_env_valeur(reb_pwd_env)
    # Nom affiché = nom de la VM sans le préfixe de lab `lab_<lab>-` (ex. lab_palo-dc-01a -> dc-01a).
    import re as _re
    def _disp(name: str) -> str:
        return _re.sub(r"^lab_[^-]*-", "", name or "")
    rows = []
    rows.append((sid, reb.get("vm_role", "rebond"), _disp(meta.get("rebond_name") or f"rebond-{_slug(lab_id)}"), rebond_ip,
                 reb_user, encrypt_secret(reb_pwd), reb.get("access_proto", "RDP"), 0))
    for i, vm in enumerate(meta.get("access_plan", []) or [], start=1):
        pwd = vm.get("pwd")
        if pwd is None and vm.get("pwd_env"):
            pwd = pwd_env_valeur(vm["pwd_env"])
        rows.append((sid, vm.get("vm_role", f"vm{i}"), _disp(vm.get("vm_name", "")), vm.get("ip"),
                     vm.get("access_user", ""), encrypt_secret(pwd or ""),
                     vm.get("access_proto", ""), i * 10))
    # DELETE + INSERT atomiques : pas de fenêtre où la table d'accès est vide/partielle.
    async with con.transaction():
        await con.execute("DELETE FROM vm_access WHERE session_id = $1", sid)
        await con.executemany(
            """INSERT INTO vm_access
               (session_id, vm_role, vm_name, ip, access_user, access_pwd_enc, access_proto, sort_order)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8)""",
            rows,
        )


# --------------------------------------------------------------------------- #
#  Destruction d'une session
# --------------------------------------------------------------------------- #
async def _supprimer(vcd: VcdClient, sid, href: str, nom: str | None) -> None:
    """Arrête puis supprime la vApp. Rend la main seulement si VCD l'a supprimée ou si une recherche confirme son absence."""
    deadline = asyncio.get_event_loop().time() + settings.DEPLOY_TIMEOUT_S
    while True:
        try:
            t = await vcd.undeploy(href)     # à chaque tour : une vApp encore en création refuse l'arrêt, puis s'allume
            if t:
                await _poll_task_quiet(vcd, t)
        except VcdError as e:
            _log(f"{sid} undeploy: {e}")
        try:
            t = await vcd.delete(href)
            if t and await _poll_task_quiet(vcd, t) != "success" and not await vcd.vapp_absente(href, nom):
                raise VcdError("VCD n'a pas supprimé la vApp : elle existe toujours")
            return
        except VcdError as e:
            if e.code in (403, 404):
                if await vcd.vapp_absente(href, nom):
                    _log(f"{sid} delete: vApp déjà absente")
                    return
                raise
            # « is busy » (400) ou 5xx tant que la vApp finit de s'arrêter : transitoire, on réessaie jusqu'au délai.
            # Un autre 400 est permanent (ex. validation) : on laisse remonter.
            occupee = e.code == 400 and "is busy" in str(e).lower()
            if (occupee or (e.code or 0) >= 500) and asyncio.get_event_loop().time() < deadline:
                await asyncio.sleep(settings.WORKER_POLL_S)
                continue
            raise


async def destroy_session(row: asyncpg.Record) -> None:
    sid = row["id"]
    pool = db.pool()
    vcd = VcdClient()
    try:
        async with pool.acquire() as con:    # relue : un déploiement a pu rendre l'adresse de sa vApp entre-temps
            row = await con.fetchrow("SELECT * FROM lab_session WHERE id = $1", sid) or row
        href, nom = row["vapp_href"], row["vapp_name"]
        if href or nom:
            await vcd.login()
        if not href and nom:                 # création demandée à VCD, réponse jamais reçue
            href = (await vcd.find_vapp_by_name(nom) or {}).get("vapp_href")
        if href:
            await _supprimer(vcd, sid, href, nom)
        async with pool.acquire() as con:
            await _set(con, sid, status="destroyed", error=None,
                       destroyed_at=dt.datetime.now(dt.timezone.utc), progress=0, step="Détruit")
        _log(f"{sid} DESTROYED")
    except Exception as e:  # noqa: BLE001
        _log(f"{sid} DESTROY ERROR {e!r}")
        async with pool.acquire() as con:
            await _set(con, sid, status="error", error=f"destruction: {str(e)[:400]}")
    finally:
        await vcd.aclose()
        _destroying.discard(sid)


async def _poll_task_quiet(vcd: VcdClient, task_href: str) -> str | None:
    """État final de la tâche ; None : inconnu dans le délai."""
    deadline = asyncio.get_event_loop().time() + settings.DEPLOY_TIMEOUT_S
    while True:
        try:
            st = (await vcd.task_status(task_href))["status"].lower()
        except (httpx.HTTPError, VcdError):
            # Erreur HTTP transitoire pendant le poll (5xx, coupure) : ne doit PAS
            # faire basculer toute la destruction en `error`. On réessaie jusqu'au deadline.
            if asyncio.get_event_loop().time() > deadline:
                return None
            await asyncio.sleep(settings.WORKER_POLL_S)
            continue
        if st in ("success", "error", "aborted", "canceled"):
            return st
        if asyncio.get_event_loop().time() > deadline:
            return None
        await asyncio.sleep(settings.WORKER_POLL_S)


# --------------------------------------------------------------------------- #
#  Boucle principale du worker
# --------------------------------------------------------------------------- #
async def _capacity_free(con) -> bool:
    # MAX_ACTIVE_LABS <= 0 = pas de plafond local (file jamais bloquée).
    if settings.MAX_ACTIVE_LABS <= 0:
        return True
    n = await con.fetchval("SELECT count(*) FROM lab_session WHERE status = ANY($1::lab_status[])", list(ACTIVE))
    return n < settings.MAX_ACTIVE_LABS


async def tick() -> None:
    if travaux.en_pause():
        # mise à jour en train d'être mise en service : aucun déploiement ni destruction ne commence (la file attend), ceux
        # qui sont en cours finissent
        return
    pool = db.pool()
    async with pool.acquire() as con:
        # 1) destructions demandées
        to_destroy = await con.fetch("SELECT * FROM lab_session WHERE status = 'destroying' ORDER BY updated_at LIMIT 5")
    if travaux.en_pause():                   # posée depuis : le moteur root ne compte plus que ce qui était demandé avant
        return
    for row in to_destroy:
        sid = row["id"]
        if sid in _destroying or sid in _deploying:
            continue  # destruction déjà en vol : ne pas relancer ; déploiement en vol : il s'arrête à sa prochaine étape
        _destroying.add(sid)
        _spawn(destroy_session(row))

    async with pool.acquire() as con:
        # 2) promotions depuis la file d'attente, dans la limite du quota
        if await _capacity_free(con):
            nxt = await con.fetchrow(
                "SELECT * FROM lab_session WHERE status = 'queued' ORDER BY created_at LIMIT 1"
            )
        else:
            nxt = None
    if nxt:
        async with pool.acquire() as con:
            # transition atomique queued → deploying (évite double-prise)
            upd = await con.fetchrow(
                "UPDATE lab_session SET status='deploying', updated_at=now() "
                "WHERE id=$1 AND status='queued' RETURNING *", nxt["id"]
            )
        if upd and travaux.en_pause():       # annoncé (statut en base) PUIS pause relue : jamais commencé sans être vu
            async with pool.acquire() as con:
                await _set(con, upd["id"], si="deploying", status="queued")
        elif upd:
            _spawn(deploy_session(upd))


async def run_worker() -> None:
    if __name__ == "__main__":               # embarqué dans l'API : c'est elle qui lit KLAB_PAUSE
        travaux.surveiller("klab")
    battement = os.environ.get("KLAB_BATTEMENT", "")
    await db.connect()
    await db.apply_migrations()
    _log(f"démarré (poll={settings.WORKER_POLL_S}s, quota={settings.MAX_ACTIVE_LABS})")
    # reprise : les sessions 'deploying' orphelines (worker tué en vol) repartent en queued
    async with db.pool().acquire() as con:
        await con.execute("UPDATE lab_session SET status='queued', progress=0 WHERE status='deploying'")
    while True:
        try:
            await tick()
            if battement:                    # preuve de vie lue par le moteur root (klab-ctl socle-sain)
                Path(battement).touch()
        except Exception as e:  # noqa: BLE001
            _log(f"tick error: {e!r}")
        await asyncio.sleep(settings.WORKER_POLL_S)


def _slug(s: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in (s or "").lower())
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")[:40] or "lab"


if __name__ == "__main__":
    asyncio.run(run_worker())
