# klab — portail self-service de labs VMware Cloud Director
# Copyright (C) 2026 Gregory ROCHE
# SPDX-License-Identifier: AGPL-3.0-or-later
"""API + UI du portail klab : catalogue VCD, cycle de vie des labs (start/SSE/
destroy), accès RDP HTML5 Guacamole, administration."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import secrets
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import asyncpg
import httpx
import ksocle
from ksocle.admin.messages import Refus, langue_requete
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from ksocle.appliance import travaux

from . import auth, certificats, connexion, db, labstore, page_connexion, rebond, textes
from .catalog import (
    build_catalog,
    invalidate_cache,
    lab_detail,
    lab_meta,
    load_metadata,
    user_allowed,
)
from .config import settings
from .env import lire
from .guacamole import build_rdp_token
from .security import decrypt_secret
from .vcd import VcdClient, VcdError

ACTIVE = ("queued", "deploying", "ready", "running")


# --------------------------------------------------------------------------- #
#  Cycle de vie
# --------------------------------------------------------------------------- #
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Garde-fou : DEV_AUTH (auth désactivée, utilisateur fictif) interdit en prod.
    # Indicateur prod = cookie sécurisé ou base publique HTTPS. Fail-closed.
    if settings.DEV_AUTH and (settings.COOKIE_SECURE or settings.PUBLIC_BASE_URL.startswith("https")):
        raise RuntimeError(
            "KLAB_DEV_AUTH=true en contexte prod (COOKIE_SECURE/HTTPS) — refus de démarrer. "
            "DEV_AUTH est réservé au développement."
        )
    await db.connect()
    applied = await db.apply_migrations()
    if applied:
        print(f"[klab] migrations appliquées: {applied}", flush=True)
    settings.THUMB_DIR.mkdir(parents=True, exist_ok=True)
    # dossier des opérations annoncées au moteur root (à côté des vignettes) ; pause des mises en service
    travaux.demarrer(settings.THUMB_DIR.parent, "klab")
    worker_task = None
    if (lire("KLAB_EMBEDDED_WORKER", "") or "").strip().lower() in ("1", "true", "yes"):
        from .worker import run_worker
        worker_task = asyncio.create_task(run_worker())
        print("[klab] worker embarqué démarré", flush=True)
    try:
        yield
    finally:
        if worker_task:
            worker_task.cancel()
        await db.disconnect()


def _lire(nom: str, defaut: str) -> str:
    try:
        return (settings.BASE_DIR.parent / nom).read_text(encoding="utf-8").strip() or defaut
    except OSError:
        return defaut


VERSION = _lire("VERSION", "0.0.1-alpha")
COMMIT = _lire("COMMIT", "")
EDITION = (lire("KLAB_EDITION", "conteneur") or "").strip().lower()
APPLIANCE = EDITION == "immuable"

app = FastAPI(title="klab", version=VERSION, lifespan=lifespan)


_ECRITURES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@app.middleware("http")
async def _anti_csrf(request: Request, call_next):
    """Anti-CSRF : toute écriture vers /api/ doit porter l'en-tête X-Requested-With (posé par l'interface du portail).
    Un formulaire ou une image d'un autre site ne peut pas l'ajouter, et une requête fetch d'une autre origine qui le
    porte déclenche une requête préalable CORS que le portail n'accepte pas. Les lectures et /auth/* n'y sont pas
    soumises (la connexion OIDC repose sur des redirections du navigateur)."""
    if request.method in _ECRITURES and request.url.path.startswith("/api/") \
            and not request.headers.get("x-requested-with"):
        return JSONResponse({"detail": textes.selon_requete("en-tête X-Requested-With manquant")}, status_code=403)
    return await call_next(request)


@app.middleware("http")
async def _langue(request: Request, call_next):
    """Langue des messages : en-tête X-Langue de l'interface (« ?langue= » pour le flux d'événements, qui ne peut pas
    porter d'en-tête), sinon celle du navigateur, sinon le français."""
    voulue = request.query_params.get("langue")
    textes.LANGUE.set(voulue if voulue in ("fr", "en") else langue_requete(request.headers, "fr"))
    return await call_next(request)


@app.exception_handler(HTTPException)
async def _refus(request: Request, e: HTTPException):
    detail = textes.reponse({"detail": e.detail}, frozenset({"detail", "message"}))["detail"]
    return JSONResponse({"detail": detail}, status_code=e.status_code, headers=e.headers)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    """En-têtes de sécurité sur toutes les réponses (passés tels quels par l'edge
    nginx et Traefik). HSTS uniquement quand la requête est servie en HTTPS."""
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp


# --------------------------------------------------------------------------- #
#  Santé & configuration front
# --------------------------------------------------------------------------- #
@app.get("/api/health")
async def health():
    try:
        async with db.pool().acquire() as con:
            await con.fetchval("SELECT 1")
        return {"status": "ok", "version": VERSION}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"status": "degraded", "detail": str(e)}, status_code=503)


async def travail_vapp(user: auth.User = Depends(auth.current_user)):
    """Opération longue sur une vApp : annoncée au moteur root, qui attend sa fin avant de remplacer les services ; refusée
    pendant une mise en service."""
    try:
        fermer = travaux.ouvrir("vapp")
    except Refus:
        raise HTTPException(503, travaux.MESSAGE[0], headers={"Retry-After": "120"}) from None
    try:
        yield
    finally:
        fermer()


@app.get("/api/config")
async def front_config():
    return {
        "guac_ws": settings.GUAC_TUNNEL_WS,
        "guac_lib": settings.GUAC_LIB_URL,
        "thumb_interval_s": settings.THUMB_INTERVAL_S,
        "org": settings.VCD_ORG,
        "vdc": settings.VCD_VDC,
    }


# --------------------------------------------------------------------------- #
#  Authentification OIDC
# --------------------------------------------------------------------------- #
def _chemin_local(n: str) -> str:
    """Redirection après connexion : chemin local seulement (jamais une autre origine : « //x », « /\\x », schéma)."""
    from urllib.parse import urlsplit
    if not isinstance(n, str) or not n.startswith("/") or n.startswith(("//", "/\\")) or "\\" in n:
        return "/"
    u = urlsplit(n)
    return n if not u.scheme and not u.netloc else "/"


@app.get("/auth/login")
async def auth_login(request: Request, next: str = "/"):
    next = _chemin_local(next)
    if settings.DEV_AUTH:
        return RedirectResponse(next or "/")
    try:
        liaison = secrets.token_urlsafe(32)
        url = await asyncio.to_thread(auth.build_authorize_url, next or "/", liaison)
    except HTTPException as e:
        c = connexion.cfg()
        a_regler = not c["emetteur"] or not c["client_id"]
        return HTMLResponse(page_connexion.page(str(e.detail), a_regler, APPLIANCE, request.url.hostname),
                            503 if a_regler else 502, headers={"Cache-Control": "no-store"})
    resp = RedirectResponse(url)
    resp.set_cookie(auth.COOKIE_LIAISON, liaison, max_age=600, httponly=True, secure=settings.COOKIE_SECURE, samesite="lax",
                    path="/auth")
    return resp


@app.get(settings.OIDC_REDIRECT_PATH)
async def auth_callback(request: Request, code: str = "", state: str = "", error: str = "", iss: str = ""):
    if error:
        raise HTTPException(401, f"erreur du fournisseur OIDC : {error[:100]}")
    if not code or not state:
        raise HTTPException(400, "code/state manquant")
    _user, cookie, redirect_after = await asyncio.to_thread(
        auth.exchange_code, code, state, request.cookies.get(auth.COOKIE_LIAISON, ""), iss)
    resp = RedirectResponse(redirect_after or "/", status_code=302)
    resp.set_cookie(
        settings.SESSION_COOKIE, cookie, max_age=settings.SESSION_TTL,
        httponly=True, secure=settings.COOKIE_SECURE, samesite="lax", path="/",
    )
    resp.delete_cookie(auth.COOKIE_LIAISON, path="/auth")
    return resp


@app.get("/auth/logout")
async def auth_logout():
    # Ferme la session SSO Keycloak (RP-initiated) ET supprime le cookie local,
    # sinon l'OIDC reconnecte en silence au prochain accès.
    resp = RedirectResponse(await asyncio.to_thread(auth.build_logout_url), status_code=302)
    resp.delete_cookie(settings.SESSION_COOKIE, path="/")
    return resp


@app.get("/api/me")
async def me(user: auth.User = Depends(auth.current_user)):
    return {"upn": user.upn, "name": user.name or user.upn, "is_admin": user.is_admin,
            "groups": user.groups, "lab_groups": user.lab_groups}


# --------------------------------------------------------------------------- #
#  Catalogue
# --------------------------------------------------------------------------- #
@app.get("/api/catalog")
async def catalog(user: auth.User = Depends(auth.current_user)):
    vcd = VcdClient()
    try:
        return await build_catalog(user, vcd)
    finally:
        await vcd.aclose()


@app.get("/api/catalog/{lab_id}")
async def catalog_detail(lab_id: str, user: auth.User = Depends(auth.current_user)):
    vcd = VcdClient()
    try:
        return await lab_detail(lab_id, user, vcd)
    except KeyError:
        raise HTTPException(404, "lab inconnu")
    except PermissionError:
        raise HTTPException(403, "lab non autorisé pour votre profil")
    finally:
        await vcd.aclose()


# --------------------------------------------------------------------------- #
#  Sessions de lab
# --------------------------------------------------------------------------- #
def _row_public(row: asyncpg.Record) -> dict:
    lease = row["lease_end"]
    remaining = None
    if lease:
        remaining = int((lease - dt.datetime.now(dt.timezone.utc)).total_seconds())
    return {
        "id": str(row["id"]),
        "user_upn": row["user_upn"],
        "lab_id": row["lab_id"],
        "lab_title": row["lab_title"],
        "vapp_name": row["vapp_name"],
        "rebond_ip": str(row["rebond_ip"]) if row["rebond_ip"] else None,
        "status": row["status"],
        "progress": row["progress"],
        "step": textes.selon_requete(row["step"]),
        "error": textes.selon_requete(row["error"]),
        "lease_end": row["lease_end"].isoformat() if row["lease_end"] else None,
        "lease_remaining_s": remaining,
        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        "ready_at": row["ready_at"].isoformat() if row["ready_at"] else None,
        "destroyed_at": row["destroyed_at"].isoformat() if row["destroyed_at"] else None,
    }


async def _queue_position(con, row) -> int | None:
    if row["status"] != "queued":
        return None
    return await con.fetchval(
        "SELECT count(*) + 1 FROM lab_session WHERE status='queued' AND created_at < $1",
        row["created_at"],
    )


@app.post("/api/sessions")
async def start_session(payload: dict, user: auth.User = Depends(auth.current_user)):
    lab_id = (payload or {}).get("lab_id", "")
    meta = lab_meta(lab_id)
    if not meta:
        raise HTTPException(404, "lab inconnu")
    # Autorisation : même contrôle que /api/catalog/{lab_id} (un user ne peut pas
    # démarrer un lab que le catalogue lui masque). Admin = tout ; sinon dl-* requis
    # si le lab déclare `group`/`groups` (sinon ouvert — cf. catalog.user_allowed).
    if not user_allowed(lab_id, meta, user):
        raise HTTPException(403, "lab non autorisé pour votre profil")
    # Maintenance : un lab en maintenance n'est pas déployable par un utilisateur
    # normal (un admin passe outre pour pouvoir tester/valider). 423 Locked = la
    # ressource existe mais est verrouillée. Contrôle CÔTÉ SERVEUR (le masquage UI
    # n'est pas la sécurité).
    if meta.get("maintenance") and not user.is_admin:
        raise HTTPException(423, "Lab en maintenance : indisponible temporairement. "
                                 "Réessayez plus tard.")
    title = meta.get("title", lab_id)
    async with db.pool().acquire() as con:
        # 1 lab actif / user (non-admin) — garanti par l'index unique partiel
        if settings.ONE_LAB_PER_USER and not user.is_admin:
            existing = await con.fetchrow(
                "SELECT * FROM lab_session WHERE user_upn=$1 AND status=ANY($2::lab_status[]) LIMIT 1",
                user.upn, list(ACTIVE),
            )
            if existing:
                raise HTTPException(409, {
                    "error": "lab_actif_existant",
                    "message": "Vous avez déjà un lab actif. 1 lab à la fois.",
                    "session": _row_public(existing),
                })
        try:
            row = await con.fetchrow(
                """INSERT INTO lab_session (user_upn, user_is_admin, lab_id, lab_title, status)
                   VALUES ($1,$2,$3,$4,'queued') RETURNING *""",
                user.upn, user.is_admin, lab_id, title,
            )
        except asyncpg.UniqueViolationError:
            raise HTTPException(409, "Vous avez déjà un lab actif (1 lab à la fois).")
        pos = await _queue_position(con, row)
    data = _row_public(row)
    data["queue_position"] = pos
    return JSONResponse(data, status_code=201)


@app.get("/api/sessions")
async def list_sessions(user: auth.User = Depends(auth.current_user)):
    """Toutes les sessions de l'utilisateur courant (actives + historique),
    les plus récentes d'abord. Alimente l'onglet « Mes sessions »."""
    async with db.pool().acquire() as con:
        rows = await con.fetch(
            "SELECT * FROM lab_session WHERE user_upn=$1 ORDER BY created_at DESC LIMIT 100",
            user.upn,
        )
        out = []
        for row in rows:
            data = _row_public(row)
            data["queue_position"] = await _queue_position(con, row)
            out.append(data)
    return {"sessions": out}


@app.get("/api/sessions/current")
async def current_session(user: auth.User = Depends(auth.current_user)):
    async with db.pool().acquire() as con:
        row = await con.fetchrow(
            "SELECT * FROM lab_session WHERE user_upn=$1 AND status=ANY($2::lab_status[]) "
            "ORDER BY created_at DESC LIMIT 1",
            user.upn, list(ACTIVE),
        )
        if not row:
            return JSONResponse({"session": None})
        data = _row_public(row)
        data["queue_position"] = await _queue_position(con, row)
    return {"session": data}


async def _owned_row(con, sid: str, user: auth.User):
    try:
        row = await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid)
    except Exception:
        raise HTTPException(400, "identifiant invalide")
    if not row:
        raise HTTPException(404, "session inconnue")
    if not user.is_admin and row["user_upn"] != user.upn:
        raise HTTPException(403, "session d'un autre utilisateur")
    return row


@app.get("/api/sessions/{sid}")
async def get_session(sid: str, user: auth.User = Depends(auth.current_user)):
    async with db.pool().acquire() as con:
        row = await _owned_row(con, sid, user)
        data = _row_public(row)
        data["queue_position"] = await _queue_position(con, row)
    return data


@app.get("/api/sessions/{sid}/events")
async def session_events(sid: str, request: Request, user: auth.User = Depends(auth.current_user)):
    """Progression en SSE (lit la progression écrite en base par le worker)."""
    async with db.pool().acquire() as con:
        await _owned_row(con, sid, user)  # contrôle d'accès

    async def gen():
        last = None
        while True:
            if await request.is_disconnected():
                break
            async with db.pool().acquire() as con:
                row = await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid)
            if not row:
                yield "event: gone\ndata: {}\n\n"
                break
            data = _row_public(row)
            async with db.pool().acquire() as con:
                data["queue_position"] = await _queue_position(con, row)
            payload = json.dumps(data)
            if payload != last:
                yield f"data: {payload}\n\n"
                last = payload
            if row["status"] in ("ready", "running", "destroyed", "error"):
                # on continue d'émettre pour le timer, mais on ralentit
                await asyncio.sleep(3)
            else:
                await asyncio.sleep(1)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.delete("/api/sessions/{sid}")
async def destroy_session(sid: str, user: auth.User = Depends(auth.current_user)):
    async with db.pool().acquire() as con:
        row = await _owned_row(con, sid, user)
        if row["status"] in ("destroyed", "destroying"):
            return {"session": _row_public(row)}
        # le worker (écrivain unique VCD) prend en charge la destruction
        upd = await con.fetchrow(
            "UPDATE lab_session SET status='destroying', updated_at=now() WHERE id=$1 RETURNING *", sid
        )
    return {"session": _row_public(upd)}


# --------------------------------------------------------------------------- #
#  Snapshots de la vApp (créer / revenir / supprimer)
# --------------------------------------------------------------------------- #
#  Autorisation : exactement le même modèle que « Détruire le lab »
#  (DELETE /api/sessions/{sid}) — _owned_row = propriétaire de la session OU admin.
#  Le design expose déjà des actions vApp (destroy) au propriétaire ; les snapshots
#  suivent cette porte, pas require_admin.
#
#  Modèle d'exécution : l'action est déclenchée puis la Task VCD est attendue EN DIRECT
#  dans la requête (comme worker.py suit ses tâches), bornée par SNAPSHOT_TIMEOUT_S.
#  C'est une opération courte, hors machine à états deploy/destroy (statut inchangé),
#  donc on ne passe pas par le worker. L'erreur VCD est remontée brute.
async def _wait_vapp_task(vcd: VcdClient, task_href: str, what: str,
                          timeout_s: int | None = None) -> None:
    """Attend la fin d'une Task VCD (poll borné). Remonte l'erreur VCD brute en 502."""
    if not task_href:
        return  # action sans Task (rien à suivre)
    limit = timeout_s or settings.SNAPSHOT_TIMEOUT_S
    deadline = asyncio.get_event_loop().time() + limit
    while True:
        st = await vcd.task_status(task_href)
        status = (st.get("status") or "").lower()
        if status == "success":
            return
        if status in ("error", "aborted", "canceled"):
            raise HTTPException(502, f"{what} : échec VCD — {st.get('error') or status}")
        if asyncio.get_event_loop().time() > deadline:
            raise HTTPException(504, f"{what} : délai VCD dépassé ({limit}s)")
        await asyncio.sleep(settings.WORKER_POLL_S)


async def _run_snapshot_action(sid: str, user: auth.User, action: str, description: str = ""):
    """Contrôle d'accès (owner/admin) + état, puis déclenche l'action snapshot et suit
    la Task. `action` ∈ {create, revert, delete}."""
    async with db.pool().acquire() as con:
        row = await _owned_row(con, sid, user)
    if row["status"] not in ("ready", "running"):
        raise HTTPException(409, "lab pas encore prêt (snapshot indisponible)")
    href = row["vapp_href"]
    if not href:
        raise HTTPException(409, "vApp inconnue pour cette session")
    vcd = VcdClient()
    try:
        try:
            if action == "create":
                t = await vcd.create_snapshot(href, description)
                label = "Création du snapshot"
            elif action == "revert":
                t = await vcd.revert_snapshot(href)
                label = "Retour au snapshot"
            elif action == "delete":
                t = await vcd.remove_snapshots(href)
                label = "Suppression du snapshot"
            else:  # garde-fou : action inconnue (ne devrait pas arriver)
                raise HTTPException(400, "action snapshot inconnue")
            # Attente de la Task DANS le try : une VcdError pendant le poll (relogin,
            # coupure) remonte aussi brute. HTTPException (échec/timeout Task) n'est pas
            # une VcdError → elle traverse ce except et se propage telle quelle.
            await _wait_vapp_task(vcd, t, label)
        except VcdError as e:
            raise HTTPException(502, str(e))
    finally:
        await vcd.aclose()
    return {"ok": True, "action": action}


@app.post("/api/sessions/{sid}/snapshot", dependencies=[Depends(travail_vapp)])
async def snapshot_create(sid: str, request: Request, user: auth.User = Depends(auth.current_user)):
    """Crée un snapshot de la vApp de la session. Description optionnelle (validée
    côté serveur : longueur bornée, échappée XML dans vcd.create_snapshot)."""
    try:
        payload = await request.json()
    except Exception:  # noqa: BLE001 — corps vide/non-JSON accepté (description facultative)
        payload = {}
    desc = str((payload or {}).get("description", "") or "").strip()[:128]
    return await _run_snapshot_action(sid, user, "create", desc)


@app.post("/api/sessions/{sid}/snapshot/revert", dependencies=[Depends(travail_vapp)])
async def snapshot_revert(sid: str, user: auth.User = Depends(auth.current_user)):
    """Rétablit la vApp à son snapshot courant (action destructive — confirmée côté UI)."""
    return await _run_snapshot_action(sid, user, "revert")


@app.post("/api/sessions/{sid}/snapshot/delete", dependencies=[Depends(travail_vapp)])
async def snapshot_delete(sid: str, user: auth.User = Depends(auth.current_user)):
    """Supprime tous les snapshots de la vApp (action destructive — confirmée côté UI)."""
    return await _run_snapshot_action(sid, user, "delete")


# --------------------------------------------------------------------------- #
#  Capture d'une vApp vers le catalogue (régénère le modèle) — RÉSERVÉ ADMIN
# --------------------------------------------------------------------------- #
@app.post("/api/sessions/{sid}/capture", dependencies=[Depends(travail_vapp)])
async def capture_to_catalog(sid: str, user: auth.User = Depends(auth.require_admin)):
    """[ADMIN] Régénère le modèle du catalogue à partir de la vApp de cette session.

    Flux : ÉTEINDRE la vApp (capture propre — capturée en marche, le modèle garde
    l'état mémoire et apparaît « suspendu », cf. KB Broadcom) → `captureVApp` vers
    VCD_CATALOG en ÉCRASANT le modèle homonyme (lab_id == nom du template, via
    TargetCatalogItem) → marquer la session en destruction (l'instance capturée est
    jetable). Réservé aux admins (require_admin). Tâche VCD attendue en direct, bornée
    par CAPTURE_TIMEOUT_S ; erreur VCD remontée brute en 502."""
    async with db.pool().acquire() as con:
        row = await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid)
    if not row:
        raise HTTPException(404, "session inconnue")
    if row["status"] not in ("ready", "running"):
        raise HTTPException(409, "lab pas prêt (capture indisponible)")
    href = row["vapp_href"]
    if not href:
        raise HTTPException(409, "vApp inconnue pour cette session")
    template_name = row["lab_id"]
    vcd = VcdClient()
    try:
        try:
            # 1) éteindre (undeploy powerOff) : modèle propre, non suspendu
            t = await vcd.undeploy(href)
            await _wait_vapp_task(vcd, t, "Extinction de la vApp")
            # 2) capturer vers le catalogue (écrase l'item homonyme via TargetCatalogItem)
            stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            t = await vcd.capture_vapp_to_catalog(
                href, template_name, description=f"klab capture {stamp}")
            await _wait_vapp_task(vcd, t, "Capture vers le catalogue",
                                  timeout_s=settings.CAPTURE_TIMEOUT_S)
        except VcdError as e:
            raise HTTPException(502, str(e))
    finally:
        await vcd.aclose()
    # instance jetable : le worker la détruit (undeploy déjà fait → delete)
    async with db.pool().acquire() as con:
        await con.execute(
            "UPDATE lab_session SET status='destroying', updated_at=now() WHERE id=$1", sid)
    return {"ok": True, "template": template_name}


# --------------------------------------------------------------------------- #
#  Mise à jour Windows des VM de la vApp (guest-ops vCenter) — RÉSERVÉ ADMIN
# --------------------------------------------------------------------------- #
@app.post("/api/sessions/{sid}/update-windows", dependencies=[Depends(travail_vapp)])
async def update_windows(sid: str, user: auth.User = Depends(auth.require_admin)):
    """[ADMIN] Déclenche Windows Update sur les VM Windows de la vApp de la session.

    Détection de l'OS par VCD (`adminVM.detectedGuestOs`/`guestOs`) ; exécution par
    vCenter (guest-ops, équivalent Invoke-VMScript) d'un script agent Windows Update
    (API COM, sans module tiers) → source configurée sur la VM (WSUS en lab isolé).
    Pas de redémarrage auto (remonté comme « redémarrage requis »). Réservé admin."""
    if not (settings.VCENTER_HOST and settings.VCENTER_PASSWORD):
        raise HTTPException(503, "vCenter non configuré (KLAB_VCENTER_*)")
    async with db.pool().acquire() as con:
        row = await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid)
    if not row:
        raise HTTPException(404, "session inconnue")
    if row["status"] not in ("ready", "running"):
        raise HTTPException(409, "lab pas prêt")
    vapp_name = row["vapp_name"]
    if not vapp_name:
        raise HTTPException(409, "vApp inconnue pour cette session")
    meta = lab_meta(row["lab_id"]) or {}
    vcd = VcdClient()
    try:
        try:
            vms = await vcd.list_vapp_windows_vms(vapp_name)
        except VcdError as e:
            raise HTTPException(502, str(e))
    finally:
        await vcd.aclose()
    targets = [v for v in vms if v["powered_on"] and v["moref"]]
    skipped = [v["name"] for v in vms if not v["powered_on"]]
    if not targets:
        return {"ok": True, "updated": [], "skipped": skipped,
                "message": textes.selon_requete("aucune VM Windows sous tension")}
    # Mots de passe candidats (le compte est dérivé par VM côté guest : domaine réel via
    # VMware Tools, repli local) : mdp domaine du rebond + ceux des VM du plan (pwd_env)
    # + mot de passe commun des labs.
    pwds: list[str] = []
    for env in (["KLAB_REBOND_DOMAIN_PASSWORD"]
                + [e.get("pwd_env") for e in (meta.get("access_plan") or []) if labstore.pwd_env_autorise(e.get("pwd_env"))]
                + ["KLAB_LAB_GUEST_PASSWORD"]):
        val = labstore.pwd_env_valeur(env or "")
        if val and val not in pwds:
            pwds.append(val)
    if not pwds:
        raise HTTPException(503, "aucun identifiant invité disponible (KLAB_*_PASSWORD)")
    from .guest import update_windows_vms  # import tardif : pyVmomi non requis au boot
    try:
        results = await asyncio.to_thread(
            update_windows_vms,
            [{"name": v["name"], "moref": v["moref"]} for v in targets],
            pwds, settings.UPDATE_WINDOWS_TIMEOUT_S, settings.LAB_GUEST_USER,
        )
    except Exception as e:  # noqa: BLE001 — erreur de connexion vCenter remontée brute
        if certificats.refus(e):
            raise HTTPException(502, "certificat de vCenter refusé : l'approuver dans la configuration du portail "
                                     f"({str(e)[:300]})") from None
        raise HTTPException(502, f"guest-ops vCenter : {str(e)[:300]}")
    return {"ok": True, "updated": textes.reponse(results, frozenset({"message"})), "skipped": skipped}


@app.get("/api/sessions/{sid}/access")
async def session_access(sid: str, user: auth.User = Depends(auth.current_user)):
    """Accès aux machines internes : rôle · IP · user · mot de passe (déchiffré pour
    le propriétaire / admin uniquement).

    Le mot de passe du REBOND est renvoyé comme celui des autres VM (il doit être
    visible/révélable dans la table d'accès). Il reste servi
    uniquement au propriétaire de la session (ou à un admin), jamais en clair vers un
    tiers. C'est le mot de passe effectif du rebond (même valeur que celle injectée dans
    le token Guacamole : override `rebond_pass` > mdp domaine > mdp global)."""
    async with db.pool().acquire() as con:
        await _owned_row(con, sid, user)
        rows = await con.fetch(
            "SELECT * FROM vm_access WHERE session_id=$1 ORDER BY sort_order, vm_role", sid
        )
    return {"access": [{
        "vm_role": r["vm_role"],
        "vm_name": r["vm_name"],
        "ip": str(r["ip"]) if r["ip"] else None,
        "access_user": r["access_user"],
        "access_pwd": decrypt_secret(r["access_pwd_enc"]),
        "access_proto": r["access_proto"],
    } for r in rows]}


# --------------------------------------------------------------------------- #
#  Guacamole : token de connexion + vignette
# --------------------------------------------------------------------------- #
def _clamp_dim(raw: str | None, lo: int, hi: int) -> int | None:
    """Dimension d'écran demandée par le client (query ?w=/?h=), bornée. None si absente/invalide."""
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return None
    return max(lo, min(hi, v))


@app.get("/api/sessions/{sid}/guac-token")
async def guac_token(sid: str, request: Request, user: auth.User = Depends(auth.current_user)):
    if travaux.en_pause():               # les services vont être remplacés : un bureau ouvert maintenant serait coupé
        raise HTTPException(503, travaux.MESSAGE[0], headers={"Retry-After": "120"})
    async with db.pool().acquire() as con:
        row = await _owned_row(con, sid, user)
    if row["status"] not in ("ready", "running"):
        raise HTTPException(409, "lab pas encore prêt")
    ip = str(row["rebond_ip"]) if row["rebond_ip"] else None
    if not ip:
        raise HTTPException(409, "IP du rebond inconnue")
    # La vApp existe encore dans VCD et son rebond a toujours cette adresse : une session périmée (restaurée d'une
    # sauvegarde, vApp détruite hors du portail) ne doit jamais ouvrir le bureau d'une adresse réattribuée à un autre lab
    if not row["vapp_href"]:
        raise HTTPException(409, "vApp de la session inconnue")
    vcd = VcdClient()
    try:
        vapp = await vcd.get_vapp(row["vapp_href"])
        actuelle = vcd.rebond_ip(vapp)
    except Exception as e:  # noqa: BLE001 - VCD injoignable ou vApp absente : pas de jeton
        raise HTTPException(503 if not isinstance(e, httpx.HTTPStatusError) else 409,
                            "vApp introuvable ou VCD injoignable : bureau non ouvert") from None
    finally:
        await vcd.aclose()
    if actuelle != ip:
        raise HTTPException(409, "l'adresse du rebond a changé dans VCD : bureau non ouvert")
    # Identité du rebond, avant que le mot de passe quitte le portail
    try:
        vue, securite = await rebond.relever(ip, settings.REBOND_RDP_PORT)
    except rebond.RebondSansTls:
        raise HTTPException(409, "le rebond ne propose ni TLS ni NLA, son identité ne peut pas être vérifiée : "
                                 "bureau non ouvert, aucun mot de passe envoyé") from None
    except rebond.RebondInjoignable:
        raise HTTPException(503, "le bureau à distance du rebond ne répond pas : réessayer dans un instant",
                            headers={"Retry-After": "10"}) from None
    async with db.pool().acquire() as con:
        connue = await rebond.retenir(con, sid, vue)
    if connue != vue:
        print(f"[klab] certificat RDP refusé : session {sid}, {ip}, {certificats.lisible(vue)}", flush=True)
        raise HTTPException(409, "le certificat du rebond n'est plus celui relevé au déploiement du lab : bureau non ouvert, "
                                 "aucun mot de passe envoyé. Un administrateur doit le vérifier, puis l'approuver. "
                                 f"Empreinte reçue : {certificats.lisible(vue)}")
    # Résolution d'ouverture = taille réelle de la fenêtre (query ?w=&h=), bornée. Le bureau
    # distant est ensuite tenu à la taille de la fenêtre via resize-method=display-update
    # (client.sendSize au redimensionnement) : image nette, pleine surface, sans bande ni
    # déformation. FreeRDP 2.11.7 (guacd 1.6.0) honore display-update (bug GUACAMOLE-1997 =
    # freerdp >= 3.8.0 seulement, non concerné).
    w = _clamp_dim(request.query_params.get("w"), 640, 3840)
    h = _clamp_dim(request.query_params.get("h"), 480, 2160)
    # Lab avec forêt dédiée (`rebond_domain`) : ouvrir la session en compte DOMAINE
    # <NETBIOS>\Administrateur pour que les GPO utilisateur (outils/RDM/perso)
    # s'appliquent. Sinon (ex. labs sans forêt) : compte local, comportement d'origine.
    meta = lab_meta(row["lab_id"]) or {}
    dom = meta.get("rebond_domain")
    # Surcharges PAR LAB (éditées en administration, persistées dans l'override /data) :
    # compte et/ou mot de passe RDP du rebond. Prioritaires sur les valeurs globales
    # d'environnement. Le mot de passe édité, s'il est présent, l'emporte même sur le
    # mot de passe de domaine. (Jamais journalisé : cf. build_rdp_token, token chiffré.)
    reb_user = meta.get("rebond_user") or None
    reb_pass = meta.get("rebond_pass") or None
    try:
        if reb_pass:
            token = build_rdp_token(ip, connue, securite, width=w, height=h, domain=dom or "", password=reb_pass, username=reb_user)
        elif dom:
            if not settings.REBOND_DOMAIN_PASSWORD:
                raise RuntimeError("KLAB_REBOND_DOMAIN_PASSWORD non défini (aucun secret en dur)")
            token = build_rdp_token(ip, connue, securite, width=w, height=h, domain=dom, password=settings.REBOND_DOMAIN_PASSWORD,
                                    username=reb_user)
        else:
            token = build_rdp_token(ip, connue, securite, width=w, height=h, username=reb_user)
    except RuntimeError as e:
        raise HTTPException(500, str(e))
    # bascule ready -> running à la première ouverture
    if row["status"] == "ready":
        async with db.pool().acquire() as con:
            await con.execute("UPDATE lab_session SET status='running', updated_at=now() WHERE id=$1 AND status='ready'", sid)
    return {"token": token, "ws": settings.GUAC_TUNNEL_WS, "lib": settings.GUAC_LIB_URL,
            "thumb_interval_s": settings.THUMB_INTERVAL_S}


@app.post("/api/sessions/{sid}/thumbnail")
async def put_thumbnail(sid: str, request: Request, user: auth.User = Depends(auth.current_user)):
    """Reçoit la vignette (PNG/JPEG en data-URL ou binaire) capturée côté client
    depuis le canvas Guacamole, toutes les N secondes."""
    async with db.pool().acquire() as con:
        await _owned_row(con, sid, user)
    body = await request.body()
    if len(body) > 3_000_000:
        raise HTTPException(413, "vignette trop volumineuse")
    data = body
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("text/") or body[:5] == b"data:":
        txt = body.decode("utf-8", "ignore")
        if "," in txt:
            import base64
            try:
                data = base64.b64decode(txt.split(",", 1)[1])
            except Exception:
                raise HTTPException(400, "data-URL invalide")
    (settings.THUMB_DIR / f"{sid}.img").write_bytes(data)
    return {"ok": True}


@app.get("/api/sessions/{sid}/thumbnail")
async def get_thumbnail(sid: str, user: auth.User = Depends(auth.current_user)):
    async with db.pool().acquire() as con:
        row = await _owned_row(con, sid, user)
    f = settings.THUMB_DIR / f"{sid}.img"
    if f.exists():
        return FileResponse(f, media_type="image/png",
                            headers={"Cache-Control": "no-store"})
    # repli : wallpaper du lab (fond de vignette par défaut)
    meta = lab_meta(row["lab_id"]) or {}
    wp = settings.WALLPAPER_DIR / f"wallpaper-{meta.get('wallpaper', 'generic')}.svg"
    if not wp.exists():
        wp = settings.WALLPAPER_DIR / "wallpaper-generic.svg"
    if wp.exists():
        return FileResponse(wp, media_type="image/svg+xml",
                            headers={"Cache-Control": "no-store"})
    raise HTTPException(404, "aucune vignette")


# --------------------------------------------------------------------------- #
#  Administration
# --------------------------------------------------------------------------- #
@app.get("/api/admin/overview")
async def admin_overview(user: auth.User = Depends(auth.require_admin)):
    async with db.pool().acquire() as con:
        active = await con.fetchval(
            "SELECT count(*) FROM lab_session WHERE status=ANY($1::lab_status[])",
            ["deploying", "ready", "running"],
        )
        queued = await con.fetchval("SELECT count(*) FROM lab_session WHERE status='queued'")
    return {
        "active_labs": active,
        "queued": queued,
        "max_active_labs": settings.MAX_ACTIVE_LABS,
        "org": settings.VCD_ORG,
        "vdc": settings.VCD_VDC,
    }


@app.get("/api/admin/sessions")
async def admin_sessions(user: auth.User = Depends(auth.require_admin)):
    async with db.pool().acquire() as con:
        active = await con.fetch(
            "SELECT * FROM lab_session WHERE status=ANY($1::lab_status[]) ORDER BY created_at",
            ["deploying", "ready", "running"],
        )
        queued = await con.fetch(
            "SELECT * FROM lab_session WHERE status='queued' ORDER BY created_at")
    return {
        "sessions": [_row_admin(r) for r in active],
        "queue": [_row_public(r) for r in queued],
    }


def _row_admin(row) -> dict:
    refuse = row["rebond_cert_refuse"]
    return {**_row_public(row), "certificat_refuse": {
        "connue": certificats.lisible(row["rebond_cert"] or ""), "recue": certificats.lisible(refuse),
        "le": row["rebond_cert_refuse_le"].isoformat() if row["rebond_cert_refuse_le"] else None,
    } if refuse else None}


@app.get("/api/admin/rebond-certs")
async def admin_certificats(user: auth.User = Depends(auth.require_admin)):
    """[ADMIN] Audit des certificats de rebond approuvés, le plus récent d'abord."""
    async with db.pool().acquire() as con:
        rows = await con.fetch("SELECT * FROM rebond_cert_audit ORDER BY id DESC LIMIT 100")
    return {"approbations": [{
        "le": r["le"].isoformat(), "auteur": r["auteur"], "user_upn": r["user_upn"], "lab_id": r["lab_id"],
        "rebond_ip": str(r["rebond_ip"]) if r["rebond_ip"] else None,
        "ancienne": certificats.lisible(r["ancienne"] or ""), "nouvelle": certificats.lisible(r["nouvelle"]),
    } for r in rows]}


@app.post("/api/admin/sessions/{sid}/rebond-cert")
async def admin_certificat_approuver(sid: uuid.UUID, payload: dict, user: auth.User = Depends(auth.require_admin)):
    """[ADMIN] Approuve le nouveau certificat du rebond. L'empreinte lue par l'administrateur est exigée : si le rebond en a
    présenté une autre depuis, rien n'est approuvé."""
    empreinte = certificats.normaliser(str(payload.get("empreinte") or "")[:200])
    if not rebond.HEX64.fullmatch(empreinte):
        raise HTTPException(422, "empreinte SHA-256 attendue (64 chiffres hexadécimaux)")
    async with db.pool().acquire() as con:
        fait = await rebond.approuver(con, sid, empreinte, user.upn)
    if not fait:
        raise HTTPException(409, "ce certificat n'est plus en attente d'approbation : recharger la page")
    return {"ok": True}


@app.delete("/api/admin/sessions/{sid}")
async def admin_destroy(sid: str, user: auth.User = Depends(auth.require_admin)):
    async with db.pool().acquire() as con:
        row = await con.fetchrow("SELECT * FROM lab_session WHERE id=$1", sid)
        if not row:
            raise HTTPException(404, "session inconnue")
        upd = None
        if row["status"] == "queued":        # le worker a pu la prendre depuis la lecture
            upd = await con.fetchrow(
                "UPDATE lab_session SET status='destroyed', destroyed_at=now() WHERE id=$1 AND status='queued' RETURNING *", sid)
        if upd is None:
            upd = await con.fetchrow(
                "UPDATE lab_session SET status='destroying', updated_at=now() WHERE id=$1 RETURNING *", sid)
    return {"session": _row_public(upd)}


# --------------------------------------------------------------------------- #
#  Administration : édition / création des labs (box + métadonnées)
# --------------------------------------------------------------------------- #
#  Persistance durable : les modifications sont écrites dans un fichier d'overrides
#  sur le volume /data (labstore), fusionné par-dessus labs.yaml bâti dans l'image.
#  Une modif survit donc à un rebuild. Toutes ces routes sont gardées par require_admin.
@app.get("/api/admin/labs")
async def admin_labs(user: auth.User = Depends(auth.require_admin)):
    """Liste des labs (baked ∪ overrides) + templates VCD disponibles pour en créer."""
    md = load_metadata()
    labs_md = md.get("labs", {})
    ovr = labstore.override_keys()
    labs = []
    for lab_id in sorted(labs_md.keys()):
        entry = labs_md[lab_id] or {}
        labs.append({
            "lab_id": lab_id,
            "title": entry.get("title", lab_id),
            "category_label": entry.get("category_label", ""),
            "brand": entry.get("brand"),
            "box_count": len(entry.get("access_plan") or []),
            "source": "override" if lab_id in ovr else "baked",
            "maintenance": bool(entry.get("maintenance")),
        })
    # Templates VCD (best-effort : ne bloque pas l'édition si VCD est injoignable).
    templates: list[str] = []
    try:
        vcd = VcdClient()
        try:
            templates = sorted(t["name"] for t in await vcd.list_lab_templates())
        finally:
            await vcd.aclose()
    except Exception:  # noqa: BLE001
        templates = []
    known_labs = set(labs_md.keys())
    return {
        "labs": labs,
        "templates": templates,
        # templates VCD sans métadonnées = candidats « clé » pour un nouveau lab
        "templates_without_meta": [t for t in templates if t not in known_labs],
        "known": {
            "accents": sorted(labstore.ACCENTS),
            "icons": sorted(labstore.ICONS),
            "protos": sorted(labstore.PROTOS),
            "spec_keys": list(labstore.SPEC_KEYS),
        },
    }


@app.get("/api/admin/labs/{lab_id}")
async def admin_lab_get(lab_id: str, user: auth.User = Depends(auth.require_admin)):
    """Entrée complète (fusionnée) d'un lab, pour pré-remplir le formulaire d'édition."""
    entry = lab_meta(lab_id)
    if entry is None:
        raise HTTPException(404, "lab inconnu")
    data = dict(entry)
    data["lab_id"] = lab_id
    data["source"] = "override" if lab_id in labstore.override_keys() else "baked"
    return data


@app.post("/api/admin/labs")
def admin_lab_create(payload: dict, user: auth.User = Depends(auth.require_admin)):
    # « def » (fil du pool) : la signature de l'édition immuable appelle le moteur root de façon bloquante
    """Crée un lab (métadonnées + box). La clé doit être unique et correspondre au nom
    du vApp template VCD pour apparaître dans le catalogue."""
    lab_id = (payload or {}).get("lab_id", "")
    if load_metadata().get("labs", {}).get(lab_id) is not None:
        raise HTTPException(409, "un lab avec cette clé existe déjà")
    labstore.AUTEUR.set(f"portail:{user.upn}")
    try:
        entry = labstore.save_lab(lab_id, payload or {})
    except labstore.LabValidationError as e:
        raise HTTPException(422, str(e))
    invalidate_cache()
    data = dict(entry)
    data["lab_id"] = (lab_id or "").strip()
    return JSONResponse(data, status_code=201)


@app.put("/api/admin/labs/{lab_id}")
def admin_lab_update(lab_id: str, payload: dict, user: auth.User = Depends(auth.require_admin)):
    """Modifie toutes les box et métadonnées d'un lab existant (baked ou déjà override)."""
    if load_metadata().get("labs", {}).get(lab_id) is None:
        raise HTTPException(404, "lab inconnu")
    labstore.AUTEUR.set(f"portail:{user.upn}")
    try:
        entry = labstore.save_lab(lab_id, payload or {})
    except labstore.LabValidationError as e:
        raise HTTPException(422, str(e))
    invalidate_cache()
    data = dict(entry)
    data["lab_id"] = lab_id
    return data


@app.post("/api/admin/labs/{lab_id}/maintenance")
def admin_lab_maintenance(lab_id: str, payload: dict,
                                user: auth.User = Depends(auth.require_admin)):
    """[ADMIN] Bascule l'état de maintenance d'un lab (toggle on/off).

    Body : `{"on": true|false}`. Un lab en maintenance reste visible au catalogue
    (badge/bandeau pour tous) mais devient non déployable par un utilisateur normal
    (start_session → 423) ; un admin peut toujours le déployer et le remettre en
    service. L'état est persisté dans l'override `/data` (survit à un rebuild)."""
    entry = lab_meta(lab_id)
    if entry is None:
        raise HTTPException(404, "lab inconnu")
    on = bool((payload or {}).get("on"))
    labstore.AUTEUR.set(f"portail:{user.upn}")
    try:
        clean = labstore.set_maintenance(lab_id, entry, on)
    except labstore.LabValidationError as e:
        raise HTTPException(422, str(e))
    invalidate_cache()
    return {"lab_id": lab_id, "maintenance": bool(clean.get("maintenance"))}


# --------------------------------------------------------------------------- #
#  Édition « appliance immuable » (OVA) : chaque lab enregistré est signé dans la configuration de l'appliance
#  (moteur root). L'administration de l'appliance est un service à part (app.admin_main, port 5480).
# --------------------------------------------------------------------------- #
if APPLIANCE:
    from ksocle.appliance.page import Moteur

    _moteur = Moteur(lire("KLAB_SOCLE_SOCK", "") or "")

    def _signer_labs(texte: str, auteur: str) -> None:
        try:
            _moteur.appeler("labs_enregistrer", texte=texte, auteur=str(auteur)[:120])
        except HTTPException as e:
            raise RuntimeError(str(e.detail)) from None

    labstore.APRES_ECRITURE = _signer_labs


# --------------------------------------------------------------------------- #
#  Frontend statique (SPA multipages)
# --------------------------------------------------------------------------- #
PAGES = {"", "index", "lab", "lab-running", "sessions", "admin", "rdp-window"}


# Pages HTML : revalidation obligatoire (ETag) pour que le navigateur ne serve pas
# une version obsolète en cache après un déploiement (cf. rdp-affichage-fit-2026-11-16.md).
_HTML_NO_CACHE = {"Cache-Control": "no-cache, must-revalidate"}


@app.get("/", response_class=HTMLResponse)
async def root():
    return FileResponse(settings.STATIC_DIR / "index.html", headers=_HTML_NO_CACHE)


@app.get("/{page}.html", response_class=HTMLResponse)
async def page(page: str):
    f = settings.STATIC_DIR / f"{page}.html"
    if not f.exists():
        raise HTTPException(404)
    return FileResponse(f, headers=_HTML_NO_CACHE)


class _NoCacheStatic(StaticFiles):
    """Sert les assets statiques avec revalidation obligatoire (ETag), pour qu'une
    nouvelle version soit prise en compte immédiatement après déploiement — sinon le
    navigateur peut resservir un .js/.css/.html obsolète du cache (cf.
    rdp-affichage-fit-2026-11-16.md)."""

    async def get_response(self, path, scope):
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
        return resp


# Charte commune et préférences (thème, langue, menu d'aide) servies depuis la copie figée de ksocle (_vendor),
# seule source de ces fichiers ; déclarées avant le montage de la racine pour avoir la priorité.
_KSOCLE_WEB = Path(ksocle.chemin_web())
app.mount("/charte", _NoCacheStatic(directory=str(_KSOCLE_WEB / "charte")), name="charte")
app.mount("/socle", _NoCacheStatic(directory=str(_KSOCLE_WEB / "socle")), name="socle")
app.mount("/", _NoCacheStatic(directory=str(settings.STATIC_DIR), html=True), name="static")
