# klab — opérations invité VMware (guest-ops) via vCenter (pyVmomi)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Pourquoi : VCD ne sait pas exécuter un programme dans l'invité. Pour déclencher
# Windows Update sur les VM Windows d'un lab, on passe par vCenter (API guest-ops,
# équivalent de `Invoke-VMScript` PowerCLI utilisé par active-directory/). On vise
# la VM par son **moref** (fourni directement par la requête VCD adminVM), donc
# aucun appariement par nom côté vCenter.
#
# La MAJ elle-même utilise l'**agent Windows Update (API COM `Microsoft.Update.*`)** :
# aucun module tiers à installer, et la source est celle configurée sur la VM
# (serveur WSUS interne pour les labs isolés — pas d'Internet).
# On NE redémarre PAS automatiquement : on remonte `redémarrage requis`.
#
# Tout pyVmomi est synchrone/bloquant : l'appelant (FastAPI) exécute ce module via
# asyncio.to_thread.
from __future__ import annotations

import base64
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim, vmodl

from . import certificats
from .config import settings

# PowerShell exécuté dans l'invité. Le code de sortie encode le résultat (pas de
# capture de stdout en guest-ops) :
#   0           = aucune MAJ applicable
#   1..120      = n MAJ installées (pas de redémarrage requis)
#   128+n       = n MAJ installées, REDÉMARRAGE requis
#   254         = source WSUS injoignable (pré-check TCP, datapath/overlay KO)
#   255         = erreur (recherche/téléchargement/installation)
#
# Pré-check : les VM de lab joignent le WSUS par le réseau de services des labs ;
# ce datapath (NAT 1:1 du vApp edge + route annoncée en BGP) peut mettre un moment à
# monter après l'allumage. On attend donc que le WUServer configuré réponde en TCP
# (jusqu'à 12×15 s = 3 min) AVANT de lancer la recherche ; sinon exit 254 (pas de
# Download qui traîne jusqu'au timeout). Si aucun WUServer n'est défini, on n'attend pas.
_WU_PS = r"""
function TcpOk($h,$p){ try { $t=New-Object Net.Sockets.TcpClient; $a=$t.BeginConnect($h,$p,$null,$null); $ok=$a.AsyncWaitHandle.WaitOne(3000); $t.Close(); return $ok } catch { return $false } }
try {
  $k = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
  if ($k -and $k.WUServer) {
    $u = [uri]$k.WUServer; $reach = $false
    for ($i=0; $i -lt 12; $i++) { if (TcpOk $u.Host $u.Port) { $reach = $true; break }; Start-Sleep -Seconds 15 }
    if (-not $reach) { exit 254 }
  }
} catch {}
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'")
  if ($r.Updates.Count -eq 0) { exit 0 }
  $c = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) {
    if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }
    [void]$c.Add($u)
  }
  $d = $s.CreateUpdateDownloader(); $d.Updates = $c; [void]$d.Download()
  $i = $s.CreateUpdateInstaller(); $i.Updates = $c; $res = $i.Install()
  $n = [Math]::Min($c.Count, 120)
  if ($res.RebootRequired) { exit (128 + $n) } else { exit $n }
} catch { exit 255 }
"""

_PWSH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _decode_exit(code: int | None) -> dict:
    if code is None:
        return {"state": "timeout", "message": "délai dépassé (MAJ toujours en cours ?)"}
    if code == 253:
        return {"state": "updated", "reboot": True,
                "message": "MAJ en cours d'installation, redémarrage déclenché (suivi interrompu) — relancer une passe après reboot"}
    if code == 254:
        return {"state": "error", "message": "source WSUS injoignable (réseau entre la VM et le serveur WSUS ?)"}
    if code == 255:
        return {"state": "error", "message": "échec (recherche/téléchargement/installation)"}
    if code == 0:
        return {"state": "uptodate", "installed": 0, "reboot": False, "message": "à jour (0 MAJ)"}
    reboot = code >= 128
    n = code - 128 if reboot else code
    msg = f"{n} MAJ installée(s)" + (", redémarrage requis" if reboot else "")
    return {"state": "updated", "installed": n, "reboot": reboot, "message": msg}


def _connect():
    return SmartConnect(
        host=settings.VCENTER_HOST,
        user=settings.VCENTER_USER,
        pwd=settings.VCENTER_PASSWORD,
        sslContext=certificats.contexte(settings.VCENTER_EMPREINTE, settings.VCENTER_CA_BUNDLE),
    )


def _run_ps(si, moref: str, creds_list: list[tuple[str, str]], b64: str, timeout_s: int) -> int | None:
    """Lance le PowerShell encodé (base64 UTF-16LE) dans la VM (par son moref), en
    essayant chaque couple (compte, mot de passe) jusqu'à authentification, attend la
    fin, retourne le code de sortie. Lève si aucun identifiant ne passe (dernière erreur)
    ou si VMware Tools est indisponible. Les comptes des VM de lab sont hétérogènes
    (DC/rebond = domaine `<NB>\\Administrateur`/<mot de passe des labs> ; nœuds produit = local
    `Administrateur`/mot de passe propre du lab), d'où l'essai de plusieurs couples."""
    vm = vim.VirtualMachine(moref, si._stub)
    pm = si.content.guestOperationsManager.processManager
    spec = vim.vm.guest.ProcessManager.ProgramSpec(
        programPath=_PWSH,
        arguments=f"-NoProfile -NonInteractive -EncodedCommand {b64}",
    )
    last_err: Exception | None = None
    for username, password in creds_list:
        creds = vim.vm.guest.NamePasswordAuthentication(username=username, password=password)
        # StartProgramInGuest peut lever, juste après le boot/les Tools « running », des
        # fautes TRANSITOIRES (l'agent guest-ops n'est pas encore prêt) : vmodl.fault.
        # InvalidArgument / SystemError ou vim.fault.GuestOperationsUnavailable. On réessaie
        # le MÊME couple quelques fois avant d'abandonner, plutôt que de propager.
        pid = None
        start_tries = 0
        while True:
            try:
                pid = pm.StartProgramInGuest(vm, creds, spec)
                break
            except vim.fault.InvalidGuestLogin as e:
                last_err = e
                break  # mauvais couple → essayer le suivant
            except (vmodl.fault.InvalidArgument, vmodl.fault.SystemError,
                    vim.fault.GuestOperationsUnavailable) as e:
                last_err = e
                start_tries += 1
                if start_tries >= 8:
                    break  # transitoire persistant → couple suivant / abandon
                time.sleep(15)
        if pid is None:
            continue  # ce couple n'a pas pu lancer → suivant
        deadline = time.monotonic() + timeout_s
        gone = 0
        while True:
            try:
                procs = pm.ListProcessesInGuest(vm, creds, [pid])
                gone = 0
            except vim.fault.GuestOperationsUnavailable:
                # Tools indisponibles = la VM redémarre (MAJ en cours). On patiente le
                # retour des Tools, mais pas tout le timeout : ~4 min consécutives sans
                # Tools = redémarrage déclenché par les MAJ -> code dédié (253).
                gone += 1
                if gone >= 16:
                    return 253
                time.sleep(15)
                if time.monotonic() > deadline:
                    return None
                continue
            except vmodl.fault.InvalidArgument:
                # pid introuvable : le process a disparu avec un REDÉMARRAGE déclenché
                # par l'installation des MAJ. On le signale par un code dédié (253).
                # (le type réel est vmodl.fault.InvalidArgument — vim.fault.InvalidArgument
                #  n'existe pas et levait une AttributeError masquant l'erreur.)
                return 253
            if procs and procs[0].endTime is not None:
                return procs[0].exitCode
            if time.monotonic() > deadline:
                return None
            time.sleep(5)
    raise last_err or RuntimeError("authentification invité impossible")


def _creds_for(vm, base_user: str, passwords: list[str]) -> list[tuple[str, str]]:
    """Couples (compte, mot de passe) à essayer pour CETTE VM, construits à partir du
    domaine réel remonté par VMware Tools (`vm.guest.hostName` = FQDN). Essaie le compte
    de domaine en premier (format `<fqdn>\\user` puis `user@<fqdn>`, validés contre les
    labs : la forme NetBIOS courte peut être refusée), puis le compte local — chacun avec
    chaque mot de passe candidat. Un rebond orphelin (domaine mort) bascule sur le local."""
    fqdn = (getattr(vm.guest, "hostName", None) or "")
    dom = fqdn.split(".", 1)[1] if "." in fqdn else ""
    users = ([f"{dom}\\{base_user}", f"{base_user}@{dom}"] if dom else []) + [base_user]
    return [(u, p) for u in users for p in passwords]


def _update_one(v: dict, b64: str, passwords: list[str], timeout_s: int,
                base_user: str) -> dict:
    """Traite UNE VM de bout en bout dans son propre thread, avec sa propre connexion
    vCenter (pyVmomi n'est pas thread-safe sur un stub partagé). Ne lève jamais."""
    res = {"vm": v["name"], "moref": v["moref"]}
    si = None
    try:
        si = _connect()
        vm = vim.VirtualMachine(v["moref"], si._stub)
        # VMware Tools publie le FQDN un peu APRÈS être « running » : sans lui, le domaine
        # est inconnu et l'auth d'un DC (aucun compte local) échoue. On attend brièvement
        # que hostName soit renseigné (VM de lab déjà démarrée).
        hw = time.monotonic() + 90
        while not (getattr(vm.guest, "hostName", None)) and time.monotonic() < hw:
            time.sleep(3)
        creds_list = _creds_for(vm, base_user, passwords)
        code = _run_ps(si, v["moref"], creds_list, b64, timeout_s)
        res.update(_decode_exit(code))
    except vim.fault.GuestOperationsUnavailable:
        res.update({"state": "error", "message": "VMware Tools indisponible dans l'invité"})
    except vim.fault.InvalidGuestLogin:
        res.update({"state": "error", "message": "authentification invité refusée (compte/mot de passe)"})
    except Exception as e:  # noqa: BLE001 — remontée brute par VM
        res.update({"state": "error", "message": str(e)[:300]})
    finally:
        if si is not None:
            try:
                Disconnect(si)
            except Exception:  # noqa: BLE001
                pass
    return res


def update_windows_vms(vms: list[dict], passwords: list[str], timeout_s: int,
                       base_user: str = "Administrateur") -> list[dict]:
    """Déclenche Windows Update (une passe) sur chaque VM EN PARALLÈLE (les VM d'une vApp
    sont indépendantes : série = temps additionné, inacceptable à 1800 s/VM). `vms` =
    [{name, moref}]. Le compte est dérivé par VM (domaine réel via VMware Tools, repli
    local). Retourne un résultat par VM dans l'ordre d'entrée (jamais d'exception)."""
    b64 = base64.b64encode(_WU_PS.encode("utf-16-le")).decode("ascii")
    if not vms:
        return []
    done: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=min(len(vms), 10)) as ex:
        fut = {ex.submit(_update_one, v, b64, passwords, timeout_s, base_user): v for v in vms}
        for f in as_completed(fut):
            v = fut[f]
            done[v["moref"]] = f.result()
    return [done[v["moref"]] for v in vms]
