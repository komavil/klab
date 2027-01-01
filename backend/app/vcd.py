# klab — intégration VMware Cloud Director (REST direct, async httpx)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# API 39.1. Login provider (System admin) : en System admin les requêtes
# type=catalog/vAppTemplate renvoient 0 → variantes admin (adminCatalog,
# adminVAppTemplate). Catalogue exposé = `catalogue-lab`, hors briques
# *template* et windows-srv-*.
from __future__ import annotations

import datetime as dt
import re
import sys
import xml.etree.ElementTree as ET

import httpx
from ksocle.admin import lecture as _lecture

from . import certificats
from .config import settings

# Parseur XML durci contre les entités externes/récursives (XXE, milliards de rires).
# defusedxml.fromstring renvoie des éléments ElementTree standards.
try:
    from defusedxml.ElementTree import fromstring as _safe_fromstring
except ImportError:  # repli si defusedxml absent (dégradé, loggé)
    print("[vcd] defusedxml absent — parse XML non durci", file=sys.stderr, flush=True)
    _safe_fromstring = ET.fromstring

NS = {
    "v": "http://www.vmware.com/vcloud/v1.5",
    "ovf": "http://schemas.dmtf.org/ovf/envelope/1",
}
VCLOUD = "{http://www.vmware.com/vcloud/v1.5}"


class VcdError(RuntimeError):
    """`code` : réponse HTTP de VCD, None si l'erreur n'en vient pas. Le texte peut contenir n'importe quel nombre (identifiant de vApp)."""

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


REPONSE_MAX = 64 << 20           # octets d'une réponse VCD


class _Http(httpx.AsyncClient):
    """Client httpx dont chaque réponse est lue sans décompression (CVE-2026-142228 : httpx décompresse sans borne
    avant tout contrôle) et bornée en octets reçus ; une réponse refusée devient une VcdError."""

    async def send(self, request: httpx.Request, *, stream: bool = False, **k) -> httpx.Response:
        try:
            r = await super().send(request, stream=True, **k)
        except httpx.ConnectError as e:
            if certificats.refus(e):
                raise VcdError(f"certificat de VCD refusé : l'approuver dans la configuration du portail ({str(e)[:300]})") from None
            raise
        if stream:
            return r
        try:
            corps = await _lecture.alire(r, REPONSE_MAX)
        except _lecture.ReponseRefusee as e:
            raise VcdError(f"réponse VCD refusée ({request.method} {request.url.path}) : {e}") from None
        finally:
            await r.aclose()
        return httpx.Response(r.status_code, headers=r.headers, content=corps, request=r.request)


class VcdClient:
    """Client VCD minimal mais complet pour le cycle de vie d'un lab."""

    def __init__(self) -> None:
        self._token: str | None = None
        self._http = _Http(
            base_url=settings.VCD_URL.rstrip("/"),
            headers=_lecture.ENTETES,
            verify=certificats.contexte(settings.VCD_EMPREINTE, settings.VCD_CA_BUNDLE),
            timeout=60,
            event_hooks={"request": [self._meme_origine]},
        )

    async def _meme_origine(self, request: httpx.Request) -> None:
        """Toute requête (et son jeton Bearer) part vers l'origine de VCD_URL et nulle part ailleurs : une adresse
        absolue (href renvoyé par VCD sous son adresse publique, ou lu en base depuis une sauvegarde restaurée) est
        ramenée à son chemin sur VCD_URL, sans jamais suivre un autre hôte (revue C4)."""
        base = self._http.base_url
        u = request.url
        if (u.scheme, u.host, u.port) != (base.scheme, base.host, base.port):
            request.url = u.copy_with(scheme=base.scheme, host=base.host, port=base.port)
            request.headers["Host"] = base.netloc.decode("ascii")

    @property
    def _accept(self) -> str:
        return f"application/*;version={settings.VCD_API_VERSION}"

    @property
    def _accept_json(self) -> str:
        return f"application/*+json;version={settings.VCD_API_VERSION}"

    def _auth_headers(self, json: bool = False) -> dict:
        if not self._token:
            raise VcdError("non authentifié sur VCD")
        return {
            "Accept": self._accept_json if json else self._accept,
            "Authorization": f"Bearer {self._token}",
        }

    async def aclose(self) -> None:
        await self._http.aclose()

    # ----- Authentification --------------------------------------------------
    async def login(self) -> None:
        if not settings.VCD_PASSWORD:
            raise VcdError("KLAB_VCD_PASSWORD non défini (aucun secret en dur)")
        org = settings.VCD_ORG_LOGIN or "system"
        path = "/cloudapi/1.0.0/sessions/provider" if org.lower() == "system" else "/cloudapi/1.0.0/sessions"
        user = f"{settings.VCD_USER}@{org}"
        r = await self._http.post(path, headers={"Accept": self._accept}, auth=(user, settings.VCD_PASSWORD))
        if r.status_code not in (200, 201):
            raise VcdError(f"login VCD échoué: {r.status_code} {r.text[:200]}")
        token = r.headers.get("X-VMWARE-VCLOUD-ACCESS-TOKEN")
        if not token:
            raise VcdError("token d'accès VCD absent de la réponse")
        self._token = token

    async def _ensure(self) -> None:
        if not self._token:
            await self.login()

    async def _get(self, url: str, *, json: bool = False) -> httpx.Response:
        """GET authentifié avec relogin automatique sur 401 (jeton VCD expiré).
        Un déploiement long (jusqu'à 45 min) peut dépasser la durée de vie du jeton :
        sans ce retry, task_status/get_vapp/lease échoueraient en cours de route."""
        await self._ensure()
        r = await self._http.get(url, headers=self._auth_headers(json=json))
        if r.status_code == 401:
            await self.login()
            r = await self._http.get(url, headers=self._auth_headers(json=json))
        return r

    # ----- Requêtes typées (JSON) -------------------------------------------
    async def _query(self, qtype: str, page_size: int = 128) -> list[dict]:
        await self._ensure()
        r = await self._http.get(
            f"/api/query?type={qtype}&format=records&pageSize={page_size}",
            headers=self._auth_headers(json=True),
        )
        if r.status_code == 401:
            await self.login()
            r = await self._http.get(
                f"/api/query?type={qtype}&format=records&pageSize={page_size}",
                headers=self._auth_headers(json=True),
            )
        r.raise_for_status()
        return r.json().get("record", [])

    async def _query_tout(self, qtype: str) -> list[dict]:
        """Toutes les pages : _query s'arrête à la première (128 objets)."""
        out, page = [], 1
        while True:
            r = await self._get(f"/api/query?type={qtype}&format=records&pageSize=128&page={page}", json=True)
            r.raise_for_status()
            d = r.json()
            lus = d.get("record", [])
            out += lus
            if not lus or len(out) >= int(d.get("total") or 0):
                return out
            page += 1

    # ----- Catalogue : templates de labs exposables -------------------------
    async def list_lab_templates(self) -> list[dict]:
        records = await self._query("adminVAppTemplate")
        out = []
        for rec in records:
            name = rec.get("name", "")
            if rec.get("catalogName") != settings.VCD_CATALOG:
                continue
            if any(sub in name for sub in settings.CATALOG_EXCLUDE_SUBSTR):
                continue
            out.append({"name": name, "href": rec.get("href"), "catalog": rec.get("catalogName")})
        return out

    async def template_href(self, name: str) -> str:
        for t in await self.list_lab_templates():
            if t["name"] == name:
                return t["href"]
        raise VcdError(f"template introuvable ou non exposé: {name}")

    async def vdc_href(self) -> str:
        records = await self._query("adminOrgVdc")
        for rec in records:
            if rec.get("name") == settings.VCD_VDC and rec.get("orgName") == settings.VCD_ORG:
                # adminOrgVdc href pointe vers /api/admin/vdc/..; l'instanciation veut /api/vdc/..
                return rec["href"].replace("/api/admin/vdc/", "/api/vdc/")
        raise VcdError(f"VDC introuvable: {settings.VCD_ORG}/{settings.VCD_VDC}")

    # ----- Recherche d'une vApp par nom (idempotence) -----------------------
    async def find_vapp_by_name(self, name: str) -> dict | None:
        """Retourne la vApp existante de nom EXACT dans le VDC cible, ou None.

        Sert à l'idempotence : une tentative de déploiement précédente (reprise du
        worker, relance d'une session en erreur) a pu déjà créer la vApp. Le nom
        étant déterministe (dérivé de l'id de session), VCD refuserait une seconde
        instanciation avec un 400 DUPLICATE_NAME.
        """
        await self._ensure()
        for rec in await self._query_tout("adminVApp"):
            if rec.get("name") == name and rec.get("vdcName") == settings.VCD_VDC:
                href = rec.get("href", "")
                return {
                    "vapp_href": href,
                    "vapp_id": _urn_from_href(href),
                    "vapp_name": name,
                    "status": str(rec.get("status", "")),
                    "is_deployed": bool(rec.get("isDeployed")),
                    "task_href": None,
                    "adopted": True,
                }
        return None

    async def vapp_absente(self, vapp_href: str, name: str | None) -> bool:
        """Absence confirmée par une recherche (par identifiant, puis par nom). VCD répond 403 pour une vApp supprimée comme pour un
        droit retiré : le VDC doit être visible, sinon une liste vide ne prouve rien (VcdError)."""
        await self.vdc_href()
        cible = _uuid_tail(vapp_href).lower()
        return not any(_uuid_tail(rec.get("href", "")).lower() == cible
                       or (name and rec.get("name") == name and rec.get("vdcName") == settings.VCD_VDC)
                       for rec in await self._query_tout("adminVApp"))

    # ----- VM Windows d'une vApp (pour le bouton « Update Windows ») ---------
    async def list_vapp_windows_vms(self, vapp_name: str) -> list[dict]:
        """VM Windows (sous tension) de la vApp nommée, via la requête adminVM.
        L'OS vient de VCD (`detectedGuestOs` VMware Tools, sinon `guestOs` configuré) ;
        `moref` est l'identifiant vCenter réutilisé tel quel par les guest-ops.
        Statut VCD 4 = POWERED_ON (seules les VM allumées sont « updatables »)."""
        out = []
        for rec in await self._query("adminVM"):
            if rec.get("containerName") != vapp_name or rec.get("isVAppTemplate"):
                continue
            os_str = (rec.get("detectedGuestOs") or rec.get("guestOs") or "")
            if "windows" not in os_str.lower():
                continue
            out.append({
                "name": rec.get("name"),
                "moref": rec.get("moref"),
                "guest_os": os_str,
                "status": str(rec.get("status", "")),
                # la requête adminVM renvoie le statut en toutes lettres
                # ("POWERED_ON"), là où l'API vApp XML renvoie le code "4".
                "powered_on": str(rec.get("status", "")) in ("4", "POWERED_ON"),
                "tools": rec.get("vmToolsVersion"),
            })
        return out

    # ----- Instanciation d'une vApp -----------------------------------------
    async def instantiate(self, template_name: str, vapp_name: str) -> dict:
        await self._ensure()
        tmpl = await self.template_href(template_name)
        vdc = await self.vdc_href()
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<InstantiateVAppTemplateParams xmlns="http://www.vmware.com/vcloud/v1.5" '
            'xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" '
            f'name="{_xml(vapp_name)}" deploy="true" powerOn="true">'
            f'<Description>klab session</Description>'
            f'<Source href="{_xml(tmpl)}"/>'
            "</InstantiateVAppTemplateParams>"
        )
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.instantiateVAppTemplateParams+xml"
        r = await self._http.post(
            f"{vdc}/action/instantiateVAppTemplate", headers=headers, content=body
        )
        if r.status_code in (200, 201, 202):
            root = _safe_fromstring(r.text)
            vapp_href = root.attrib.get("href", "")
            vapp_id = root.attrib.get("id", "")
            task = root.find(f"{VCLOUD}Tasks/{VCLOUD}Task")
            task_href = task.attrib.get("href") if task is not None else None
            return {"vapp_href": vapp_href, "vapp_id": vapp_id,
                    "vapp_name": vapp_name, "task_href": task_href, "adopted": False}
        # Idempotence : la vApp de ce nom existe déjà (reprise/relance). On l'adopte
        # au lieu d'échouer sur le 400 DUPLICATE_NAME. Le worker garantira ensuite
        # qu'elle est déployée et sous tension.
        if r.status_code == 400 and "DUPLICATE_NAME" in r.text:
            existing = await self.find_vapp_by_name(vapp_name)
            if existing:
                return existing
        raise VcdError(f"instanciation échouée: {r.status_code} {r.text[:300]}")

    # ----- Déploiement + mise sous tension d'une vApp adoptée ---------------
    async def deploy_power_on(self, vapp_href: str) -> str | None:
        """Déploie et met sous tension une vApp (idempotent).

        Utilisé quand on adopte une vApp existante laissée éteinte/partielle par
        une tentative précédente. Un 400 « already powered on / deployed » est
        traité comme un succès (rien à faire).
        """
        await self._ensure()
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.deployVAppParams+xml"
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<DeployVAppParams xmlns="http://www.vmware.com/vcloud/v1.5" '
            'powerOn="true"/>'
        )
        r = await self._http.post(f"{vapp_href}/action/deploy", headers=headers, content=body)
        if r.status_code == 401:  # session provider expirée (passe longue) -> re-login
            await self.login()
            headers = self._auth_headers()
            headers["Content-Type"] = "application/vnd.vmware.vcloud.deployVAppParams+xml"
            r = await self._http.post(f"{vapp_href}/action/deploy", headers=headers, content=body)
        if r.status_code not in (200, 202, 204, 400):
            raise VcdError(f"deploy/powerOn échoué: {r.status_code} {r.text[:200]}")
        return _first_task_href(r.text)

    # ----- Suivi de tâche ----------------------------------------------------
    async def task_status(self, task_href: str) -> dict:
        r = await self._get(task_href)
        r.raise_for_status()
        root = _safe_fromstring(r.text)
        return {
            "status": root.attrib.get("status", ""),
            "progress": int(root.attrib.get("progress", "0") or 0),
            "operation": root.attrib.get("operationName", ""),
            "error": _task_error(root),
        }

    # ----- Détails d'une vApp (statut, VM, IP rebond, lease) -----------------
    async def get_vapp(self, vapp_href: str) -> dict:
        r = await self._get(vapp_href)
        r.raise_for_status()
        root = _safe_fromstring(r.text)
        status = root.attrib.get("status", "")  # 4 = POWERED_ON, 8 = POWERED_OFF…
        vms = []
        for vm in root.iter(f"{VCLOUD}Vm"):
            name = vm.attrib.get("name", "")
            ips = []
            net_names = []
            for nc in vm.iter(f"{VCLOUD}NetworkConnection"):
                nname = nc.attrib.get("network", "")
                net_names.append(nname)
                ip_el = nc.find(f"{VCLOUD}IpAddress")
                ext_el = nc.find(f"{VCLOUD}ExternalIpAddress")
                ext = ext_el.text if ext_el is not None and ext_el.text else None
                if ip_el is not None and ip_el.text:
                    ips.append({"network": nname, "ip": ip_el.text, "external": ext})
            vms.append({"name": name, "status": vm.attrib.get("status", ""),
                        "ips": ips, "networks": net_names})
        lease = _lease_end(root)
        return {"status": status, "vms": vms, "lease_end": lease}

    @staticmethod
    def rebond_ip(vapp: dict, network: str | None = None) -> str | None:
        network = network or settings.REBOND_NETWORK
        # 0) IP externe NAT d'une patte sur un réseau de vApp natRouté nommé "*-wan"
        #    (modèle multi-instances : chaque instance a une ExternalIpAddress unique,
        #    routée vers le portail). On exige le suffixe -wan pour NE PAS prendre
        #    l'ExternalIpAddress de la carte services (non routée vers le portail).
        for vm in vapp["vms"]:
            for ipinfo in vm["ips"]:
                if ipinfo.get("external") and ipinfo["network"].endswith("-wan"):
                    return ipinfo["external"]
        # 1) IP sur le réseau externe du rebond (ancien modèle bridgé direct, IP fixe)
        for vm in vapp["vms"]:
            for ipinfo in vm["ips"]:
                if ipinfo["network"] == network:
                    return ipinfo["ip"]
        # 2) à défaut, première IP routable trouvée
        for vm in vapp["vms"]:
            for ipinfo in vm["ips"]:
                if ipinfo["ip"]:
                    return ipinfo["ip"]
        return None

    # ----- Bail (lease) d'exécution de la vApp -----------------------------
    async def set_lease(self, vapp_href: str, deploy_seconds: int) -> str | None:
        """Fixe le *deployment lease* (bail d'exécution) de la vApp.

        Sans ça, le VDC `lab` a un bail d'exécution à 0 (= jamais) : `lease_end`
        reste nul → le portail affiche « --:--:-- » et VCD ne détruit rien.
        On relit la section telle quelle (texte brut, pour garder les namespaces
        exacts que VCD exige), on remplace la valeur `DeploymentLeaseInSeconds`
        et on retire l'`Expiration` (recalculée par VCD), puis PUT.
        """
        import re
        url = f"{vapp_href}/leaseSettingsSection/"
        r = await self._get(url)
        if r.status_code != 200:
            raise VcdError(f"lease GET échoué: {r.status_code} {r.text[:200]}")
        raw = r.text
        n = str(int(deploy_seconds))
        raw, nsub = re.subn(r"(<[\w:]*DeploymentLeaseInSeconds>)\d+(</[\w:]*DeploymentLeaseInSeconds>)",
                            rf"\g<1>{n}\g<2>", raw)
        if not nsub:
            # Le format XML ne correspond pas : le bail resterait inchangé en silence.
            print(f"[vcd] set_lease: motif DeploymentLeaseInSeconds introuvable, bail NON modifié "
                  f"({vapp_href})", file=sys.stderr, flush=True)
        raw = re.sub(r"<[\w:]*DeploymentLeaseExpiration>.*?</[\w:]*DeploymentLeaseExpiration>", "", raw)
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.leaseSettingsSection+xml"
        r = await self._http.put(url, headers=headers, content=raw)
        if r.status_code not in (200, 202, 204):
            raise VcdError(f"lease PUT échoué: {r.status_code} {r.text[:200]}")
        return _first_task_href(r.text)

    # ----- Snapshots de la vApp (créer / revenir / supprimer) ---------------
    # API legacy XML 39.1, modelée exactement sur set_lease/undeploy :
    #   - session provider/tenant déjà ouverte, en-têtes _auth_headers() + Content-Type ;
    #   - POST sur les liens d'action de la vApp ;
    #   - parsing de la Task retournée via _first_task_href (suivie par le worker/endpoint).
    # vApp = ensemble de VM : VCD capture/rétablit/supprime le snapshot de TOUTES les VM.
    async def create_snapshot(self, vapp_href: str, description: str = "") -> str | None:
        """Crée un snapshot de la vApp (toutes ses VM). `memory=false quiesce=false`
        (snapshot « froid » du disque, pas de capture mémoire ni quiesce VMware Tools).
        `description` est échappée (XML) — jamais concaténée brute. Retourne la Task."""
        await self._ensure()
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.createSnapshotParams+xml"
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<CreateSnapshotParams xmlns="http://www.vmware.com/vcloud/v1.5" '
            'memory="false" quiesce="false">'
            f"<Description>{_xml(description)}</Description>"
            "</CreateSnapshotParams>"
        )
        r = await self._http.post(f"{vapp_href}/action/createSnapshot", headers=headers, content=body)
        if r.status_code not in (200, 201, 202):
            raise VcdError(f"createSnapshot échoué: {r.status_code} {r.text[:300]}")
        return _first_task_href(r.text)

    async def revert_snapshot(self, vapp_href: str) -> str | None:
        """Rétablit la vApp à son snapshot courant (revertToCurrentSnapshot, sans corps).
        VCD répond en erreur si la vApp n'a pas de snapshot — remontée brute. Retourne la Task."""
        await self._ensure()
        r = await self._http.post(f"{vapp_href}/action/revertToCurrentSnapshot",
                                  headers=self._auth_headers())
        if r.status_code not in (200, 201, 202):
            raise VcdError(f"revertToCurrentSnapshot échoué: {r.status_code} {r.text[:300]}")
        return _first_task_href(r.text)

    async def remove_snapshots(self, vapp_href: str) -> str | None:
        """Supprime tous les snapshots de la vApp (removeAllSnapshots, sans corps).
        Retourne la Task."""
        await self._ensure()
        r = await self._http.post(f"{vapp_href}/action/removeAllSnapshots",
                                  headers=self._auth_headers())
        if r.status_code not in (200, 201, 202):
            raise VcdError(f"removeAllSnapshots échoué: {r.status_code} {r.text[:300]}")
        return _first_task_href(r.text)

    # ----- Capture d'une vApp vers le catalogue (régénère un modèle) ---------
    #  Contrat REST repris du SDK officiel go-vcloud-director (catalog.go,
    #  types/v56 CaptureVAppParams) et du provider Terraform vmware/vcd
    #  (resource_vcd_catalog_vapp_template, argument overwrite_catalog_item_id) :
    #   - POST {base}/api/catalog/{uuid}/action/captureVApp (le catalogue, pas le VDC) ;
    #   - CaptureVAppParams { name, Description?, Source(href vApp), CustomizationSection,
    #     TargetCatalogItem?(href d'un catalogItem EXISTANT => écrase ce modèle),
    #     CopyTpmOnInstantiate (envoyé pour API >= 37.2) } ;
    #   - sans TargetCatalogItem l'API crée un NOUVEau modèle (refusé si doublon de nom) ;
    #   - avec, l'API remplace le modèle existant (même nom conservé).
    #  La vApp source doit être ÉTEINTE avant capture : capturée en marche, le modèle
    #  conserve l'état mémoire et apparaît « suspendu » (cf. KB Broadcom) — ce que
    #  l'appelant garantit (undeploy préalable). Retourne la Task.
    async def catalog_item_href(self, name: str) -> str | None:
        """href tenant /api/catalogItem/{uuid} de l'item de nom EXACT dans VCD_CATALOG,
        ou None s'il n'existe pas encore (capture => nouveau modèle)."""
        for rec in await self._query("adminCatalogItem"):
            if rec.get("name") == name and rec.get("catalogName") == settings.VCD_CATALOG:
                href = rec.get("href", "")  # /api/admin/catalogItem/{uuid}
                return href.replace("/api/admin/catalogItem/", "/api/catalogItem/")
        return None

    async def _catalog_uuid(self) -> str:
        for rec in await self._query("adminCatalog"):
            if rec.get("name") == settings.VCD_CATALOG and (
                not settings.VCD_ORG or rec.get("orgName") == settings.VCD_ORG
            ):
                return _uuid_tail(rec.get("href", ""))
        raise VcdError(f"catalogue introuvable: {settings.VCD_CATALOG}")

    async def capture_vapp_to_catalog(
        self, vapp_href: str, template_name: str, description: str = "", overwrite: bool = True
    ) -> str | None:
        await self._ensure()
        cat_uuid = await self._catalog_uuid()
        target = await self.catalog_item_href(template_name) if overwrite else None
        tci = f'<TargetCatalogItem href="{_xml(target)}"/>' if target else ""
        # CustomizeOnInstantiate=false : copie identique (le modèle re-déployé est à
        # l'identique, pas de re-personnalisation imposée). CopyTpmOnInstantiate=false :
        # pas de TPM à copier sur ces labs (champ accepté en API 39.1 >= 37.2).
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<CaptureVAppParams xmlns="http://www.vmware.com/vcloud/v1.5" '
            'xmlns:ns0="http://schemas.dmtf.org/ovf/envelope/1" '
            f'name="{_xml(template_name)}">'
            f'<Description>{_xml(description)}</Description>'
            f'<Source href="{_xml(vapp_href)}"/>'
            '<CustomizationSection>'
            '<ns0:Info>CustomizeOnInstantiate Settings</ns0:Info>'
            '<CustomizeOnInstantiate>false</CustomizeOnInstantiate>'
            '</CustomizationSection>'
            f'{tci}'
            '<CopyTpmOnInstantiate>false</CopyTpmOnInstantiate>'
            '</CaptureVAppParams>'
        )
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.captureVAppParams+xml"
        r = await self._http.post(
            f"/api/catalog/{cat_uuid}/action/captureVApp", headers=headers, content=body
        )
        if r.status_code not in (200, 201, 202):
            raise VcdError(f"captureVApp échoué: {r.status_code} {r.text[:300]}")
        return _first_task_href(r.text)

    # ----- Destruction : undeploy (powerOff) + delete -----------------------
    async def undeploy(self, vapp_href: str, power_action: str = "powerOff") -> str | None:
        """Arrête et undeploy une vApp. `power_action` = action VCD UndeployPowerAction :
        `powerOff` (coupure, défaut, inchangé pour les appelants existants) ou `shutdown`
        (arrêt invité propre VM par VM via VMware Tools, puis undeploy)."""
        _vapp(vapp_href)
        await self._ensure()
        if power_action not in ("powerOff", "shutdown", "suspend", "force"):
            raise VcdError(f"power_action invalide: {power_action}")
        headers = self._auth_headers()
        headers["Content-Type"] = "application/vnd.vmware.vcloud.undeployVAppParams+xml"
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<UndeployVAppParams xmlns="http://www.vmware.com/vcloud/v1.5">'
            f"<UndeployPowerAction>{power_action}</UndeployPowerAction>"
            "</UndeployVAppParams>"
        )
        r = await self._http.post(f"{vapp_href}/action/undeploy", headers=headers, content=body)
        if r.status_code == 401:  # session provider expirée (passe longue) -> re-login
            await self.login()
            headers = self._auth_headers()
            headers["Content-Type"] = "application/vnd.vmware.vcloud.undeployVAppParams+xml"
            r = await self._http.post(f"{vapp_href}/action/undeploy", headers=headers, content=body)
        if r.status_code not in (200, 202, 204, 400):  # 400 = déjà undeployed
            raise VcdError(f"undeploy échoué: {r.status_code} {r.text[:200]}", r.status_code)
        return _first_task_href(r.text)

    async def delete(self, vapp_href: str) -> str | None:
        _vapp(vapp_href)
        await self._ensure()
        r = await self._http.delete(vapp_href, headers=self._auth_headers())
        if r.status_code == 401:  # session expirée (attente longue) -> re-login
            await self.login()
            r = await self._http.delete(vapp_href, headers=self._auth_headers())
        if r.status_code not in (200, 202, 204):
            raise VcdError(f"delete échoué: {r.status_code} {r.text[:200]}", r.status_code)
        return _first_task_href(r.text)


# --------------------------------------------------------------------------- #
#  Helpers XML
# --------------------------------------------------------------------------- #
VAPP_HREF = re.compile(r"^(https://[^/]+)?/api/vApp/vapp-[0-9a-fA-F-]{36}/?$")


def _vapp(href: str) -> None:
    """Destruction : seulement une adresse de vApp VCD (/api/vApp/vapp-<uuid>), jamais un autre objet (revue C4)."""
    if not isinstance(href, str) or not VAPP_HREF.match(href):
        raise VcdError("adresse de vApp invalide")


def _xml(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def _uuid_tail(href: str) -> str:
    """/api/admin/catalog/<uuid>  ->  <uuid>  (dernier segment de l'href)."""
    return href.rstrip("/").rsplit("/", 1)[-1] if href else ""


def _urn_from_href(href: str) -> str:
    """/api/vApp/vapp-<uuid>  ->  urn:vcloud:vapp:<uuid>  (id attendu par le reste)."""
    if not href:
        return ""
    tail = href.rstrip("/").rsplit("/", 1)[-1]  # vapp-<uuid>
    if tail.startswith("vapp-"):
        return f"urn:vcloud:vapp:{tail[len('vapp-'):]}"
    return tail


def _task_error(root: ET.Element) -> str:
    err = root.find(f"{VCLOUD}Error")
    if err is not None:
        return err.attrib.get("message", "")
    return ""


def _first_task_href(xml_text: str) -> str | None:
    if not xml_text:
        return None
    try:
        root = _safe_fromstring(xml_text)
    except ET.ParseError:
        return None
    if root.tag == f"{VCLOUD}Task":
        return root.attrib.get("href")
    t = root.find(f"{VCLOUD}Tasks/{VCLOUD}Task")
    return t.attrib.get("href") if t is not None else None


def _lease_end(root: ET.Element) -> dt.datetime | None:
    lease = root.find(f"{VCLOUD}LeaseSettingsSection")
    if lease is None:
        return None
    exp = lease.find(f"{VCLOUD}DeploymentLeaseExpiration")
    if exp is not None and exp.text:
        try:
            return dt.datetime.fromisoformat(exp.text.replace("Z", "+00:00"))
        except ValueError:
            return None
    secs = lease.find(f"{VCLOUD}DeploymentLeaseInSeconds")
    if secs is not None and secs.text and secs.text.isdigit() and int(secs.text) > 0:
        return dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=int(secs.text))
    return None
