# SPDX-License-Identifier: AGPL-3.0-or-later
"""Destruction d'un lab : jamais dite faite sans preuve (revue KL-1), jamais annulée par son propre déploiement (revue KL-2).
Vraie base PostgreSQL, vrai client VCD, VCD simulé à la prise HTTP."""
import asyncio
import contextlib
import json

import httpx
import pytest
from test_rebond_certificat import Base, dsn  # noqa: F401

from app import auth, main, vcd, worker

UUID = "1b403c22-1111-4222-8333-404455556666"         # « 403 » et « 404 » dans l'identifiant
HREF = f"https://vcd.example/api/vApp/vapp-{UUID}"
NS = 'xmlns="http://www.vmware.com/vcloud/v1.5"'
TACHE = f'<Task {NS} href="https://vcd.example/api/task/1" status="success"/>'


class Vcd:
    """VCD simulé : la vApp existe ou non ; `refus` : réponses données à la suppression, dans l'ordre, avant qu'elle marche."""

    def __init__(self, existe=True, refus=(), nom="vapp-lab", voisines=0, vdc=True, tache="success"):
        self.existe, self.refus, self.nom, self.voisines, self.vdc, self.tache = existe, list(refus), nom, voisines, vdc, tache
        self.supprimees, self.arrets, self.pendant = 0, 0, {}

    def client(self):
        c = vcd.VcdClient()
        c._http = httpx.AsyncClient(base_url="https://vcd.example", transport=httpx.MockTransport(self.repondre),
                                    event_hooks={"request": [c._meme_origine]})
        c._token = "jeton-de-test"

        async def login():
            await self.passage("login")
        c.login = login
        return c

    async def passage(self, quoi):
        if quoi in self.pendant:
            await self.pendant.pop(quoi)()

    async def repondre(self, req):
        u, q = req.url.path, dict(req.url.params)
        if u == "/api/query":
            if q["type"] == "adminOrgVdc":
                r = [{"name": vcd.settings.VCD_VDC, "orgName": vcd.settings.VCD_ORG, "href": "https://vcd.example/api/admin/vdc/1"}]
                r = r if self.vdc else []
            elif q["type"] == "adminVAppTemplate":
                r = [{"name": "lab", "catalogName": vcd.settings.VCD_CATALOG, "href": "https://vcd.example/api/vAppTemplate/1"}]
            else:
                r = [{"name": f"voisine-{i}", "vdcName": vcd.settings.VCD_VDC, "href": f"https://vcd.example/api/vApp/vapp-{i}"}
                     for i in range(self.voisines)]
                if self.existe:
                    r.append({"name": self.nom, "vdcName": vcd.settings.VCD_VDC, "href": HREF})
            n, p = int(q["pageSize"]), int(q.get("page", 1))
            return httpx.Response(200, text=json.dumps({"total": len(r), "record": r[(p - 1) * n:p * n]}))
        if u.endswith("/action/instantiateVAppTemplate"):
            self.existe = True
            await self.passage("creation")
            return httpx.Response(201, text=f'<VApp {NS} href="{HREF}" id="urn:x"><Tasks>{TACHE}</Tasks></VApp>')
        if u.endswith("/action/undeploy"):
            self.arrets += 1
            return httpx.Response(202, text=TACHE)
        if req.method == "DELETE":
            if self.refus:
                code = self.refus.pop(0)
                texte = "is busy completing an operation" if code == 400 else "refus"
                return httpx.Response(code, text=f"[ vapp-{UUID} ] {texte}")
            self.supprimees += 1
            self.existe = self.tache != "success"
            return httpx.Response(202, text=TACHE)
        if u.startswith("/api/task/"):
            await self.passage("tache")
            return httpx.Response(200, text=TACHE.replace("success", self.tache))
        raise AssertionError(f"{req.method} {u}")


@pytest.fixture
def banc(dsn, monkeypatch):  # noqa: F811
    b = Base(dsn)
    monkeypatch.setattr(worker.db, "pool", b.pool)
    monkeypatch.setattr(worker.settings, "WORKER_POLL_S", 0.01)
    monkeypatch.setattr(worker, "lab_meta", lambda lab: {})
    b.sql("DELETE FROM lab_session")

    def jouer(v, f, *statuts, **champs):
        monkeypatch.setattr(worker, "VcdClient", v.client)
        champs = {"user_upn": "u@essai.lab", "lab_id": "lab", "status": "destroying", **champs}
        n = ", ".join(f"${i + 1}" + ("::lab_status" if k == "status" else "") for i, k in enumerate(champs))
        s = b.sql(f"INSERT INTO lab_session ({', '.join(champs)}) VALUES ({n}) RETURNING *", *champs.values())[0]
        asyncio.run(f(s))
        return b.sql("SELECT * FROM lab_session WHERE id = $1", s["id"])[0]
    b.jouer = jouer
    return b


def _detruire(banc, v, **champs):
    return banc.jouer(v, worker.destroy_session, **{"vapp_href": HREF, "vapp_name": "vapp-lab", **champs})


# ------------------------------------------------------------------------------------------------------------- KL-1
@pytest.mark.parametrize("code", [403, 404, 422])
def test_refus_de_vcd_jamais_pris_pour_une_absence(banc, code):
    """La vApp existe : droit retiré (403), ou erreur dont le texte contient « 403 » (identifiant de la vApp)."""
    s = _detruire(banc, Vcd(refus=[code] * 3))
    assert s["status"] == "error" and str(code) in s["error"] and s["destroyed_at"] is None


@pytest.mark.parametrize("code", [403, 404])
def test_vapp_deja_supprimee_confirmee_par_une_recherche(banc, code):
    s = _detruire(banc, Vcd(existe=False, refus=[code]))
    assert s["status"] == "destroyed" and s["error"] is None


def test_vapp_trouvee_au_dela_de_la_premiere_page(banc):
    assert _detruire(banc, Vcd(refus=[403], voisines=300))["status"] == "error"


def test_vapp_renommee_dans_vcd_toujours_reconnue(banc):
    assert _detruire(banc, Vcd(refus=[403], nom="autre-nom"))["status"] == "error"


def test_liste_vide_sans_droit_de_lecture_ne_prouve_rien(banc):
    assert _detruire(banc, Vcd(existe=False, refus=[403], vdc=False))["status"] == "error"


def test_suppression_acceptee_puis_echouee(banc):
    s = _detruire(banc, Vcd(tache="error"))
    assert s["status"] == "error" and "existe toujours" in s["error"]


def test_vapp_occupee_reessayee_arret_compris(banc):
    v = Vcd(refus=[400, 500, 400])
    assert _detruire(banc, v)["status"] == "destroyed"
    assert v.supprimees == 1 and v.arrets == 4


# ------------------------------------------------------------------------------------------------------------- KL-2
def _statut(banc, statut):
    async def f():
        async with banc.acquire() as con:
            await con.execute("UPDATE lab_session SET status = $1::lab_status", statut)
    return f


async def _tour(banc):
    """Un tour du worker, destructions lancées comprises."""
    await worker.tick()
    while worker._tasks:
        await asyncio.gather(*list(worker._tasks))


@pytest.mark.parametrize("etape", ["login", "creation", "tache"])
@pytest.mark.parametrize("statut", ["destroying", "destroyed"])
def test_lab_detruit_pendant_son_deploiement(banc, etape, statut):
    """Demande faite avant, pendant ou après la création de la vApp : rien ne revient à « prêt », aucune vApp ne reste."""
    v = Vcd(existe=False)

    async def demande():
        await _statut(banc, statut)()
        if statut == "destroying":
            await worker.tick()                       # le worker tourne pendant le déploiement
            await asyncio.sleep(0.05)

    async def f(s):
        v.pendant[etape] = demande
        await worker.deploy_session(s)
        await _tour(banc)
    s = banc.jouer(v, f, status="deploying")
    assert s["status"] == "destroyed" and not v.existe and s["ready_at"] is None
    assert v.supprimees == (0 if etape == "login" else 1)
    assert not worker._deploying and not worker._destroying


def test_deploiement_en_echec_apres_la_demande(banc):
    """Une erreur de VCD n'efface pas la demande de destruction."""
    v = Vcd(existe=False, tache="error")

    async def f(s):
        v.pendant["tache"] = _statut(banc, "destroying")
        await worker.deploy_session(s)
    assert banc.jouer(v, f, status="deploying")["status"] == "destroying"


def test_reponse_de_creation_perdue_vapp_retrouvee_par_son_nom(banc):
    v = Vcd(nom="vapp-lab")
    assert _detruire(banc, v, vapp_href=None)["status"] == "destroyed"
    assert v.supprimees == 1 and not v.existe


def test_nom_ecrit_avant_la_creation(banc):
    v = Vcd(existe=False)
    vu = []

    async def regarder():
        async with banc.acquire() as con:
            vu.append(await con.fetchval("SELECT vapp_name FROM lab_session"))
            await con.execute("UPDATE lab_session SET status = 'destroying'")

    async def f(s):
        v.pendant["creation"] = regarder
        await worker.deploy_session(s)
    s = banc.jouer(v, f, status="deploying")
    assert vu == [s["vapp_name"]] and vu[0].startswith("vapp-lab-")


def test_lab_jamais_deploye_detruit_sans_vcd(banc):
    """VCD injoignable : un lab resté dans la file se retire quand même."""
    v = Vcd()
    v.repondre = None
    assert _detruire(banc, v, vapp_href=None, vapp_name=None)["status"] == "destroyed"


def test_destruction_par_l_administrateur_d_un_lab_que_le_worker_vient_de_prendre(banc, monkeypatch):
    """Lu « en file », pris par le worker juste après : « destruction demandée », jamais « détruit »."""
    @contextlib.asynccontextmanager
    async def acquire():
        async with Base.acquire(banc) as con:
            class Con:
                async def fetchrow(self, q, *a):
                    r = await con.fetchrow(q, *a)
                    if q.startswith("SELECT"):
                        await con.execute("UPDATE lab_session SET status = 'deploying'")
                    return r
            yield Con()

    async def f(s):
        monkeypatch.setattr(banc, "acquire", acquire, raising=False)
        await main.admin_destroy(str(s["id"]), auth.User("a@essai.lab", is_admin=True))
        monkeypatch.undo()
    assert banc.jouer(Vcd(), f, status="queued")["status"] == "destroying"
