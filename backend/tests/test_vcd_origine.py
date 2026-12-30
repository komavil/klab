"""Client VCD : le jeton ne part jamais hors de l'origine de VCD_URL ; destruction limitée aux adresses de vApp
(revue de sécurité, C4 : sauvegarde restaurée avec des adresses piégées)."""
import asyncio

import httpx
import pytest

from app import vcd


def client(handler):
    c = vcd.VcdClient()
    vrai = c._http
    c._http = httpx.AsyncClient(base_url="https://vcd.example", transport=httpx.MockTransport(handler),
                                event_hooks={"request": [c._meme_origine]})
    asyncio.run(vrai.aclose())
    c._token = "jeton-de-test"
    return c


def test_jeton_jamais_hors_de_vcd():
    vus = []

    def handler(req):
        vus.append((str(req.url), req.headers["host"]))
        return httpx.Response(200, text="<Task/>")
    c = client(handler)
    asyncio.run(c._http.get("https://attaquant.example:8443/api/task/x?a=1", headers=c._auth_headers()))
    asyncio.run(c._http.get("http://vcd-public.example/api/task/y"))
    asyncio.run(c._http.get("/api/task/1", headers=c._auth_headers()))
    assert vus == [("https://vcd.example/api/task/x?a=1", "vcd.example"),
                   ("https://vcd.example/api/task/y", "vcd.example"),
                   ("https://vcd.example/api/task/1", "vcd.example")]


@pytest.mark.parametrize("href", ["https://vcd.example/api/admin/user/1", "/api/vApp/vm-1",
                                  "https://vcd.example/api/vApp/vapp-x", "", None])
def test_destruction_seulement_une_vapp(href):
    with pytest.raises(vcd.VcdError):
        vcd._vapp(href)


def test_adresse_de_vapp_valide():
    vcd._vapp("https://vcd.example/api/vApp/vapp-0b0f3c1e-1111-2222-3333-444455556666")
    vcd._vapp("/api/vApp/vapp-0b0f3c1e-1111-2222-3333-444455556666/")
