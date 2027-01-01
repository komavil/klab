"""SBOM CycloneDX de l'image (appliance/sbom.py)."""
import importlib.util
import json
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sbom", RACINE / "appliance" / "sbom.py")
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)


def test_sbom_complet(tmp_path):
    (tmp_path / "w.txt").write_text("cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl sha256:" + "a" * 64 +
                                    "\nsmbprotocol-1.18.0-py3-none-any.whl sha256:" + "b" * 64 + "\n")
    (tmp_path / "n.txt").write_text("guacamole-lite 0.7.3 sha512-xyz\nws 8.18.0 sha512-abc\n")
    (tmp_path / "g.json").write_text(json.dumps({"depot": "guacamole/guacd", "empreinte": "sha256:" + "c" * 64}))
    sortie = tmp_path / "s.json"
    assert sbom.main(["--version", "0.0.1-alpha", "--wheels", str(tmp_path / "w.txt"), "--npm", str(tmp_path / "n.txt"),
                      "--ksocle", str(RACINE / "backend/app/_vendor/KSOCLE"), "--guacd", str(tmp_path / "g.json"),
                      "--sortie", str(sortie)]) == 0
    d = json.loads(sortie.read_text())
    assert d["bomFormat"] == "CycloneDX" and d["specVersion"] == "1.5"
    assert d["metadata"]["component"]["name"] == "klab"
    noms = {c["name"]: c for c in d["components"]}
    assert noms["cryptography"]["purl"] == "pkg:pypi/cryptography@51.0.1"
    assert noms["smbprotocol"]["hashes"][0]["content"] == "b" * 64
    assert noms["guacamole-lite"]["purl"] == "pkg:npm/guacamole-lite@0.7.3"
    assert noms["ksocle"]["version"] == "0.6.0" and noms["guacd"]["hashes"][0]["content"] == "c" * 64 and noms["guacd"]["version"] == "1.6.0"


def test_roue_illisible():
    with pytest.raises(SystemExit):
        sbom.roues("pas-une-roue.tar.gz sha256:x")


def test_vex_valide():
    d = json.loads((RACINE / "appliance" / "vex.cdx.json").read_text())
    assert d["bomFormat"] == "CycloneDX" and d["vulnerabilities"]
    assert all(v["analysis"]["state"] and v["analysis"]["detail"] for v in d["vulnerabilities"])
