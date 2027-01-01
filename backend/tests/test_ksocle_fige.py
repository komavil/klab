"""Copie figée de ksocle 0.6.0 (wheel 07ab8c78…) : complète, intègre, chargée avant toute autre."""
from pathlib import Path

import app  # noqa: F401  (pose _vendor dans le chemin : avant ksocle)
import ksocle  # isort: skip

VENDOR = Path(app.__file__).resolve().parent / "_vendor"


def test_integrite():
    r = ksocle.integrite()
    assert r["ok"] is True and r["version"] == "0.6.0" and not r["ecarts"], r


def test_copie_chargee_depuis_vendor():
    assert Path(ksocle.__file__).resolve().is_relative_to(VENDOR)


def test_fichier_ksocle_et_dist_info():
    k = (VENDOR / "KSOCLE").read_text()
    assert "ksocle-0.6.0-py3-none-any.whl" in k
    assert "07ab8c78048b31dacaf6cb56088c14aa799641126166dd18b862f176a3c5d927" in k
    assert (VENDOR / "ksocle-0.6.0.dist-info" / "METADATA").is_file()
    assert "a2148d7" in (VENDOR / "__init__.py").read_text()


def test_statiques_communs_presents():
    web = Path(ksocle.chemin_web())
    for f in ("charte/charte.css", "socle/socle.js", "socle/aide.js", "socle/aide.css", "ports-view.js"):
        assert (web / f).is_file(), f
