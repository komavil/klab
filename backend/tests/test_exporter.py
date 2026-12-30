"""exporter-conteneur.py : lecture du .env de la stack."""
import importlib.util
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]


def charger():
    sys.path.insert(0, str(RACINE / "appliance"))
    spec = importlib.util.spec_from_file_location("exporter_conteneur", RACINE / "appliance" / "exporter-conteneur.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_env_lu():
    m = charger()
    e = m.lire_env_texte("# stack de prod\nKLAB_VCD_URL='https://vcd.example'\n"
                         "KLAB_SECRET_KEY=\"cle\"\nKLAB_VCD_ORG=org-neuf\n"
                         "AUTRE=1\n")
    assert e == {"KLAB_VCD_URL": "https://vcd.example", "KLAB_SECRET_KEY": "cle", "KLAB_VCD_ORG": "org-neuf",
                 "AUTRE": "1"}


def test_valeur_vide_et_commentaires():
    m = charger()
    assert m.lire_env_texte("\n# x\nsans-egal\nKLAB_SECRET_KEY=\n") == {"KLAB_SECRET_KEY": ""}


def test_export_relu_par_l_appliance(tmp_path, monkeypatch):
    """Fichier fabriqué depuis un .env : ouvert avec les contrôles de la restauration, réglages et connexion repris."""
    import json

    from ksocle import kbak
    m = charger()
    (tmp_path / "base.dump").write_bytes(b"PGDMP" + b"x" * 64)
    (tmp_path / "phrase").write_text("phrase-de-test-longue\n")
    (tmp_path / "env").write_text("KLAB_VCD_URL=https://vcd.example\nKLAB_VCD_PASSWORD='mot de passe'\nKLAB_SECRET_KEY=une-phrase-secrete\n"
                                  "KLAB_OIDC_ISSUER=https://idp.example\nKLAB_OIDC_CLIENT_SECRET=s3cret\nKLAB_ADMIN_GROUPS=a, b\n"
                                  "KLAB_ONE_LAB_PER_USER=false\nKLAB_MAX_ACTIVE_LABS=3\n")
    monkeypatch.setattr(m.shutil, "which", lambda x, vrai=m.shutil.which: None if x == "pg_restore" else vrai(x))
    monkeypatch.setattr(sys, "argv", ["x", "--dump", str(tmp_path / "base.dump"), "--env", str(tmp_path / "env"),
                                      "--phrase-fichier", str(tmp_path / "phrase"), "--sortie", str(tmp_path / "s")])
    assert m.main() == 0
    f, = (tmp_path / "s").iterdir()
    kbak.ouvrir(str(f), "phrase-de-test-longue", str(tmp_path / "ouvert"), 1 << 30)
    d = json.loads((tmp_path / "ouvert" / "config.json").read_text())
    assert d["format"] == m.sauvegarde.FORMAT and d["version"] == 1 and d["cle_base"] == "une-phrase-secrete"
    assert d["application"]["vcd"]["url"] == "https://vcd.example" and d["secrets"] == {"VCD_PASSWORD": "mot de passe"}
    assert d["application"]["quotas"]["one_lab_per_user"] is False and d["application"]["quotas"]["max_active_labs"] == 3
    assert d["connexion"]["groupes_admin"] == ["a", "b"] and d["connexion"]["secret"] == "s3cret"
    from app import connexion
    assert connexion._valider(d["connexion"]) == d["connexion"]
