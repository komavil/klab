"""Labs : seules les variables de mot de passe de lab et de rebond peuvent être nommées par un lab."""
import pytest

from app import labstore


@pytest.mark.parametrize("nom", ["KLAB_LAB_PALO_PASSWORD", "KLAB_REBOND_RDP_PASSWORD", "KLAB_REBOND_DOMAIN_PASSWORD"])
def test_pwd_env_autorises(nom):
    assert labstore.pwd_env_autorise(nom)


@pytest.mark.parametrize("nom", ["KLAB_SECRET_KEY", "AUTRE_LAB_X_PASSWORD", "KLAB_DB_PASSWORD", "KLAB_VCD_PASSWORD", "PATH",
                                 "KLAB_LAB__PASSWORD", "klab_lab_x_password", None, 3])
def test_pwd_env_refuses(nom):
    assert not labstore.pwd_env_autorise(nom)


def test_pwd_env_valeur(monkeypatch):
    monkeypatch.setenv("KLAB_LAB_X_PASSWORD", "neuf")
    monkeypatch.setenv("KLAB_SECRET_KEY", "jamais")
    assert labstore.pwd_env_valeur("KLAB_LAB_X_PASSWORD") == "neuf"
    assert labstore.pwd_env_valeur("KLAB_LAB_ABSENT_PASSWORD") == labstore.pwd_env_valeur("KLAB_SECRET_KEY") == ""
