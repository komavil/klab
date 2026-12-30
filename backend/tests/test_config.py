"""Configuration lue dans les variables KLAB_*."""
import importlib

import pytest

@pytest.fixture
def recharger(monkeypatch):
    def f(**variables):
        for k in list(__import__("os").environ):
            if k.startswith("KLAB_"):
                monkeypatch.delenv(k, raising=False)
        for k, v in variables.items():
            monkeypatch.setenv(k, v)
        from app import config
        return importlib.reload(config).Settings()
    yield f
    from app import config
    importlib.reload(config)


def test_dsn_depuis_les_variables(recharger):
    s = recharger(KLAB_DB_HOST="pg", KLAB_DB_NAME="klab", KLAB_DB_USER="klab",
                  KLAB_DB_PASSWORD="mdp-test")
    assert s.database_dsn == "postgresql://klab:mdp-test@pg:5432/klab"


def test_dsn_complet_prioritaire(recharger):
    s = recharger(KLAB_DATABASE_URL="postgresql://klab@/klab?host=/run/klab-pg", KLAB_DB_HOST="ailleurs")
    assert s.database_dsn == "postgresql://klab@/klab?host=/run/klab-pg"


def test_url_publique(recharger):
    s = recharger(KLAB_PUBLIC_BASE_URL="https://labs.example.org")
    assert s.PUBLIC_BASE_URL == "https://labs.example.org"
    assert s.APP_NAME == "klab"
