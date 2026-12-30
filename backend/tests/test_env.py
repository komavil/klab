"""Variables d'environnement KLAB_<X>, demandées avec ou sans préfixe."""
from app import env


def test_lire():
    e = {"KLAB_VCD_URL": "https://vcd.example", "KLAB_X": ""}
    assert env.lire("VCD_URL", environ=e) == env.lire("KLAB_VCD_URL", environ=e) == "https://vcd.example"
    assert env.lire("ABSENT", "d", environ=e) == "d" and env.lire("ABSENT", environ=e) is None
    assert env.lire("X", "d", environ=e) == ""            # posée vide : gardée vide
