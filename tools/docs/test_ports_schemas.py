"""Tests communs de la page Ports (ksocle.ports.essais) appliqués aux flux de klab."""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(ICI.parents[1] / 'backend'))
import app  # noqa: E402,F401  (place app/_vendor, donc ksocle, dans sys.path)
from ports_data import DONNEES  # noqa: E402
from ksocle.ports.essais import installer  # noqa: E402

installer(globals(), DONNEES, ICI.parents[1])
