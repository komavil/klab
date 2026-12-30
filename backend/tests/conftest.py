"""Tests du backend klab : lancés depuis backend/ (python -m pytest tests) ; app/_vendor (ksocle figé) est placé en
tête de sys.path par app/__init__.py."""
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

import app  # noqa: E402,F401  (pose _vendor dans le chemin, avant ksocle)
