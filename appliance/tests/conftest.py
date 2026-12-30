# SPDX-License-Identifier: AGPL-3.0-or-later
"""Essais communs de ksocle (commun/, copie figée) appliqués à klab.

Les essais communs supposent une appli à un seul service. klab en a six : les quelques essais listés ici ne peuvent pas lui
convenir ; chacun est remplacé dans test_klab.py. Tous les autres sont lancés tels quels."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
sys.path.insert(1, str(Path(__file__).resolve().parents[2] / 'backend' / 'app' / '_vendor'))

SANS_OBJET = {
    'test_services_toutes_les_unites_qui_executent_l_appli':
        'nginx, PostgreSQL, Node.js et guacd ne sont lancés ni par klab-ctl ni par python3 → test_unites_du_portail_declarees',
    'test_unites_systemd': 'l\'administration écrit aussi /run/klab-acces → test_unite_de_l_administration',
    'test_repond_lit_la_vraie_route': 'la santé interroge aussi le portail et guacd → test_repond_interroge_chaque_service',
    'test_pause_refuse_les_travaux_dans_la_vraie_appli':
        'sauvegarde faite par le moteur root, pas par le service → backend/tests/test_admin.py',
    'test_restauration_posee_machine_eteinte': 'restauration commune inutilisée (base PostgreSQL) → test_admin.py',
    'test_sauvegarde_restauree': 'restauration commune inutilisée (base PostgreSQL) → test_admin.py'}


def pytest_collection_modifyitems(items):
    for i in items:
        if i.path.parent.name == 'commun' and i.originalname in SANS_OBJET:
            i.add_marker(pytest.mark.skip(reason=SANS_OBJET[i.originalname]))


@pytest.fixture(autouse=True)
def _declaration_relue():
    """Les modules de klab_socle prennent le moteur à leur import : relus avec lui à chaque essai."""
    for x in [x for x in sys.modules if x.startswith('klab_socle.')]:
        del sys.modules[x]
        delattr(sys.modules['klab_socle'], x.rsplit('.', 1)[1]) if hasattr(sys.modules['klab_socle'], x.rsplit('.', 1)[1]) else None
    yield
