# SPDX-License-Identifier: AGPL-3.0-or-later
"""klab : portail self-service de labs VMware Cloud Director et administration de l'appliance."""
import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "_vendor")
if _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)       # ksocle figé (_vendor/KSOCLE) : prioritaire sur toute copie installée
