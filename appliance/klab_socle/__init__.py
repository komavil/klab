# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable klab : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console, coupure sur faille) est commun : ksocle.appliance, jamais recopié ici.

Deux comptes, deux ports. `klab` (966) sert l'administration, en HTTPS sur 5480 ; `klab-portail` (962) sert le portail et le worker
derrière nginx (443), et ne demande au moteur root que la signature des labs qu'il enregistre.

  configuration.py  réglages du portail dans la configuration signée (VCD, vCenter, rebond, quotas, secrets, labs)
  portail.py        base PostgreSQL, environnements et état des services du portail
  sauvegarde.py     fichier .kbak : base, labs, réglages, secrets

Les imports restent dans les fonctions : ce module est lu avant que le moteur commun existe."""
from ksocle.appliance import Travail, declarer

PORTAIL = 962


def _portail(nom):
    def f(*a):
        from . import portail
        return getattr(portail, nom)(*a)
    return f


def _format():
    from .configuration import Configuration
    return Configuration('klab')


def _op(action, a, confirmer):
    from . import portail, sauvegarde
    return (portail if action == 'labs_enregistrer' else sauvegarde).op(action, a, confirmer)


def _ctl(cmd, a):
    if cmd != 'pg-init' or a:
        return None
    from . import portail
    return portail.pg_init()


declarer(
    nom='klab', uid=966, depot='komavil/klab', entree='admin_main', module_ctl='app.admin_ctl',
    # 5480 public → 8443, port du service (nftables.conf) ; 443 et 80 sont à nginx
    redirections={('tcp', 5480): 8443},
    env=lambda adresse, langue, secret: {'KLAB_ADRESSE_ANNONCEE': f'https://{adresse}:5480',
                                         'KLAB_SBOM': '/usr/lib/klab/sbom.cdx.json', 'KLAB_CONNEXION': '/run/klab-acces/connexion.json'},
    banniere=lambda adresse: dict.fromkeys(('fr', 'en'), [['Administration', f'https://{adresse}:5480/' if adresse else 'port 5480']]),
    travaux={'vapp': Travail('changement en cours sur un lab', 'change in progress on a lab', 3600),
             'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)},
    format=_format, premier=_portail('premier'), services=_portail('services'), occupe=_portail('occupe'),
    sante_plus=_portail('sante'), op=_op, ctl=_ctl,
    unites=('klab-postgres.service', 'klab-portail.service', 'klab-worker.service', 'klab-tunnel.service', 'klab-guacd.service',
            'nginx.service'),
    actions=('labs_enregistrer', 'sauvegarde_creer', 'sauvegarde_planifiee', 'sauvegarde_phrase_definir',
             'sauvegarde_apercu', 'sauvegarde_restaurer', 'sauvegarde_supprimer'),
    actions_intouchables={'sauvegarde_restaurer': ('restauration de la base en cours', 'database restore in progress')},
    appelants={PORTAIL: {'labs_enregistrer', 'apropos'}})
