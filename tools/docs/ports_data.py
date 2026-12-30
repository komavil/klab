"""Flux réseau de klab (source unique de la page Ports : doc, schémas, interface d'administration) — format Ports v2
commun (projets/docs/ports-uniformes, en-tête de ksocle/ports/schema.py).

Relevé dans le code (2026-12-30) : appliance/conf/nginx.conf (443 portail, 80 → 443),
appliance/nftables.conf (entrée 80/443/5480 → 8443, ports internes 8080/8081/4822 réservés), backend/app/vcd.py et
worker.py (API VCD 443, vCenter 443 des opérations invité), backend/app/auth.py (OIDC des utilisateurs du portail),
backend/guac-tunnel/server.js (WebSocket /guac/ws → guacd 4822 → rebond RDP 3389), backend/app/admin_main.py et
ksocle (OIDC / AD de l'administration, SMTP, destinations de sauvegarde SMB/NFS/SFTP, bases CVE, vérification des
versions), appliance/socle-immuable (mise à jour par miroir https), appliance/klab_socle (NTP, syslog, DHCP, DNS).
Déploiement conteneur : backend/docker-compose.yml (edge nginx, port publié 8091 par défaut). Adresses : exemples RFC 5737 uniquement.
"""

# Icône de l'appli (laboratoire : fiole et écran) en tracé 24×24.
ICONE_KLAB = ('M9 3h6 M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3 M7.5 15h9')

A = {'fr': 'Appliance klab', 'en': 'klab appliance'}
NAV = {'fr': 'Navigateur', 'en': 'Browser'}

DONNEES = {
    'id': 'klab',
    'name': 'klab',
    'icon_app': ICONE_KLAB,
    'intro': {
        'fr': "Le portail est servi en HTTPS sur 443 (bureau RDP des labs compris, par WebSocket) ; l'administration de "
              "l'appliance sur 5480. klab joint VMware Cloud Director et vCenter en 443, les rebonds des labs en RDP "
              "3389, et le fournisseur OIDC des utilisateurs.",
        'en': 'The portal is served over HTTPS on 443 (labs\' RDP desktop included, over WebSocket); the appliance '
              'administration on 5480. klab reaches VMware Cloud Director and vCenter on 443, the labs\' jump hosts '
              'over RDP 3389, and the users\' OIDC provider.',
    },
    'flows': [
        {'id': 'acces-ssh', 'src': {'fr': "Poste de l'administrateur", 'en': "Administrator's computer"}, 'dst': A,
         'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "accès système, fermé d'usine, ouvert pour une durée",
                  'en': 'system access, closed by default, opened for a set time'}},
        {'id': 'portail', 'src': NAV, 'dst': A, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'portail et bureau RDP (WebSocket)', 'en': 'portal and RDP desktop (WebSocket)'}},
        {'id': 'http', 'src': NAV, 'dst': A, 'port': '80', 'proto': 'TCP', 'required': False, 'hors_schema': True,
         'note': {'fr': 'redirige vers 443', 'en': 'redirects to 443'}},
        {'id': 'admin', 'src': {'fr': "Navigateur de l'administrateur", 'en': "Administrator's browser"}, 'dst': A,
         'port': '5480', 'proto': 'TCP', 'required': True,
         'note': {'fr': "administration de l'appliance", 'en': 'appliance administration'}},
        {'id': 'oidc-nav', 'src': NAV, 'dst': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}, 'port': '443',
         'proto': 'TCP', 'required': True, 'hors_schema': True},
        {'id': 'oidc-srv', 'src': A, 'dst': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}, 'port': '443',
         'proto': 'TCP', 'required': True,
         'note': {'fr': "utilisateurs du portail ; administration en option", 'en': 'portal users; administration optional'}},
        {'id': 'vcd', 'src': A, 'dst': 'VMware Cloud Director', 'port': '443', 'proto': 'TCP', 'required': True},
        {'id': 'vcenter', 'src': A, 'dst': 'vCenter', 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'opérations dans les VM (mises à jour Windows)', 'en': 'in-guest operations (Windows updates)'}},
        {'id': 'rdp', 'src': A, 'dst': {'fr': 'Rebonds des labs', 'en': 'Labs\' jump hosts'}, 'port': '3389',
         'proto': 'TCP', 'required': True},
        {'id': 'ad', 'src': A, 'dst': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}, 'port': '636 / 389',
         'proto': 'TCP', 'required': False,
         'note': {'fr': "connexion à l'administration par AD", 'en': 'administration sign-in through AD'}},
        {'id': 'smb', 'src': A, 'dst': {'fr': 'NAS de sauvegarde', 'en': 'Backup NAS'}, 'port': '445', 'proto': 'TCP',
         'required': False},
        {'id': 'nfs', 'src': A, 'dst': {'fr': 'NAS de sauvegarde', 'en': 'Backup NAS'}, 'port': '111 / 2049 + mountd',
         'proto': 'TCP', 'required': False, 'hors_schema': True, 'note': {'fr': 'export NFS v3 « insecure »', 'en': 'NFS v3 "insecure" export'}},
        {'id': 'sftp', 'src': A, 'dst': {'fr': 'NAS de sauvegarde', 'en': 'Backup NAS'}, 'port': '22', 'proto': 'TCP',
         'required': False, 'hors_schema': True},
        {'id': 'smtp', 'src': A, 'dst': {'fr': 'Serveur SMTP', 'en': 'SMTP server'}, 'port': '587 / 465 / 25',
         'proto': 'TCP', 'required': False, 'note': {'fr': "e-mails d'alerte", 'en': 'alert e-mails'}},
        {'id': 'maj', 'src': A, 'dst': {'fr': 'Miroir des versions', 'en': 'Release mirror'}, 'port': '443',
         'proto': 'TCP', 'required': False,
         'note': {'fr': 'image signée ; sinon fichiers envoyés', 'en': 'signed image; otherwise uploaded files'}},
        {'id': 'cve', 'src': A, 'dst': 'security-tracker.debian.org, api.osv.dev', 'port': '443', 'proto': 'TCP',
         'required': False, 'hors_schema': True, 'note': {'fr': "page Sécurité, après accord", 'en': 'Security page, after consent'}},
        {'id': 'ntp', 'src': A, 'dst': {'fr': 'Serveurs NTP', 'en': 'NTP servers'}, 'port': '123', 'proto': 'UDP',
         'required': False},
        {'id': 'dns', 'src': A, 'dst': {'fr': 'Serveurs DNS', 'en': 'DNS servers'}, 'port': '53', 'proto': 'UDP',
         'required': True},
        {'id': 'syslog', 'src': A, 'dst': {'fr': 'Serveur syslog', 'en': 'Syslog server'}, 'port': '514',
         'proto': 'UDP', 'required': False, 'hors_schema': True},
        {'id': 'dhcp', 'src': A, 'dst': {'fr': 'Serveur DHCP', 'en': 'DHCP server'}, 'port': '67 / 68', 'proto': 'UDP',
         'required': False, 'hors_schema': True, 'note': {'fr': 'sans adresse fixe', 'en': 'without a static address'}},
        {'id': 'edge', 'src': {'fr': 'Reverse proxy', 'en': 'Reverse proxy'},
         'dst': {'fr': 'Conteneur edge klab', 'en': 'klab edge container'}, 'port': '8091', 'proto': 'TCP',
         'required': True, 'note': {'fr': 'déploiement en conteneurs', 'en': 'container deployment'}},
    ],
    'notes': [
        {'fr': "Ports internes de l'appliance (127.0.0.1, fermés au réseau) : 8080 portail, 8081 tunnel, 4822 guacd ; "
               "8443 administration, joignable seulement par 5480 ; base PostgreSQL par socket Unix seulement.",
         'en': 'Appliance internal ports (127.0.0.1, closed to the network): 8080 portal, 8081 tunnel, 4822 guacd; '
               '8443 administration, reachable only through 5480; PostgreSQL database over a Unix socket only.'},
        {'fr': 'Les comptes locaux de l\'administration (TOTP facultatif) ne font aucune connexion réseau.',
         'en': 'Local administration accounts (optional TOTP) make no network connection.'},
    ],
    'deployments': [
        {'id': 'appliance', 'title': {'fr': 'Appliance (OVA ou ISO)', 'en': 'Appliance (OVA or ISO)'},
         'desc': {'fr': 'Système immuable : portail sur 443, administration sur 5480.',
                  'en': 'Immutable system: portal on 443, administration on 5480.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 3, 'icon': 'navigateur', 'label': NAV,
              'sub': [{'fr': 'utilisateurs des labs', 'en': 'lab users'}]},
             {'id': 'adm', 'col': 0, 'row': 3, 'rows': 2, 'icon': 'utilisateur',
              'label': {'fr': 'Administrateur', 'en': 'Administrator'}, 'sub': ['5480']},
             {'id': 'idp', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'keycloak',
              'label': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}, 'sub': ['Keycloak…']},
             {'id': 'klab', 'col': 1, 'row': 0, 'rows': 20, 'icon': 'self', 'label': 'klab',
              'sub': [{'fr': 'appliance immuable', 'en': 'immutable appliance'}, '198.51.100.20']},
             {'id': 'vcd', 'col': 2, 'row': 2, 'rows': 2, 'icon': 'vmware', 'label': 'Cloud Director',
              'sub': ['vcd.example.com']},
             {'id': 'vc', 'col': 2, 'row': 4, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter',
              'sub': [{'fr': 'opérations invité', 'en': 'guest operations'}]},
             {'id': 'rebond', 'col': 2, 'row': 6, 'rows': 2, 'icon': 'poste',
              'label': {'fr': 'Rebonds des labs', 'en': 'Labs\' jump hosts'}, 'sub': ['192.0.2.0/24']},
             {'id': 'ad', 'col': 2, 'row': 8, 'rows': 2, 'icon': 'annuaire',
              'label': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}, 'sub': [{'fr': 'option', 'en': 'optional'}]},
             {'id': 'nas', 'col': 2, 'row': 10, 'rows': 2, 'icon': 'stockage',
              'label': {'fr': 'NAS de sauvegarde', 'en': 'Backup NAS'}, 'sub': ['SMB, NFS, SFTP']},
             {'id': 'smtp', 'col': 2, 'row': 12, 'rows': 2, 'icon': 'mail',
              'label': {'fr': 'Serveur SMTP', 'en': 'SMTP server'}, 'sub': ['smtp.example.com']},
             {'id': 'miroir', 'col': 2, 'row': 14, 'rows': 2, 'icon': 'internet',
              'label': {'fr': 'Miroir et bases CVE', 'en': 'Mirror and CVE databases'}, 'sub': ['https']},
             {'id': 'infra', 'col': 2, 'row': 16, 'rows': 3, 'icon': 'serveur',
              'label': {'fr': 'Services réseau', 'en': 'Network services'}, 'sub': ['NTP, DNS, syslog, DHCP']},
         ],
         'zones': [{'label': {'fr': 'Réseau d\'administration', 'en': 'Management network'}, 'nodes': ['klab']}],
         'links': [
             {'from': 'nav', 'to': 'klab', 'port': '443', 'proto': 'tcp', 'flow': 'portail'},
             {'from': 'adm', 'to': 'klab', 'port': '5480', 'proto': 'tcp', 'flow': 'admin'},
             {'from': 'adm', 'to': 'klab', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
             {'from': 'klab', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-srv'},
             {'from': 'klab', 'to': 'vcd', 'port': '443', 'proto': 'tcp', 'flow': 'vcd'},
             {'from': 'klab', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vcenter'},
             {'from': 'klab', 'to': 'rebond', 'port': '3389', 'proto': 'tcp', 'flow': 'rdp'},
             {'from': 'klab', 'to': 'ad', 'port': '636', 'proto': 'tcp', 'flow': 'ad'},
             {'from': 'klab', 'to': 'nas', 'port': '445', 'proto': 'tcp', 'flow': 'smb'},
             {'from': 'klab', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'klab', 'to': 'miroir', 'port': '443', 'proto': 'tcp', 'flow': 'maj'},
             {'from': 'klab', 'to': 'infra', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
             {'from': 'klab', 'to': 'infra', 'port': '53', 'proto': 'udp', 'flow': 'dns'},
         ]},
        {'id': 'conteneurs', 'title': {'fr': 'Conteneurs (Docker Compose)', 'en': 'Containers (Docker Compose)'},
         'desc': {'fr': 'Portail derrière un reverse proxy TLS ; pas d\'administration 5480 (réglages par .env).',
                  'en': 'Portal behind a TLS reverse proxy; no 5480 administration (settings in .env).'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': NAV, 'sub': ['443']},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'serveur', 'label': 'Reverse proxy',
              'sub': ['TLS']},
             {'id': 'edge', 'col': 2, 'row': 0, 'rows': 6, 'icon': 'docker', 'label': 'klab',
              'sub': [{'fr': 'edge, API, worker, tunnel, guacd', 'en': 'edge, API, worker, tunnel, guacd'}]},
             {'id': 'vcd', 'col': 3, 'row': 0, 'rows': 2, 'icon': 'vmware', 'label': 'Cloud Director',
              'sub': ['vcd.example.com']},
             {'id': 'rebond', 'col': 3, 'row': 2, 'rows': 2, 'icon': 'poste',
              'label': {'fr': 'Rebonds des labs', 'en': 'Labs\' jump hosts'}, 'sub': ['192.0.2.0/24']},
             {'id': 'idp', 'col': 3, 'row': 4, 'rows': 2, 'icon': 'keycloak',
              'label': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}, 'sub': ['Keycloak…']},
         ],
         'zones': [{'label': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'nodes': ['edge']}],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'flow': 'portail'},
             {'from': 'proxy', 'to': 'edge', 'port': '8091', 'proto': 'tcp', 'flow': 'edge'},
             {'from': 'edge', 'to': 'vcd', 'port': '443', 'proto': 'tcp', 'flow': 'vcd'},
             {'from': 'edge', 'to': 'rebond', 'port': '3389', 'proto': 'tcp', 'flow': 'rdp'},
             {'from': 'edge', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-srv'},
         ]},
    ],
}
