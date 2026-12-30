# klab — Ports et flux réseau

Le portail est servi en HTTPS sur 443 (bureau RDP des labs compris, par WebSocket) ; l'administration de l'appliance sur 5480. klab joint VMware Cloud Director et vCenter en 443, les rebonds des labs en RDP 3389, et le fournisseur OIDC des utilisateurs.

### Appliance (OVA ou ISO)

Système immuable : portail sur 443, administration sur 5480.

![Appliance (OVA ou ISO)](images/ports-appliance-fr.svg)

### Conteneurs (Docker Compose)

Portail derrière un reverse proxy TLS ; pas d'administration 5480 (réglages par .env).

![Conteneurs (Docker Compose)](images/ports-conteneurs-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste de l'administrateur → Appliance klab _(optionnel)_ — accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Navigateur → Appliance klab — portail et bureau RDP (WebSocket) | 443 | TCP |
| Navigateur → Appliance klab _(optionnel)_ — redirige vers 443 | 80 | TCP |
| Navigateur de l'administrateur → Appliance klab — administration de l'appliance | 5480 | TCP |
| Navigateur → Fournisseur OIDC | 443 | TCP |
| Appliance klab → Fournisseur OIDC — utilisateurs du portail ; administration en option | 443 | TCP |
| Appliance klab → VMware Cloud Director | 443 | TCP |
| Appliance klab → vCenter _(optionnel)_ — opérations dans les VM (mises à jour Windows) | 443 | TCP |
| Appliance klab → Rebonds des labs | 3389 | TCP |
| Appliance klab → Contrôleurs AD _(optionnel)_ — connexion à l'administration par AD | 636 / 389 | TCP |
| Appliance klab → NAS de sauvegarde _(optionnel)_ | 445 | TCP |
| Appliance klab → NAS de sauvegarde _(optionnel)_ — export NFS v3 « insecure » | 111 / 2049 + mountd | TCP |
| Appliance klab → NAS de sauvegarde _(optionnel)_ | 22 | TCP |
| Appliance klab → Serveur SMTP _(optionnel)_ — e-mails d'alerte | 587 / 465 / 25 | TCP |
| Appliance klab → Miroir des versions _(optionnel)_ — image signée ; sinon fichiers envoyés | 443 | TCP |
| Appliance klab → security-tracker.debian.org, api.osv.dev _(optionnel)_ — page Sécurité, après accord | 443 | TCP |
| Appliance klab → Serveurs NTP _(optionnel)_ | 123 | UDP |
| Appliance klab → Serveurs DNS | 53 | UDP |
| Appliance klab → Serveur syslog _(optionnel)_ | 514 | UDP |
| Appliance klab → Serveur DHCP _(optionnel)_ — sans adresse fixe | 67 / 68 | UDP |
| Reverse proxy → Conteneur edge klab — déploiement en conteneurs | 8091 | TCP |

**À savoir**

- Ports internes de l'appliance (127.0.0.1, fermés au réseau) : 8080 portail, 8081 tunnel, 4822 guacd ; 8443 administration, joignable seulement par 5480 ; base PostgreSQL par socket Unix seulement.
- Les comptes locaux de l'administration (TOTP facultatif) ne font aucune connexion réseau.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
