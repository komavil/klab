# klab — configuration centralisée (100 % variables d'environnement)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# RÈGLE ABSOLUE : aucun secret en dur. Tout vient de l'environnement. Les secrets
# requis (creds VCD, mot de passe RDP fixe, secret client Keycloak, mdp Postgres,
# clé de chiffrement) sont lus ici ; en leur absence, l'app démarre en mode dégradé
# documenté ou refuse (fail-closed) selon la criticité.
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from .env import lire


def _b(name: str, default: bool = False) -> bool:
    v = lire(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _s(name: str, default: str = "") -> str:
    return (lire(name, default) or "").strip()


def _i(name: str, default: int) -> int:
    try:
        return int((lire(name, "") or "").strip() or default)
    except ValueError:
        return default


class Settings:
    """Snapshot de configuration, lu une fois au démarrage."""

    # ----- Général -----------------------------------------------------------
    APP_NAME = "klab"
    BASE_DIR = Path(__file__).resolve().parent
    STATIC_DIR = BASE_DIR / "static"
    LABS_YAML = Path(_s("KLAB_LABS_YAML", str(BASE_DIR.parent / "labs.yaml")))
    # Overrides de labs édités/créés depuis l'administration. labs.yaml est bâti dans
    # l'image (lecture seule, source upstream) ; les modifications admin vont ici, sur
    # le volume persistant /data, fusionnées par-dessus labs.yaml au chargement — une
    # modif survit donc à un rebuild/redéploiement de l'image.
    LABS_OVERRIDES = Path(_s("KLAB_LABS_OVERRIDES", "/data/labs-overrides.yaml"))
    PUBLIC_BASE_URL = _s("KLAB_PUBLIC_BASE_URL", "http://localhost:8080")

    # ----- Base de données ---------------------------------------------------
    # DSN complet prioritaire, sinon reconstruit depuis les variables unitaires.
    @property
    def database_dsn(self) -> str:
        dsn = _s("KLAB_DATABASE_URL")
        if dsn:
            return dsn
        host = _s("KLAB_DB_HOST", "postgres")
        port = _i("KLAB_DB_PORT", 5432)
        name = _s("KLAB_DB_NAME", "klab")
        user = _s("KLAB_DB_USER", "klab")
        pwd = lire("KLAB_DB_PASSWORD", "")
        return f"postgresql://{user}:{pwd}@{host}:{port}/{name}"

    # ----- Chiffrement des secrets au repos (Fernet) -------------------------
    # Mot de passe de lab (vm_access.access_pwd) chiffré en base. La clé vient de
    # l'environnement ; sans elle, une clé est générée et persistée (0600).
    SECRET_KEY = lire("KLAB_SECRET_KEY", "")
    SECRET_KEY_FILE = Path(_s("KLAB_SECRET_KEY_FILE", "") or "/data/.klab_secret.key")

    # ----- Session cookie signé (après login OIDC) ---------------------------
    SESSION_COOKIE = _s("KLAB_SESSION_COOKIE", "klab_session")
    SESSION_SECRET = lire("KLAB_SESSION_SECRET", "")
    SESSION_TTL = _i("KLAB_SESSION_TTL", 36 * 3600)
    COOKIE_SECURE = _b("KLAB_COOKIE_SECURE", True)

    # ----- Keycloak OIDC -----------------------------------------------------
    OIDC_ISSUER = _s("KLAB_OIDC_ISSUER", "")   # ex. https://keycloak.exemple.tld/realms/<realm>
    OIDC_CLIENT_ID = _s("KLAB_OIDC_CLIENT_ID", "klab")
    OIDC_CLIENT_SECRET = lire("KLAB_OIDC_CLIENT_SECRET", "")
    OIDC_REDIRECT_PATH = _s("KLAB_OIDC_REDIRECT_PATH", "/auth/callback")
    OIDC_SCOPES = _s("KLAB_OIDC_SCOPES", "openid profile email")
    OIDC_GROUPS_CLAIM = _s("KLAB_OIDC_GROUPS_CLAIM", "groups")
    OIDC_USERNAME_CLAIM = _s("KLAB_OIDC_USERNAME_CLAIM", "preferred_username")
    # Vérif TLS du client OIDC (Keycloak), INDÉPENDANTE de VCD : par défaut confiance
    # système (Keycloak publié avec un certificat public). Fournir un bundle SEULEMENT si
    # Keycloak a un cert à CA privée. NE JAMAIS réutiliser VCD_CA_BUNDLE ici (CA privée VCD
    # sans racines publiques → casse le login OIDC).
    OIDC_CA_BUNDLE = _s("KLAB_OIDC_CA_BUNDLE", "")
    # Rôle admin = appartenance à l'un de ces groupes (claim `groups`) : accède à la
    # section administration + actions de gestion. (ex. dl-vcd-labs-fc)
    ADMIN_GROUPS = [g.strip() for g in _s("KLAB_ADMIN_GROUPS", "").split(",") if g.strip()]
    # Groupes « lecture seule / usage » : accès au portail + aux labs, SANS la section admin.
    # (ex. dl-vcd-labs-ro,dl-vcd-labs-rw). Admin et RO voient les mêmes labs ; seule l'admin diffère.
    RO_GROUPS = [g.strip() for g in _s("KLAB_RO_GROUPS", "").split(",") if g.strip()]
    # Porte d'entrée du portail : si RO_GROUPS est défini, l'accès est RÉSERVÉ aux membres
    # (admin ∪ ro) ; sinon (vide) le portail reste ouvert à tout utilisateur authentifié.
    # Préfixe des groupes qui autorisent un lab (filtrage user par dl-*).
    LAB_GROUP_PREFIX = _s("KLAB_LAB_GROUP_PREFIX", "dl-")
    # Mode DEV : auth désactivée, utilisateur fictif (JAMAIS en prod).
    DEV_AUTH = _b("KLAB_DEV_AUTH", False)
    DEV_USER = _s("KLAB_DEV_USER", "dev-admin")
    DEV_ADMIN = _b("KLAB_DEV_ADMIN", True)

    # ----- VCD ---------------------------------------------------------------
    VCD_URL = _s("KLAB_VCD_URL", "")                     # ex. https://vcd.exemple.tld
    VCD_API_VERSION = _s("KLAB_VCD_API_VERSION", "39.1")
    VCD_USER = _s("KLAB_VCD_USER", "")                   # ex. administrator
    VCD_ORG_LOGIN = _s("KLAB_VCD_ORG_LOGIN", "system")   # system | <org>
    VCD_PASSWORD = lire("KLAB_VCD_PASSWORD", "")
    VCD_ORG = _s("KLAB_VCD_ORG", "")                     # org VCD hébergeant les labs
    VCD_VDC = _s("KLAB_VCD_VDC", "")                     # VDC des labs
    VCD_CATALOG = _s("KLAB_VCD_CATALOG", "")             # catalogue des templates de lab
    # Certificat toujours vérifié. Privé ou auto-signé : donner son empreinte SHA-256 (seul ce certificat est accepté) ou
    # l'autorité qui le signe.
    VCD_CA_BUNDLE = _s("KLAB_VCD_CA_BUNDLE", "")
    VCD_EMPREINTE = _s("KLAB_VCD_EMPREINTE", "")
    # Réseau du rebond (IP DHCP relue depuis VCD sur ce réseau).
    REBOND_NETWORK = _s("KLAB_REBOND_NETWORK", "")       # ex. net-lab-org-external
    # Exclusions du catalogue (briques non exposées).
    CATALOG_EXCLUDE_SUBSTR = [s.strip() for s in _s("KLAB_CATALOG_EXCLUDE", "template,windows-srv-").split(",") if s.strip()]

    # ----- vCenter (opérations invité : bouton admin « Update Windows ») -----
    # Le backend parle à VCD pour le cycle de vie ; pour exécuter Windows Update DANS
    # l'invité (VCD ne le sait pas faire), on passe par vCenter (guest-ops pyVmomi,
    # équivalent Invoke-VMScript). Secrets par l'environnement (aucun en dur).
    VCENTER_HOST = _s("KLAB_VCENTER_HOST", "")            # ex. vcenter.exemple.org
    VCENTER_USER = _s("KLAB_VCENTER_USER", "")            # ex. administrator@vsphere.local
    VCENTER_PASSWORD = lire("KLAB_VCENTER_PASSWORD", "")
    # Certificat toujours vérifié : même règle que pour VCD.
    VCENTER_EMPREINTE = _s("KLAB_VCENTER_EMPREINTE", "")
    VCENTER_CA_BUNDLE = _s("KLAB_VCENTER_CA_BUNDLE", "")
    # Compte invité des VM de lab (domaine <NB>\<user> essayé d'abord si le lab a une
    # forêt, sinon compte local). Mot de passe commun des VM de lab (variable KLAB_LAB_GUEST_PASSWORD).
    LAB_GUEST_USER = _s("KLAB_LAB_GUEST_USER", "Administrateur")
    LAB_GUEST_PASSWORD = lire("KLAB_LAB_GUEST_PASSWORD", "")
    # Délai max d'une passe Windows Update par VM (téléchargement + installation).
    UPDATE_WINDOWS_TIMEOUT_S = _i("KLAB_UPDATE_WINDOWS_TIMEOUT_S", 30 * 60)

    # ----- Rebond RDP (mot de passe FIXE, jamais en dur) ---------------------
    REBOND_RDP_PASSWORD = lire("KLAB_REBOND_RDP_PASSWORD", "")
    # Mot de passe du compte DOMAINE <NETBIOS>\Administrateur des forêts de lab
    # (distinct du compte local). Utilisé quand le lab déclare `rebond_domain` dans
    # labs.yaml, pour que les GPO utilisateur du domaine s'appliquent à la session.
    REBOND_DOMAIN_PASSWORD = lire("KLAB_REBOND_DOMAIN_PASSWORD", "")
    REBOND_RDP_USER = _s("KLAB_REBOND_RDP_USER", "Administrateur")
    REBOND_RDP_PORT = _i("KLAB_REBOND_RDP_PORT", 3389)

    # ----- Guacamole (guac-tunnel guacamole-lite + guacd) --------------------
    # Le backend forge un token chiffré (AES-256-CBC) consommé par le tunnel.
    GUAC_SECRET = lire("KLAB_GUAC_SECRET", "")   # 32 octets (AES-256), partagé avec le tunnel
    GUAC_TUNNEL_WS = _s("KLAB_GUAC_TUNNEL_WS", "/guac/ws")  # chemin WS exposé par Traefik → guac-tunnel
    GUAC_LIB_URL = _s("KLAB_GUAC_LIB_URL", "/guac/guacamole-common.js")
    GUAC_RDP_WIDTH = _i("KLAB_GUAC_RDP_WIDTH", 1280)
    GUAC_RDP_HEIGHT = _i("KLAB_GUAC_RDP_HEIGHT", 800)
    GUAC_RDP_DPI = _i("KLAB_GUAC_RDP_DPI", 96)

    # ----- Quota / file d'attente -------------------------------------------
    # Nb max de labs actifs simultanés (seuil file d'attente). 0 = relire le quota VDC.
    MAX_ACTIVE_LABS = _i("KLAB_MAX_ACTIVE_LABS", 8)
    # 1 lab actif par utilisateur (admins exemptés).
    ONE_LAB_PER_USER = _b("KLAB_ONE_LAB_PER_USER", True)

    # ----- Vignette bureau ---------------------------------------------------
    THUMB_DIR = Path(_s("KLAB_THUMB_DIR", "/data/thumbnails"))
    THUMB_INTERVAL_S = _i("KLAB_THUMB_INTERVAL_S", 10)
    WALLPAPER_DIR = Path(_s("KLAB_WALLPAPER_DIR", str(STATIC_DIR / "wallpapers")))

    # ----- Worker ------------------------------------------------------------
    WORKER_POLL_S = _i("KLAB_WORKER_POLL_S", 3)
    DEPLOY_TIMEOUT_S = _i("KLAB_DEPLOY_TIMEOUT_S", 45 * 60)
    # Délai max d'une action snapshot (créer/revert/supprimer) attendue en direct dans
    # la requête HTTP. Borné (≠ DEPLOY_TIMEOUT_S de 45 min) : un snapshot de vApp est
    # rapide ; au-delà on rend la main avec un message clair plutôt que de bloquer.
    SNAPSHOT_TIMEOUT_S = _i("KLAB_SNAPSHOT_TIMEOUT_S", 300)
    # Délai max d'une capture vers le catalogue (admin), attendue en direct dans la
    # requête : clonage des disques de la vApp vers le modèle → plus long qu'un snapshot.
    CAPTURE_TIMEOUT_S = _i("KLAB_CAPTURE_TIMEOUT_S", 30 * 60)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
