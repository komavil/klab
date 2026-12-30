# SPDX-License-Identifier: AGPL-3.0-or-later
"""Configuration signée de klab : l'identité, le syslog et la langue communs, plus les réglages techniques du portail (adresse
publique, VCD, vCenter, rebond, quotas), leurs secrets et les labs modifiés, chiffrés par une clé de root.

Aucun accès ici : fournisseur OIDC, groupes et secret du client sont dans la base d'administration (ksocle.admin), scellés avec les
comptes. Une ancienne version de la configuration ne peut donc pas rendre un accès retiré ; `revenir` garde aussi les secrets et les
labs en service."""
from __future__ import annotations

import hashlib
import os
import re

from ksocle.appliance import moteur as m
from ksocle.appliance.formats import FormatJson, liste

CLE = os.path.join(m.ETC, 'cle-config.key')                     # clé Fernet de root : secrets et labs de la configuration
LABS_MAX = 1 << 20
URL_BASE = re.compile(r'https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?')
NOM = re.compile(r'[A-Za-z0-9._ @-]{0,128}')                    # organisation, VDC, catalogue, réseau, compte
SECRETS = ('VCD_PASSWORD', 'VCENTER_PASSWORD', 'REBOND_RDP_PASSWORD', 'REBOND_DOMAIN_PASSWORD', 'LAB_GUEST_PASSWORD',
           'LAB_AD3SITES_PASSWORD', 'LAB_NUTANIX_PC_PASSWORD', 'LAB_NUTANIX_CVM_PASSWORD', 'LAB_VSAN_PASSWORD',
           'LAB_PNET_PASSWORD', 'LAB_DATACORE_PASSWORD', 'LAB_XCPNG_PASSWORD', 'LAB_XCPNG_XO_PASSWORD')
SECRET_LAB = re.compile(r'LAB_[A-Z0-9_]{1,40}_PASSWORD')        # labs ajoutés depuis l'administration du portail
PWD_ENV = re.compile(r'KLAB_(LAB_[A-Z0-9_]{1,40}_PASSWORD|REBOND_(RDP|DOMAIN)_PASSWORD)')          # = labstore
JETON = re.compile(r'[A-Za-z0-9_=-]{40,2000000}')


# ============================================================================================== contrôle des valeurs
def _texte(rx: re.Pattern, vide: bool = True):
    def f(v, champ):
        v = '' if v is None else v
        if not isinstance(v, str):
            raise ValueError(f'{champ} : texte attendu')
        v = v.strip()
        if (v or not vide) and not rx.fullmatch(v):
            raise ValueError(f'{champ} : valeur refusée')
        return v
    return f


def _entier(mini: int, maxi: int):
    def f(v, champ):
        if isinstance(v, bool) or not isinstance(v, int) or not mini <= v <= maxi:
            raise ValueError(f'{champ} : entier de {mini} à {maxi} attendu')
        return v
    return f


def _booleen(v, champ):
    if not isinstance(v, bool):
        raise ValueError(f'{champ} : vrai ou faux attendu')
    return v


def _motifs(v, champ):
    v = liste(v)
    if len(v) > 32 or any(not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', x) for x in v):
        raise ValueError(f'{champ} : 32 motifs simples au plus')
    return v


def _pem(v, champ):
    v = '' if v is None else v
    if not isinstance(v, str):
        raise ValueError(f'{champ} : texte PEM attendu')
    v = v.strip()
    if v and (len(v) > 65536 or not v.startswith('-----BEGIN CERTIFICATE-----') or not v.endswith('-----END CERTIFICATE-----')
              or re.search(r'[^A-Za-z0-9+/=\n\r -]', v)):
        raise ValueError(f'{champ} : PEM « BEGIN CERTIFICATE » attendu (64 Kio au plus)')
    return v.replace('\r', '') + '\n' if v else ''


def _empreinte(v, champ):
    v = '' if v is None else v
    if not isinstance(v, str):
        raise ValueError(f'{champ} : texte attendu')
    v = re.sub(r'[\s:]', '', v).lower()
    if v and not re.fullmatch(r'[0-9a-f]{64}', v):
        raise ValueError(f'{champ} : SHA-256 attendue (64 chiffres hexadécimaux)')
    return v


# {section: {clé: (défaut, contrôle, variable du portail, libellé)}} ; variable None : fichier de certificat
SECTIONS = {
    'portail': {'url_publique': ('', _texte(URL_BASE), 'PUBLIC_BASE_URL', 'adresse publique du portail')},
    'vcd': {'url': ('', _texte(URL_BASE), 'VCD_URL', 'adresse VCD'),
            'api_version': ('39.1', _texte(re.compile(r'\d{1,3}\.\d{1,3}')), 'VCD_API_VERSION', 'version d\'API VCD'),
            'user': ('', _texte(NOM), 'VCD_USER', 'compte VCD'),
            'org_login': ('system', _texte(NOM), 'VCD_ORG_LOGIN', 'organisation de connexion VCD'),
            'org': ('', _texte(NOM), 'VCD_ORG', 'organisation VCD'),
            'vdc': ('', _texte(NOM), 'VCD_VDC', 'VDC'),
            'catalog': ('', _texte(NOM), 'VCD_CATALOG', 'catalogue VCD'),
            'empreinte': ('', _empreinte, 'VCD_EMPREINTE', 'empreinte du certificat VCD'),
            'catalog_exclude': (['template', 'windows-srv-'], _motifs, 'CATALOG_EXCLUDE', 'exclusions du catalogue'),
            'rebond_network': ('', _texte(NOM), 'REBOND_NETWORK', 'réseau du rebond'),
            'ca_pem': ('', _pem, None, 'autorité du certificat VCD')},
    'vcenter': {'host': ('', _texte(re.compile(r'[A-Za-z0-9.:-]{1,253}')), 'VCENTER_HOST', 'vCenter'),
                'user': ('', _texte(NOM), 'VCENTER_USER', 'compte vCenter'),
                'empreinte': ('', _empreinte, 'VCENTER_EMPREINTE', 'empreinte du certificat vCenter'),
                'ca_pem': ('', _pem, None, 'autorité du certificat vCenter')},
    'rebond': {'rdp_user': ('Administrateur', _texte(re.compile(r'[A-Za-z0-9._@\\-]{1,64}'), vide=False), 'REBOND_RDP_USER',
                            'compte RDP du rebond'),
               'rdp_port': (3389, _entier(1, 65535), 'REBOND_RDP_PORT', 'port RDP')},
    'quotas': {'max_active_labs': (8, _entier(0, 1000), 'MAX_ACTIVE_LABS', 'labs actifs'),
               'one_lab_per_user': (True, _booleen, 'ONE_LAB_PER_USER', 'un lab par utilisateur'),
               'thumb_interval_s': (10, _entier(2, 3600), 'THUMB_INTERVAL_S', 'intervalle des vignettes'),
               'session_ttl': (129600, _entier(300, 30 * 86400), 'SESSION_TTL', 'durée des sessions')},
}


def valider_sections(d: dict) -> dict:
    """Réglages du portail complétés par les valeurs d'usine et contrôlés ; ValueError sinon."""
    out = {}
    for s, champs in SECTIONS.items():
        x = d.get(s, {})
        if not isinstance(x, dict) or set(x) - set(champs):
            raise ValueError(f'{s} : clés inconnues' if isinstance(x, dict) else f'{s} : objet attendu')
        out[s] = {k: controle(x.get(k, defaut), libelle) for k, (defaut, controle, _, libelle) in champs.items()}
    return out


def nom_secret(n) -> bool:
    return isinstance(n, str) and (n in SECRETS or bool(SECRET_LAB.fullmatch(n)))


# ============================================================================================== chiffrement root
def _fernet():
    """Clé créée au premier usage, sur le disque de données (/etc/klab, root 0600)."""
    from cryptography.fernet import Fernet
    b = m.lire_sans_lien(CLE, 256)
    if b is None:
        os.makedirs(m.ETC, mode=0o700, exist_ok=True)
        b = Fernet.generate_key()
        m.ecrire_sur(CLE, b.decode() + '\n', 0o600)
    return Fernet(b.strip())


def chiffrer(t: str) -> str:
    return _fernet().encrypt(t.encode()).decode('ascii')


def dechiffrer(j: str) -> str:
    from cryptography.fernet import InvalidToken
    try:
        return _fernet().decrypt(j.encode('ascii')).decode()
    except (InvalidToken, ValueError):
        raise ValueError('secret de la configuration illisible (clé de chiffrement différente)') from None


# ============================================================================================== labs modifiés
def valider_labs(t) -> str:
    """Fichier des labs modifiés (YAML) reçu du portail : taille bornée, YAML sûr, {labs: {<id>: {...}}}."""
    import yaml
    if not isinstance(t, str) or len(t.encode('utf-8')) > LABS_MAX or '\0' in t:
        raise ValueError('labs modifiés : texte de 1 Mio au plus')
    try:
        d = yaml.safe_load(t) or {}
    except (yaml.YAMLError, RecursionError) as e:
        raise ValueError(f'labs modifiés : YAML illisible ({str(e)[:200]})') from None
    if not isinstance(d, dict) or not isinstance(d.get('labs', {}), dict) or set(d) - {'labs'}:
        raise ValueError('labs modifiés : {labs: {...}} attendu')
    for k, v in d.get('labs', {}).items():
        if not isinstance(k, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,120}', k) or not isinstance(v, dict):
            raise ValueError('labs modifiés : identifiant de lab ou entrée refusés')

    def pwd_env(x):
        if isinstance(x, dict):
            for c, v in x.items():
                yield from (v,) if c == 'pwd_env' else pwd_env(v)
        elif isinstance(x, list):
            for v in x:
                yield from pwd_env(v)
    for n in pwd_env(d):
        if not isinstance(n, str) or not PWD_ENV.fullmatch(n):
            raise ValueError(f'labs modifiés : variable de mot de passe refusée ({str(n)[:60]}) : '
                             'KLAB_LAB_<NOM>_PASSWORD ou KLAB_REBOND_(RDP|DOMAIN)_PASSWORD')
    return t


def avec_labs(d: dict, t: str | None) -> dict:
    if not t:
        return {**d, 'labs': {}}
    return {**d, 'labs': {'chiffre': chiffrer(valider_labs(t)), 'empreinte': hashlib.sha256(t.encode('utf-8')).hexdigest()}}


def labs_clair(d: dict) -> str | None:
    lb = d.get('labs') or {}
    if not lb:
        return None
    t = dechiffrer(lb['chiffre'])
    if hashlib.sha256(t.encode('utf-8')).hexdigest() != lb['empreinte']:
        raise ValueError('labs de la configuration : empreinte fausse')
    return t


# ============================================================================================== format
class Configuration(FormatJson):
    # un retour remet les réglages techniques ; les secrets et les labs restent ceux en service
    REVENIR = (*FormatJson.REVENIR, *SECTIONS)

    def valider(self, d) -> dict:
        d = d if isinstance(d, dict) else {}
        inconnues = set(d) - {'format', 'version', 'identite', 'syslog', 'langue', 'secrets', 'labs', *SECTIONS}
        if inconnues:
            raise ValueError('clés inconnues : ' + ', '.join(sorted(map(str, inconnues)))[:200])
        sc, lb = d.get('secrets') or {}, d.get('labs') or {}
        if not isinstance(sc, dict) or len(sc) > 64 or not isinstance(lb, dict):
            raise ValueError('secrets ou labs : objet attendu (64 secrets au plus)')
        for k, j in sc.items():
            if not nom_secret(k) or not isinstance(j, str) or len(j) > 8192 or not JETON.fullmatch(j):
                raise ValueError(f'secret {str(k)[:60]} : nom ou valeur chiffrée refusés')
        if lb and (set(lb) != {'chiffre', 'empreinte'} or not isinstance(lb['chiffre'], str) or not JETON.fullmatch(lb['chiffre'])
                   or not re.fullmatch(r'[0-9a-f]{64}', str(lb['empreinte']))):
            raise ValueError('labs : {chiffre, empreinte} attendus')
        return {**super().valider(d), **valider_sections(d), 'secrets': dict(sorted(sc.items())), 'labs': dict(lb)}

    def modifier(self, d: dict, modif: dict) -> dict:
        """Sections du portail fusionnées champ par champ ; secrets saisis en clair (None : effacé), chiffrés ici. Les labs ne
        changent que par le portail."""
        if not isinstance(modif, dict):
            raise ValueError('modification : objet attendu')
        propres = {k: modif[k] for k in (*SECTIONS, 'secrets') if k in modif}
        if any(not isinstance(x, dict) for x in propres.values()):
            raise ValueError('modification : objet attendu')
        d = super().modifier(d, {k: v for k, v in modif.items() if k not in propres})
        sc = dict(d['secrets'])
        for k, v in propres.pop('secrets', {}).items():
            if not nom_secret(k):
                raise ValueError(f'secret {str(k)[:60]} : non modifiable')
            if v is None:
                sc.pop(k, None)
            elif isinstance(v, str) and 1 <= len(v) <= 512 and not any(c in v for c in '\n\r\0'):
                sc[k] = chiffrer(v)
            else:
                raise ValueError(f'secret {k} : 1 à 512 caractères sur une ligne')
        return self.valider({**d, **{k: {**d[k], **v} for k, v in propres.items()}, 'secrets': sc})

    def reels(self, signee: dict | None) -> dict:
        """Réglages du portail lus là où ses services les prennent : leur environnement et leurs certificats (/run, root), le
        fichier des labs (disque de données, lu sous le compte du portail)."""
        from . import portail
        return self.valider({**super().reels(signee), **portail.reels(signee or {})})

    def publique(self, d: dict) -> dict:
        """Secrets : « défini » seulement ; labs : leur empreinte."""
        return {**{k: d[k] for k in ('format', 'version', 'identite', 'syslog', 'langue', *SECTIONS)},
                'secrets': {k: {'defini': k in d['secrets']} for k in (*SECRETS, *(x for x in d['secrets'] if x not in SECRETS))},
                'labs': {'signes': bool(d['labs']), 'empreinte': d['labs'].get('empreinte')}}

    def diff(self, a: dict, b: dict) -> list[dict]:
        """Un secret différent se voit sans que sa valeur, même chiffrée, sorte d'ici."""
        def montrable(d):
            sc = d['secrets']
            return {**d, 'secrets': {k: v if isinstance(v, str) else v.get('defini') or None for k, v in sc.items()},
                    'labs': {'empreinte': d['labs'].get('empreinte')}}
        return [x if not x['cle'].startswith('secrets.') else
                {**x, **{k: 'défini' if x[k] else '—' for k in ('actuel', 'version')}}
                for x in super().diff(montrable(a), montrable(b)) if x['actuel'] or x['version'] or not x['cle'].startswith('secrets.')]


def vers_env(d: dict) -> dict:
    """Variables KLAB_* du portail pour les sections techniques."""
    out = {}
    for s, champs in SECTIONS.items():
        for k, (_, _, var, _) in champs.items():
            v = d[s][k]
            if var:
                out[f'KLAB_{var}'] = ','.join(v) if isinstance(v, list) else str(v).lower() if isinstance(v, bool) else str(v)
    return out


def depuis_env(env: dict) -> dict:
    """L'inverse de `vers_env` ; KeyError ou ValueError si une variable manque ou ne se lit pas."""
    out = {}
    for s, champs in SECTIONS.items():
        out[s] = {}
        for k, (defaut, _, var, _) in champs.items():
            if var:
                v = env[f'KLAB_{var}']
                out[s][k] = {'true': True, 'false': False}[v] if isinstance(defaut, bool) else int(v) if isinstance(defaut, int) \
                    else [x for x in v.split(',') if x] if isinstance(defaut, list) else v
    return out


def secret_clair(d: dict, nom: str) -> str:
    j = d['secrets'].get(nom)
    return dechiffrer(j) if j else ''


def cle_labs_reels(signee: dict, t: str | None) -> dict:
    """Section `labs` pour le texte en service : le jeton signé s'il n'a pas changé, sinon un nouveau."""
    lb = signee.get('labs') or {}
    if t and lb.get('empreinte') == hashlib.sha256(t.encode('utf-8')).hexdigest():
        return lb
    return avec_labs({}, t)['labs']


def secrets_reels(signee: dict, clairs: dict) -> dict:
    """Section `secrets` pour les valeurs en service : jeton signé gardé tant que la valeur est la même."""
    sc = signee.get('secrets') or {}
    out = {}
    for k, v in clairs.items():
        try:
            pareil = k in sc and dechiffrer(sc[k]) == v
        except ValueError:
            pareil = False
        out[k] = sc[k] if pareil else chiffrer(v)
    return out
