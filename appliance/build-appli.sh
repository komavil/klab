#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# klab « système immuable » à deux images : ce script construit l'image de l'APPLI (code de klab, ksocle figé, ses paquets
# Debian, ses roues et modules npm, guacd, ses unités), superposée au démarrage à l'image du SOCLE, commune à toutes les
# appliances et construite à part (appliance/socle-immuable/construction/build-socle.sh). Le noyau, l'initramfs, les
# micrologiciels et systemd viennent du socle ; cette image ne livre aucun module noyau. Le déploiement en conteneurs
# (backend/docker-compose.yml) ne change pas. Documentation : docs/systeme-immuable.md ;
# appliance/socle-immuable/README.md, « Deux images ».
#
# Services natifs systemd, tous dans l'image de l'appli :
#   klab-portail (API FastAPI), klab-worker (worker VCD), klab (administration ksocle, 5480) : code du commit, paquets Python de
#     Debian 13 (socle et appli) + roues figées (cryptography corrigée, smbprotocol) ;
#   klab-postgres : PostgreSQL 17 de Debian 13 (socket Unix, peer) ;
#   klab-tunnel : guacamole-lite 1.2.0 + guacamole-common-js 1.5.0 (+ ws 8.23.0, deep-extend 0.6.0, versions de
#     la production, archives npm vérifiées par leur empreinte SHA-512) sur Node.js 20 de Debian ;
#   klab-guacd : guacd 1.6.0 (FreeRDP 2.11.7) = racine de l'image amont guacamole/guacd:1.6.0, épinglée par son empreinte (Debian 13 n'a ni guacd ni FreeRDP 2), lancée par RootDirectory= ;
#   nginx de Debian 13 : HTTPS 443 devant l'API et le tunnel.
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       image de l'appli construite sur le socle publié de DIR → dist/appli-<v>/ : klab_<v>_<uuid>.appli.raw,
#       .appli-verity.raw, klab_<v>.manifeste(.sig), couche.env, paquets-klab-<v>.txt, wheels-<v>.txt, npm-<v>.txt,
#       guacd-<v>.json, klab-<v>-sbom.cdx.json
#       --socle-precedent  socle d'avant : l'image accepte les deux (mise à jour de l'appli avant celle du socle)
#       --sans-signature   manifeste signé plus tard (flux GitHub : travail séparé, environnement protégé)
#       --cles-essai DIR   essai (flux GitHub sans secret) : klab.gpg et socle.gpg de DIR, clés publiques jetables, remplacent
#                          celles du dépôt ; livrables nommés klab-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         klab-<v>.ova                    VM EFI 4 vCPU / 8 Gio : disque système 8 Gio + disque de données 40 Gio
#         klab-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         klab-<v>-usb-amd64.img.xz       appliance complète sur clé USB
#         klab-<v>-usb-arm64.img.xz       socle arm64 (--formats usb) : appliance pour Raspberry Pi, seul livrable arm64
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/klab.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Paquets hôtes : squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg curl kmod git openssl
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
B="$RACINE/backend"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/klab-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
ETAPE="${1:-}"
case "$ETAPE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 0.0.1-alpha)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" ESSAI="" FORMATS=iso,ova,usb
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/klab.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# architecture : celle du socle (amd64 si rien n'est dit) ; paquets, roues et image de guacd suivent, construction sur une machine de cette architecture
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ROUES=x86_64 ;; arm64) SUFFIXE="-arm64" ROUES=aarch64 ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
# l'appli scelle le mot de passe de l'appliance dans le socle (0.0.2) : sur un socle d'avant, elle ne démarrerait pas bien
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/klab-publication.gpg (clé de publication à exporter, voir docs/systeme-immuable.md)" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument ; revue de sécurité S2-01)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$ETAPE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "klab_$V.manifeste" "klab_$V.manifeste.sig" klab.paires klab.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/klab.paires" || { echo "klab.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 40 --usb-go 16
  mv "$OUT/klab-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$ICI/../backend/app/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/klab-setup.html"
  (cd "$OUT" && sha256sum klab-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/klab-"*; do mv "$f" "$OUT/klab-essai-${f##*/klab-}"; done
    sed -i 's/  klab-/  klab-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  # livrables signés aussi : l'OVA porte les clés publiques des mises à jour, son origine se vérifie (S2-05)
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mksquashfs zstd gpg gpgv curl openssl modinfo; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
[ "$(cat "$B/VERSION")" = "$V" ] || { echo "backend/VERSION différente de $V" >&2; exit 2; }
# pyproject.toml suit la numérotation Python (PEP 440) : 0.0.1-alpha s'y écrit 0.0.1a0
grep -qF "version = \"${V/-alpha/a0}\"" "$B/pyproject.toml" || { echo "backend/pyproject.toml : version différente de $V" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl.*$/\1/p' "$B/app/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (backend/app/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KLAB_BUILD_DIR:-/var/tmp/klab-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé (À propos, AGPL § 13) ; arbre de travail propre
# exigé, code extrait par git archive (jamais un fichier modifié, ignoré ou non suivi)
SOURCES="backend/app backend/migrations backend/labs.yaml backend/guac-tunnel backend/VERSION backend/pyproject.toml appliance"
COMMIT="$(git -C "$RACINE" rev-parse HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- $SOURCES)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/backend/app/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1

# dossier de travail root 0700, ni lien ni dossier créé d'avance par un autre compte (/var/tmp est partagé)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
T="$W/telechargements"; S="$W/sources"; install -d "$T" "$C" "$S"
git -c safe.directory="$RACINE" -C "$RACINE" archive --format=tar HEAD -- $SOURCES | tar -x --no-same-owner -C "$S"
[ -z "$(find "$S" ! -type f ! -type d -print -quit)" ] || { echo "sources : lien ou fichier spécial refusé" >&2; exit 1; }

echo "== roues Python figées (empreintes SHA-256 vérifiées)"
# cryptography 51.0.1 (+ cffi 2.0.0) : la version Debian 13 (43.0.0) a des failles publiées sans correctif Debian
# (modèle kCenter et kdeploy, pip-audit + security-tracker, 2026-12-27) ; placée avant les paquets Debian dans le
# PYTHONPATH des services (/usr/lib/klab/site-packages).
telecharger() {   # url fichier sha256
  curl -fsSL --proto '=https' --tlsv1.2 -o "$T/$2" "$1"
  echo "$3  $T/$2" | sha256sum -c - >/dev/null || { echo "empreinte fausse : $2" >&2; exit 1; }
}
WHEELS_LISTE="$(cat <<'EOF'
cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl 17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54 https://files.pythonhosted.org/packages/fa/c2/26ca25185c0c1c42b6fbb1ec514c6fdf139be1d791c9071fd36d88987503/cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl
cffi-2.0.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl c8d3b5532fc71b7a77c09192b4a5a200ea992702734a2e9279a37f2478236f26 https://files.pythonhosted.org/packages/98/df/0a1755e750013a2081e863e7cd37e0cdd02664372c754e5560099eb7aa44/cffi-2.0.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
cryptography-51.0.1-cp311-abi3-manylinux_2_34_aarch64.whl 5aab91224c3816f77309554a2ffa0d00df12c335fee028e17d448678a2bd71c3 https://files.pythonhosted.org/packages/d8/a3/f19ac90e40ed072adba27feaf0175302576da40773314ad5cb120781868c/cryptography-51.0.1-cp311-abi3-manylinux_2_34_aarch64.whl
cffi-2.0.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl d48a880098c96020b02d5a1f7d9251308510ce8858940e6fa99ece33f610838b https://files.pythonhosted.org/packages/a9/f5/a2c23eb03b61a0b8747f211eb716446c826ad66818ddc7810cc2cc19b3f2/cffi-2.0.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl
smbprotocol-1.18.0-py3-none-any.whl 73ff70f72b9f5276538dc499b7ee6bd4c30ab5687bb4630e31dd28c8dde1596d https://files.pythonhosted.org/packages/cd/51/c5f9aab0b8333cb442000c54d2e38c3b08f1ee617f03365c110724f51049/smbprotocol-1.18.0-py3-none-any.whl
pyspnego-0.13.0-py3-none-any.whl 4a07cc2ad81db26518ba9e0103afd2564a99be51e3bf1b546d3a8095506fc53b https://files.pythonhosted.org/packages/46/0f/e56ff79456fbc447e97afb9dd4ba84181162e044008546cfca31cc4bd899/pyspnego-0.13.0-py3-none-any.whl
EOF
)"
WHEELS=""
while read -r f h u; do
  case "$f" in *-none-any.whl|*_"$ROUES".whl) ;; *) continue ;; esac      # roues compilées : celles de l'architecture
  telecharger "$u" "$f" "$h"
  WHEELS="$WHEELS $f:$h"
done <<< "$WHEELS_LISTE"

echo "== modules npm du tunnel Guacamole (versions de la production, empreintes SHA-512 du registre npm)"
NPM_LISTE="$(cat <<'EOF'
guacamole-lite 1.2.0 sha512-NeSYgbT5s5rxF0SE/kzJsV5Gg0IvnqoTOCbNIUMl23z1+SshaVfLExpxrEXSGTG0cdvY5lfZC1fOAepYriaXGg==
guacamole-common-js 1.5.0 sha512-zxztif3GGhKbg1RgOqwmqot8kXgv2HmHFg1EvWwd4q7UfEKvBcYZ0f+7G8HzvU+FUxF0Psqm9Kl5vCbgfrRgJg==
ws 8.23.0 sha512-wCkmX8QMOrKjgO8HW2WyDbTSGeqkocxgDzS9iR79rEAexty6/2qzilx3Ag8Tqf9ykop3irLKle0MtVn5qjVnoQ==
deep-extend 0.6.0 sha512-LOHxIOaPYdHlJRtCQfDIVZtfw/ufM8+rVj649RIHzcm/vGwQRXFt6OPqIFWsm2XEMrNIEtWR64sY1LEKD2vAOA==
EOF
)"
NM="$W/node_modules"; install -d "$NM"
: > "$OUT/npm-$V.txt"
while read -r nom ver integ; do
  [ -n "$nom" ] || continue
  curl -fsSL --proto '=https' --tlsv1.2 -o "$T/$nom-$ver.tgz" "https://registry.npmjs.org/$nom/-/$nom-$ver.tgz"
  [ "sha512-$(openssl dgst -sha512 -binary "$T/$nom-$ver.tgz" | base64 -w0)" = "$integ" ] \
    || { echo "empreinte fausse : $nom $ver" >&2; exit 1; }
  install -d "$NM/$nom"
  tar -xzf "$T/$nom-$ver.tgz" -C "$NM/$nom" --strip-components=1 --no-same-owner --no-same-permissions
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert (d["name"], d["version"]) == (sys.argv[2], sys.argv[3]), d["version"]' \
    "$NM/$nom/package.json" "$nom" "$ver"
  echo "$nom $ver $integ" >> "$OUT/npm-$V.txt"
done <<< "$NPM_LISTE"

echo "== guacd 1.6.0 $ARCH (image amont guacamole/guacd:1.6.0, par empreinte)"
GUACD_DEPOT=guacamole/guacd
GUACD_EMPREINTE=sha256:8974eaa9ba32f713daf311e7cc8cd7e4cdfba1edea39eed75524e78ef4b08f4f     # index : amd64 et arm64
G="$W/guacd"
python3 -I "$ICI/oci-extraire.py" "$GUACD_DEPOT" "$GUACD_EMPREINTE" "$G" --arch "$ARCH" --cache "$BUILD/oci-cache"
# inutiles à guacd, retirés : gestionnaire de paquets d'Alpine, busybox et ses liens (aucun shell dans cette racine) ;
# autorités publiques : FreeRDP accepterait un certificat signé par l'une d'elles à la place de celui du rebond, seule
# l'empreinte retenue pour le lab doit compter
rm -rf "$G/sbin/apk" "$G/etc/apk" "$G/lib/apk" "$G/var/cache/apk" "$G/usr/share/apk"
find "$G" -type l -lname '*busybox' -delete
rm -f "$G/bin/busybox"
rm -rf "$G/usr/share/ca-certificates" "$G"/etc/ca-certificates* "$G"/etc/ssl*/certs "$G"/etc/ssl*/cert.pem
NOMS="$(find "$G" -printf '%P\n' | LC_ALL=C grep -vE '^[A-Za-z0-9._+/@:,~=%-]*$' | head -5 || true)"
[ -z "$NOMS" ] || { echo "guacd : noms de fichiers refusés dans une image : $NOMS" >&2; exit 1; }
[ -f "$G/opt/guacamole/lib/libfreerdp2.so.2.11.7" ] || { echo "guacd : FreeRDP 2.11.7 absent" >&2; exit 1; }
AUTORITES="$(find "$G" ! -type d \( -name 'ca-certificates*' -o -name 'ca-cert-*' -o -path '*/etc/ssl*' -name '*.pem' \) -print -quit)"
[ -z "$AUTORITES" ] || { echo "guacd : autorités de certification dans l'image : $AUTORITES" >&2; exit 1; }
cp "$G/.oci-image.json" "$OUT/guacd-$V.json"

echo "== paquets Debian de klab, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# comptes à numéros fixes posés avant les paquets
install -m 0644 "$ICI/sysusers.d/00-klab.conf" "$R/usr/lib/sysusers.d/00-klab.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/00-klab.conf
install -m 0644 "$ICI/sysusers.d/klab.conf" "$R/usr/lib/sysusers.d/klab.conf"      # compte du service, créé par configurer-systeme.sh
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/klab.conf"
# seulement ce que le socle n'a pas (il fournit déjà fastapi, starlette, uvicorn, httptools, uvloop, websockets, pydantic,
# yaml, bcrypt, zstandard, qrcode, nftables, rsyslog, open-vm-tools, openssl…) : client HTTP, base, XML, JWT, opérations
# invité vCenter (pyvmomi), Active Directory (ldap3), SFTP (paramiko) et NFS (libnfs14) des sauvegardes ; Node.js 20
# (tunnel) ; nginx ; bibliothèques de PostgreSQL 17 absentes du socle (libpq5, libicu76, libllvm19)
PAQUETS="python3-httpx python3-asyncpg python3-defusedxml python3-jwt python3-pyvmomi python3-ldap3 python3-paramiko \
libnfs14 nodejs nginx libpq5 libicu76 libllvm19"
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 apt-get install -y --no-install-recommends $PAQUETS
# PostgreSQL 17 : paquets Debian (empreintes de l'index signé, contrôlées par apt) dépaquetés sans leurs scripts de gestion
# de clusters : postgresql-common et locales tirent l'interpréteur perl complet et des locales, dont les paquets sources
# (perl, glibc) appartiennent au socle et que klab n'utilise pas : klab-premier lance initdb lui-même, en C.UTF-8. Les
# deux paquets restent dans l'inventaire (page Sécurité, SBOM). À faire en dernier : apt refuserait ensuite d'installer.
PAQUETS_PG="postgresql-17 postgresql-client-17"
chroot "$R" sh -ec 'cd "$(mktemp -d)" && apt-get download "$@" && dpkg --unpack ./*.deb' sh $PAQUETS_PG
for f in postgres initdb psql pg_dump pg_restore; do
  MANQUE="$(chroot "$R" ldd "/usr/lib/postgresql/17/bin/$f" | grep 'not found' || true)"
  [ -z "$MANQUE" ] || { echo "PostgreSQL ($f) : bibliothèque absente des deux images : $MANQUE" >&2; exit 1; }
done
MANQUE="$(chroot "$R" ldd /usr/lib/postgresql/17/lib/llvmjit.so | grep 'not found' || true)"
[ -z "$MANQUE" ] || { echo "PostgreSQL (llvmjit) : bibliothèque absente des deux images : $MANQUE" >&2; exit 1; }

echo "== klab dans l'image"
A_="$R/usr/lib/klab"
install -d -m 0755 "$A_" "$A_/site-packages" "$A_/conf" "$R/usr/lib/klab-socle" "$R/var/lib/klab"
cp -r "$S/backend/app" "$A_/app"
cp -r "$S/backend/migrations" "$A_/migrations"
cp "$S/backend/labs.yaml" "$S/backend/VERSION" "$A_/"
cp "$S/appliance/socle-immuable/LICENSE" "$A_/LICENSE"
echo "$COMMIT" > "$A_/COMMIT"
install -d "$A_/guac-tunnel"
cp "$S/backend/guac-tunnel/server.js" "$S/backend/guac-tunnel/package.json" "$A_/guac-tunnel/"
cp -a --no-preserve=ownership "$NM" "$A_/guac-tunnel/node_modules"
cp -a --no-preserve=ownership "$G" "$A_/guacd"
chmod 0755 "$A_/guacd"
P="$S/appliance"
install -m 0644 "$P/conf/postgresql.conf" "$P/conf/pg_hba.conf" "$P/conf/pg_ident.conf" "$P/conf/nginx.conf" "$A_/conf/"
cp -r "$P/klab_socle" "$R/usr/lib/klab-socle/"
for w in $WHEELS; do python3 -I -m zipfile -e "$T/${w%%:*}" "$A_/site-packages/"; done
printf '%s\n' $WHEELS | sed 's/:/ sha256:/' > "$OUT/wheels-$V.txt"
# SBOM CycloneDX des composants ajoutés (roues, modules npm, ksocle figé, guacd) et déclarations VEX : page Sécurité ; les
# paquets Debian des deux images y sont relevés dans leurs propres listes
python3 -I "$P/sbom.py" --version "$V" --wheels "$OUT/wheels-$V.txt" --npm "$OUT/npm-$V.txt" \
  --ksocle "$A_/app/_vendor/KSOCLE" --guacd "$OUT/guacd-$V.json" --sortie "$A_/sbom.cdx.json"
cp "$A_/sbom.cdx.json" "$OUT/klab-$V-sbom.cdx.json"
install -D -m 0644 "$P/vex.cdx.json" "$R/usr/share/klab/vex.cdx.json"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$P/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
printf '{"version": "%s", "built": "%s", "edition": "immuable", "commit": "%s", "guacd": "%s@%s", "arch": "%s"}\n' \
  "$V" "$(date -u -d "@$SOURCE_DATE_EPOCH" +%F)" "$COMMIT" "$GUACD_DEPOT" "$GUACD_EMPREINTE" "$ARCH" > "$A_/appliance.json"
# lisibles par les comptes de service, écrits par root seul ; guacd garde les droits de son image
find "$A_" -path "$A_/guacd" -prune -o -exec chmod u+rwX,go+rX,go-w {} +
# unités propres à klab et complément à celle de l'administration ; les unités communes sont fabriquées dans l'image (configurer-systeme.sh)
for u in "$P"/systemd/*.service; do install -m 0644 "$u" "$R/etc/systemd/system/$(basename "$u")"; done
install -D -m 0644 "$P/systemd/klab.service.d/connexion.conf" "$R/etc/systemd/system/klab.service.d/connexion.conf"
install -d "$R/etc/systemd/system/nginx.service.d"
install -m 0644 "$P/conf/nginx-durci.conf" "$R/etc/systemd/system/nginx.service.d/klab.conf"
install -m 0755 "$P/klab-ctl" "$R/usr/sbin/klab-ctl"
install -m 0644 "$P/nftables.conf" "$R/etc/nftables.conf"
sed "s/@VERSION@/$V/" "$P/socle/app.conf" > "$W/app.conf"
install -m 0644 "$W/app.conf" "$R/usr/lib/socle-immuable/app.conf"
install -m 0755 "$P/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh "$V"
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
H="$C/haut"
# aucun interpréteur exécutable par les services sous /usr/lib (ExecPaths) : ni dans le socle, sauf klibc que les unités
# excluent (NoExecPaths), ni dans l'image de l'appli, ni dans la racine de guacd
SHELLS="$(find "$R/usr/lib" -path "$R/usr/lib/klibc" -prune -o -type f -perm -u=x \( -name sh -o -name bash -o -name dash -o -name ash -o -name busybox -o -name 'python3*' -o -name perl -o -name node \) -print 2>/dev/null | head -5)"
[ -z "$SHELLS" ] || { echo "interpréteur exécutable sous /usr/lib : $SHELLS" >&2; exit 1; }
WWW="$(chroot "$R" id -u www-data)"; [ "$WWW" = 33 ] || { echo "www-data : uid $WWW (33 attendu par nftables)" >&2; exit 1; }
for u in "$R"/etc/systemd/system/klab*.service; do
  chroot "$R" systemd-analyze verify --man=no "${u#$R}" 2>&1 || true
done | grep -v -E '^$|klab-guacd.service: Command /opt/guacamole/sbin/guacd is not executable' > "$W/unites-verif.log" || true
chroot "$R" systemd-analyze verify --man=no nginx.service 2>&1 | grep -E 'nginx' >> "$W/unites-verif.log" || true
! grep -qiE "is not executable|unknown key|invalid|bad|failed to parse|ignoring" "$W/unites-verif.log" \
  || { cat "$W/unites-verif.log" >&2; echo "unités systemd invalides" >&2; exit 1; }
ILLISIBLES="$(find "$R/usr/lib/klab" "$R/usr/lib/klab-socle" "$R/etc/systemd/system" -path "$R/usr/lib/klab/guacd" -prune -o \( -type f -o -type d \) \( ! -perm -o=r -o -perm -o=w \) -print | head -5)"
[ -z "$ILLISIBLES" ] || { echo "fichiers illisibles par les services ou modifiables par tous : $ILLISIBLES" >&2; exit 1; }
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +(unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|linux-headers|dkms|build-essential|golang|python3-pip|python3-dev|clang|llvm|tcc|rustc|cargo|npm|postgresql-server-dev-[0-9]+)(-[0-9.]+)?( |$)|^ii +(gcc|g\+\+|cpp|binutils|clang|llvm)(-[0-9.]+)?-[a-z0-9_]+-linux-gnu( |$)' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/libexec/gcc /usr/bin/gcc /usr/bin/cc /usr/bin/as /usr/bin/ld /usr/bin/go /usr/include/stdio.h \
         /usr/bin/npm /usr/lib/klab/guacd/sbin/apk; do
  [ ! -e "$R$f" ] || { echo "fichier interdit dans l'image : $f" >&2; exit 1; }
done
INTERDITS="$(find "$R/usr/bin" "$R/usr/local/bin" "$R/usr/lib/klab/guacd/usr/bin" -maxdepth 1 \( -name '*-linux-gnu-gcc*' \
  -o -name '*-linux-gnu-ld*' -o -name '*-linux-gnu-as' -o -name 'clang*' -o -name 'tcc' -o -name 'rustc' -o -name 'c99' \
  -o -name 'c89' -o -name 'gcc' -o -name 'cc' \) 2>/dev/null)"
[ -z "$INTERDITS" ] || { echo "compilateur dans l'image : $INTERDITS" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/klab-ctl /usr/sbin/nginx /usr/bin/node \
         /usr/lib/postgresql/17/bin/postgres /usr/lib/postgresql/17/bin/initdb \
         /usr/lib/postgresql/17/bin/pg_dump /usr/lib/postgresql/17/bin/pg_restore /usr/lib/postgresql/17/bin/psql \
         /usr/lib/klab-socle/klab_socle/__init__.py /usr/lib/klab/app/_vendor/ksocle/appliance/moteur.py /usr/lib/socle-immuable/socle.py /usr/sbin/rsyslogd \
         /usr/bin/gpg /usr/sbin/nft /usr/bin/vmware-rpctool /usr/lib/klab/VERSION /usr/lib/klab/app/admin_main.py \
         /usr/lib/klab/app/static_admin/index.html /usr/lib/klab/app/_vendor/ksocle/kbak.py \
         /usr/lib/klab/app/_vendor/KSOCLE /usr/lib/klab/sbom.cdx.json /usr/share/klab/vex.cdx.json \
         /usr/lib/klab/migrations/001_init.sql /usr/lib/klab/migrations/002_certificat_rebond.sql /usr/lib/klab/labs.yaml \
         /usr/lib/klab/guac-tunnel/node_modules/guacamole-lite/package.json \
         /usr/lib/klab/guacd/opt/guacamole/sbin/guacd /usr/lib/klab/conf/pg_hba.conf; do
  [ -e "$R$f" ] || { echo "image : $f absent" >&2; exit 1; }
done
[ "$(cat "$R/usr/lib/klab/VERSION")" = "$V" ] || { echo "VERSION différente de $V" >&2; exit 1; }
[ "$(chroot "$R" id -u klab):$(chroot "$R" id -g klab)" = "966:966" ] || { echo "klab : uid/gid différents de 966" >&2; exit 1; }
for c in klab-portail:962 postgres:963 klab-guacd:964 klab-tunnel:965; do
  [ "$(chroot "$R" id -u "${c%%:*}"):$(chroot "$R" id -g "${c%%:*}")" = "${c#*:}:${c#*:}" ] \
    || { echo "${c%%:*} : uid/gid différents de ${c#*:}" >&2; exit 1; }
done
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
for c in "postgres:klab-portail postgres" "klab-portail:klab-portail" "klab:klab"; do
  [ "$(chroot "$R" id -Gn "${c%%:*}" | tr ' ' '\n' | sort | tr '\n' ' ')" = "${c#*:} " ] || { echo "groupes de ${c%%:*} inattendus" >&2; exit 1; }
done
for c in klab klab-portail postgres klab-guacd klab-tunnel; do
  [ "$(chroot "$R" passwd -S "$c" | cut -d' ' -f2)" = L ] || { echo "compte $c non verrouillé" >&2; exit 1; }
done
# aucune version signée de la configuration dans l'image : la première est écrite au premier démarrage
[ -z "$(find "$R/usr/lib/socle-immuable" "$R/etc" -name 'config-*.json' 2>/dev/null)" ] || { echo "configuration signée dans l'image" >&2; exit 1; }
# durcissement des unités : valeurs exactes exigées
for u in klab klab-portail klab-worker klab-tunnel klab-guacd klab-postgres; do
  U="$R/etc/systemd/system/$u.service"
  case "$u" in klab-guacd|klab-postgres) NE='NoExecPaths=/' ;; *) NE='NoExecPaths=/ -/usr/lib/klibc' ;; esac
  for l in "$NE" 'NoNewPrivileges=yes' 'ProtectSystem=strict' 'CapabilityBoundingSet=' 'PrivateTmp=yes' \
           'RestrictSUIDSGID=yes' 'SystemCallFilter=@system-service'; do
    grep -qxF "$l" "$U" || { echo "$u.service : ligne attendue absente : $l" >&2; exit 1; }
  done
  ! grep -qE '^AmbientCapabilities=.+' "$U" || { echo "$u.service : capacité ambiante" >&2; exit 1; }
  ! grep -qE '^User=(root|)$' "$U" || { echo "$u.service : root" >&2; exit 1; }
done
for u in klab klab-portail klab-worker; do
  grep -qxF 'MemoryDenyWriteExecute=yes' "$R/etc/systemd/system/$u.service" || { echo "$u.service : mémoire inscriptible exécutable" >&2; exit 1; }
done
grep -qxF 'User=klab' "$R/etc/systemd/system/klab.service" \
  && grep -qxF 'User=klab-portail' "$R/etc/systemd/system/klab-portail.service" && grep -qxF 'User=klab-portail' "$R/etc/systemd/system/klab-worker.service" \
  && grep -qxF 'User=klab-tunnel' "$R/etc/systemd/system/klab-tunnel.service" \
  && grep -qxF 'User=klab-guacd' "$R/etc/systemd/system/klab-guacd.service" \
  && grep -qxF 'User=postgres' "$R/etc/systemd/system/klab-postgres.service" \
  && grep -qxF 'RootDirectory=/usr/lib/klab/guacd' "$R/etc/systemd/system/klab-guacd.service" \
  && grep -qxF 'IPAddressDeny=any' "$R/etc/systemd/system/klab-postgres.service" \
  || { echo "unités : comptes ou isolement inattendus" >&2; exit 1; }
grep -qxF "listen_addresses = ''" "$R/usr/lib/klab/conf/postgresql.conf" || { echo "PostgreSQL : écoute réseau" >&2; exit 1; }
[ "$(grep -cvE '^(#|$)' "$R/usr/lib/klab/conf/pg_hba.conf")" = 2 ] && ! grep -qE '^(host|hostssl|hostnossl)' "$R/usr/lib/klab/conf/pg_hba.conf" \
  || { echo "pg_hba.conf : deux lignes « local … peer » attendues" >&2; exit 1; }
for l in 'kernel.yama.ptrace_scope = 1' 'vm.memfd_noexec = 2'; do
  grep -qxF "$l" "$R/etc/sysctl.d/60-klab.conf" || { echo "sysctl : $l absent" >&2; exit 1; }
done
# seule l'instance de l'appliance : ni cluster Debian, ni générateur d'unités, ni perl complet
for f in /etc/postgresql /var/lib/postgresql /usr/lib/systemd/system/postgresql.service \
         /usr/lib/systemd/system-generators/postgresql-generator /usr/bin/pg_ctlcluster; do
  [ ! -e "$R$f" ] || { echo "gestion de clusters PostgreSQL de Debian dans l'image : $f" >&2; exit 1; }
done
# aucun exécutable setuid ni socket activé ajoutés au socle ; aucun module noyau
SUID="$(find "$H" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
SOCK="$(ls "$H/etc/systemd/system/sockets.target.wants" 2>/dev/null || true)"
[ -z "$SOCK" ] || { echo "socket activé par l'appli : $SOCK" >&2; exit 1; }
[ -z "$(find "$H" -name '*.ko*' -print -quit)" ] || { echo "module noyau dans l'image de l'appli" >&2; exit 1; }
chroot "$R" systemctl is-enabled klab.service klab-portail.service klab-worker.service klab-tunnel.service \
  klab-guacd.service klab-postgres.service klab-pg-init.service klab-premier.service \
  klab-socle.service klab-socle-config.service klab-coupure.path klab-coupure.timer nginx.service socle-sain.service socle-integrite.timer \
  nftables.service >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer ssh.service; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
# nginx -t bloquant, avec un certificat jetable à l'emplacement attendu (retiré ensuite : le vrai est créé au
# premier démarrage sur le disque de données)
install -d -m 0700 "$R/var/lib/klab/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=controle \
  -keyout "$R/var/lib/klab/tls/key.pem" -out "$R/var/lib/klab/tls/cert.pem" 2>/dev/null
chroot "$R" /usr/sbin/nginx -t -q -c /usr/lib/klab/conf/nginx.conf || { echo "nginx -t en échec" >&2; exit 1; }
rm -rf "$R/var/lib/klab/tls"
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }
# services réellement démarrés dans la racine : base, API, administration, worker, tunnel, guacd (controle-image.sh). Mémoire
# partagée de PostgreSQL : /dev de la racine rendu privé d'abord, sinon ce montage apparaîtrait aussi sur la machine hôte
mount --make-private "$R/dev"
install -d "$R/dev/shm"; mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$R/dev/shm"
install -m 0755 "$P/controle-image.sh" "$R/tmp/controle-image.sh"
chroot "$R" sh /tmp/controle-image.sh > "$W/controle-image.log" 2>&1 || { tail -40 "$W/controle-image.log" >&2; echo "contrôle de l'image en échec" >&2; exit 1; }
cat "$W/controle-image.log"
rm -f "$R/tmp/controle-image.sh"
umount "$R/dev/shm"
# versions corrigées réellement chargées par les services (site-packages de l'image avant les paquets Debian)
chroot "$R" env -i PYTHONPATH=/usr/lib/klab:/usr/lib/klab/site-packages python3 -P -s -c '
import cryptography, fastapi, starlette, asyncpg, jwt, smbprotocol, spnego, qrcode, ldap3, paramiko
assert cryptography.__version__ == "51.0.1", cryptography.__version__
sys_path = __import__("sys").path
sys_path.insert(0, "/usr/lib/klab/app/_vendor")
import ksocle
assert ksocle.integrite()["ok"], ksocle.integrite()
print("modules :", {"cryptography": cryptography.__version__, "fastapi": fastapi.__version__, "starlette": starlette.__version__, "asyncpg": asyncpg.__version__, "jwt": jwt.__version__})'
dpkg --compare-versions "$(chroot "$R" dpkg-query -W -f '${Version}' python3-starlette)" ge '0.46.1-3+deb13u3' \
  || { echo "python3-starlette : correctifs de sécurité Debian (deb13u3) attendus" >&2; exit 1; }
chroot "$R" /usr/sbin/klab-ctl version | grep -qxF "$V" || { echo "image : klab-ctl ne rend pas la version $V" >&2; exit 1; }
chroot "$R" env -i PYTHONPATH=/usr/lib/klab-socle:/usr/lib/klab/app/_vendor python3 -B -P -s \
  -c 'import klab_socle; from ksocle.appliance import moteur; import klab_socle.configuration, klab_socle.portail, klab_socle.sauvegarde, yaml; print("klab_socle : ok")'
find "$H/usr/lib" -name __pycache__ -prune -exec rm -rf {} +

echo "== image, empreinte, manifeste"
# aucun module noyau : l'image accepte les socles suivants de la même série x.y, tant que leur niveau de compatibilité
# (SYSEXT_LEVEL) et les fichiers repris ne changent pas. Un nouveau socle se publie donc sans reconstruire klab : la
# paire est essayée au banc, puis ajoutée à la liste signée.
SVER="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1)"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app klab --socle-max "${SVER%.*}.999" --label KLAB --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/klab_$V.manifeste" "$OUT/klab_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
