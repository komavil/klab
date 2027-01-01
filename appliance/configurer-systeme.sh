#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli klab, exécutés dans la racine de construction (chroot, socle dessous) par build-appli.sh.
# Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, /etc/hosts, fuseau, NTP, réseau et syslog sont réécrits à chaque démarrage
# depuis la configuration signée (klab-socle-config, klab-premier). Comptes : sysusers.d/klab.conf (administration) et
# 00-klab.conf (portail, base, bureau distant).
set -e
V="$1"
chown -R root:root /usr/lib/klab /usr/lib/klab-socle /usr/sbin/klab-ctl /etc/nftables.conf /etc/systemd/system/klab* \
  /etc/systemd/system/nginx.service.d
chmod -R u=rwX,go=rX /usr/lib/klab-socle
chmod 755 /usr/sbin/klab-ctl
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/klab.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; propriétaires remis par klab-premier
mkdir -p /etc/klab /var/lib/klab /var/lib/klab-coupure
chmod 700 /etc/klab /var/lib/klab-coupure
chmod 755 /var/lib/klab
# unités communes (administration, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(klab-ctl unites /etc/systemd/system)"
systemctl enable $UNITES klab-portail.service klab-worker.service klab-tunnel.service klab-guacd.service \
  klab-postgres.service klab-pg-init.service nginx.service nftables.service
chown -R root:root /etc/systemd/system/klab*
chmod 644 /etc/systemd/system/klab*.service /etc/systemd/system/klab*.path /etc/systemd/system/klab*.timer
# configuration nginx de Debian (sites-enabled/default) inutilisée : nginx lit /usr/lib/klab/conf/nginx.conf
rm -f /etc/nginx/sites-enabled/default
# réseau : passe avant le DHCP par défaut du socle (90-socle-defaut), réécrit au démarrage (MAC de la première carte)
printf '[Match]\nName=en* eth*\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/10-klab.network
# bannière : le détail (adresse, empreinte, compte, code de premier accès, secours) est réécrit par klab-premier
printf '\nklab \\l\n' > /etc/issue
mkdir -p /etc/issue.d
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nPortail : https://\\4/\nAdministration : https://\\4:5480/\n\n' > /etc/issue.d/klab.issue
# un processus ne trace (ptrace) que ses descendants ; memfd_noexec = 2 : aucun programme exécuté depuis la mémoire
# (memfd_create + execveat contournerait NoExecPaths)
install -d -m 0755 /etc/sysctl.d
printf 'kernel.yama.ptrace_scope = 1\nvm.memfd_noexec = 2\n' > /etc/sysctl.d/60-klab.conf
chmod 644 /etc/sysctl.d/60-klab.conf
