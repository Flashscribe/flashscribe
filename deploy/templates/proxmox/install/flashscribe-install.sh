#!/usr/bin/env bash

# Copyright (c) 2021-2026 community-scripts ORG
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/flashscribe/flashscribe

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

msg_info "Installing Flashscribe"
RELEASE=$(curl -fsSL https://api.github.com/repos/flashscribe/flashscribe/releases/latest | grep '"tag_name"' | cut -d'"' -f4)
ARCH=$(dpkg --print-architecture)
DEB="flashscribe-linux-${ARCH}.deb"
BASE="https://github.com/flashscribe/flashscribe/releases/download/${RELEASE}"
curl -fsSL "${BASE}/${DEB}" -o "/tmp/${DEB}"
curl -fsSL "${BASE}/${DEB}.sha256" -o "/tmp/${DEB}.sha256"
(cd /tmp && sha256sum -c "${DEB}.sha256")
$STD apt-get install -y "/tmp/${DEB}"
rm -f "/tmp/${DEB}" "/tmp/${DEB}.sha256"
echo "${RELEASE}" >/opt/Flashscribe_version.txt
msg_ok "Installed Flashscribe ${RELEASE}"

msg_info "Starting Service"
systemctl enable -q --now flashscribe
msg_ok "Started Service"

motd_ssh
customize

msg_info "Cleaning up"
$STD apt-get -y autoremove
$STD apt-get -y autoclean
msg_ok "Cleaned"
