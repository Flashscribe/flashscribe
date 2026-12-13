#!/usr/bin/env bash
source <(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/misc/build.func)
# Copyright (c) 2021-2026 community-scripts ORG
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/flashscribe/flashscribe

APP="Flashscribe"
var_tags="${var_tags:-object-storage;s3}"
var_cpu="${var_cpu:-2}"
var_ram="${var_ram:-2048}"
var_disk="${var_disk:-10}"
var_os="${var_os:-debian}"
var_version="${var_version:-12}"
var_unprivileged="${var_unprivileged:-1}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources
  if ! dpkg -s flashscribe >/dev/null 2>&1; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi
  RELEASE=$(curl -fsSL https://api.github.com/repos/flashscribe/flashscribe/releases/latest | grep '"tag_name"' | cut -d'"' -f4)
  if [[ "${RELEASE}" != "$(cat /opt/${APP}_version.txt 2>/dev/null)" ]]; then
    msg_info "Updating ${APP} to ${RELEASE}"
    ARCH=$(dpkg --print-architecture)
    DEB="flashscribe-linux-${ARCH}.deb"
    BASE="https://github.com/flashscribe/flashscribe/releases/download/${RELEASE}"
    curl -fsSL "${BASE}/${DEB}" -o "/tmp/${DEB}"
    curl -fsSL "${BASE}/${DEB}.sha256" -o "/tmp/${DEB}.sha256"
    (cd /tmp && sha256sum -c "${DEB}.sha256")
    $STD apt-get install -y "/tmp/${DEB}"
    rm -f "/tmp/${DEB}" "/tmp/${DEB}.sha256"
    systemctl restart flashscribe
    echo "${RELEASE}" >/opt/${APP}_version.txt
    msg_ok "Updated ${APP} to ${RELEASE}"
  else
    msg_ok "No update required. ${APP} is already at ${RELEASE}"
  fi
  exit
}

start
build_container
description

msg_ok "Completed Successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW} S3 API and console (credentials in /etc/flashscribe/flashscribe.env):${CL}"
echo -e "${TAB}${GATEWAY}${BGN}http://${IP}:9000/flashscribe/console/${CL}"
