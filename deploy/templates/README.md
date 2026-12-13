# One-click templates

Ready-made app definitions for self-hosting platforms. Each one runs one
Flashscribe server (single node) with its data on a persistent volume. The S3
API and the web console share port 9000; the console is at
`/flashscribe/console/`.

They take effect only once they are submitted to each platform's catalog:

| Platform | File | Where it goes upstream | Status |
|---|---|---|---|
| Coolify | `coolify/flashscribe.yaml` | `templates/compose/` in coollabsio/coolify, plus `public/svgs/flashscribe.svg` | Ready to submit |
| CapRover | `caprover/flashscribe.yml` | `public/v4/apps/` in caprover/one-click-apps, plus a logo in `public/v4/logos/` | Ready to submit |
| Unraid | `unraid/flashscribe.xml` | A template repository registered with Community Applications | Can be added by URL now (`TemplateURL` points here) |
| CasaOS | `casaos/docker-compose.yml` | `Apps/Flashscribe/` in IceWhaleTech/CasaOS-AppStore, plus icon and screenshots | Ready to submit |
| Dokploy | `dokploy/docker-compose.yml`, `dokploy/template.toml` | `blueprints/flashscribe/` in Dokploy/templates, plus an entry in `meta.json` and a logo | Ready to submit |
| TrueNAS SCALE | `truenas/` (`app.yaml`, `questions.yaml`, `ix_values.yaml`, `templates/docker-compose.yaml`) | `ix-dev/community/flashscribe/` in truenas/apps | Ready to submit; the catalog's CI renders it with its own library |
| Proxmox VE | `proxmox/ct/flashscribe.sh`, `proxmox/install/flashscribe-install.sh`, `proxmox/json/flashscribe.json` | `ct/`, `install/` and `frontend/public/json/` in community-scripts/ProxmoxVE | Ready to submit once a stable release exists |

The TrueNAS app runs the image as the `apps` user (568) with a dataset it
owns, as TrueNAS apps do. The Proxmox scripts create a Debian 12 LXC and
install the release's `.deb` (checksum-verified), so the server runs under
systemd with the package's random root password in
`/etc/flashscribe/flashscribe.env`. They look up GitHub's "latest release",
which skips pre-releases, so they work from the first stable tag on.

What has been checked: each file parses (YAML, XML, TOML, JSON, shell); the
TrueNAS template was rendered against a stand-in for the catalog's library;
the server was run as uid 568 on a directory that user owns; and the command,
variables, health check and console path they rely on were run against the
server binary. None has been installed through its platform yet. Each
upstream catalog runs its own checks on submission.

Every template uses `ghcr.io/flashscribe/flashscribe`, like the rest of the
repository; if the image moves, change it here too.
