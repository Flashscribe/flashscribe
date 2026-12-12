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

Still to write: TrueNAS (apps catalog, `ix-dev/community/`) and the Proxmox VE
community scripts (an LXC install script rather than a container).

What has been checked: each file parses (YAML, XML, TOML), and the command,
variables, health check and console path they rely on were run against the
server binary. None has been installed through its platform yet. Each
upstream catalog runs its own checks on submission.

Every template uses `ghcr.io/flashscribe/flashscribe`, like the rest of the
repository; if the image moves, change it here too.
