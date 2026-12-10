# Replacing MinIO in a docker compose file

A compose file written for MinIO runs on Flashscribe with the image lines
changed and, where an init container uses `mc`, `mc` replaced by `fsc`.
Nothing else changes: the command line, the `MINIO_*` variables, the
ports, the volumes and the health checks stay as they are.

```bash
scripts/minio-compose-swap.py -i docker-compose.yml   # rewrites the file, prints the diff
docker compose up -d
```

This recipe is tested: `tests/compose/run.sh` applies the script to every
compose file in `tests/compose/cases/` and checks what the stack then does
(CI job `compose`). The cases named `public-*` are the MinIO parts of real
compose files, unchanged, from Langfuse, Milvus, the Spark + Iceberg
quickstart and Supabase; each has a `SOURCE` file with the repository,
commit, licence and what the project relies on.

## What changes

```diff
 services:
   minio:
-    image: minio/minio:latest
+    image: ghcr.io/flashscribe/flashscribe:latest
     command: server /data --console-address ":9001"
     ...
   createbuckets:
-    image: minio/mc
+    image: ghcr.io/flashscribe/flashscribe:latest
     depends_on:
       - minio
     entrypoint: >
       /bin/sh -c "
-      until (/usr/bin/mc config host add myminio http://minio:9000 minio minio123) do sleep 1; done;
-      /usr/bin/mc mb myminio/somebucketname;
-      /usr/bin/mc policy set public myminio/somebucketname;
+      until (fsc config host add myminio http://minio:9000 minio minio123) do sleep 1; done;
+      fsc mb myminio/somebucketname;
+      fsc policy set public myminio/somebucketname;
       "
```

* **The server image.** `minio/minio`, `quay.io/minio/minio` and
  `docker.io/minio/minio`, Chainguard's `cgr.dev/chainguard/minio` and
  Milvus's `milvusdb/minio`, any tag or digest, become the Flashscribe image.
* **The `mc` image.** `minio/mc` (and `cgr.dev/chainguard/minio-client`)
  becomes the Flashscribe image too: it has
  `fsc`, `/bin/sh` and `curl`. A service that ran mc's image without an
  `entrypoint:` (its `command:` being mc's arguments) gets
  `entrypoint: ["fsc"]`. One with no health check of its own gets
  `healthcheck: {disable: true}`: mc's image has none, and an `mc`
  container left running (`tail -f /dev/null`) would otherwise be marked
  unhealthy by the server check that the Flashscribe image carries.
* **`mc` becomes `fsc`**, also as `/usr/bin/mc`, in `entrypoint:`,
  `command:` and `healthcheck:` values, where it is a command word. A
  service named `mc`, `depends_on` entries and comments keep the name. Read
  the diff the script prints.

## Why nothing else has to change

| In the compose file | On Flashscribe |
|---|---|
| `server /data --console-address ":9001"` | The console is served on 9001 too (`/` leads to it), and stays at `/flashscribe/console/` on 9000. `--quiet`, `--json`, `--anonymous` are accepted; MinIO's other server flags are ignored with a warning |
| `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, `MINIO_VOLUMES`, `MINIO_ADDRESS`, ... | Read as they are. The image's own defaults sit under the `MINIO_*` names, so the compose file's values win |
| `minio server /data` as the command | Accepted: `flashscribe minio server` is `flashscribe server` |
| `./data:/data` (a bind mount Docker creates as root) | The image starts as root, as MinIO's does, hands an empty data directory to its user (uid 1000) and runs the server as that user. A data directory already holding files it does not own keeps the server root |
| Health check `curl -f http://localhost:9000/minio/health/live` (or `/ready`, `/cluster`) | Served |
| Health check `["CMD", "mc", "ready", "local"]` | `fsc ready local`: `local` is `http://localhost:9000`, as in mc |
| `until mc alias set ...; do sleep 1; done` | `fsc alias set` checks the server answers and the keys are valid, as mc does (`--api S3v4` skips the check, as in mc) |
| `MC_HOST_<alias>=http://KEY:SECRET@host:9000` | Read as an alias |
| `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY` (MinIO's older names, still in Milvus's file) | Read, after `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` |
| `entrypoint: sh` with `command: -c 'mkdir -p /data/mybucket && minio server /data'` (Langfuse) | The image has a `minio` command (and `mc`, both shims for `flashscribe` and `fsc`). At startup an **empty** top-level directory on a drive whose name is a valid bucket name becomes a bucket, as on MinIO; the directory is removed. A directory with files in it is left alone, with a note in the log |
| `MINIO_DOMAIN` with a network alias such as `warehouse.minio` | Virtual-host requests are served for that domain |

## The `mc` commands of init scripts

`fsc` has mc's command names (§3.4 of the architecture document: we do not
implement MinIO's admin protocol, so `mc admin` cannot talk to Flashscribe;
`fsc admin` can). These are what init containers run, and each works with
`mc` replaced by `fsc`; the parity suite runs a script of them with `mc`
against MinIO and with `fsc` against Flashscribe and compares the results
(`init_script` in `tests/parity/parity.py`):

| Command | Notes |
|---|---|
| `alias set ALIAS URL KEY SECRET [--api S3v4] [--path auto]` | Older form: `config host add` |
| `mb [-p \| --ignore-existing] [--with-versioning] [--with-lock] ALIAS/BUCKET...` | |
| `anonymous set none\|download\|upload\|public ALIAS/BUCKET[/PREFIX]`, `anonymous set-json FILE ALIAS/BUCKET` | Older form: `policy set ...`. For a prefix, listing is allowed for that prefix only, as with mc |
| `version enable ALIAS/BUCKET` | |
| `ilm rule add [--expire-days N] [--prefix P] ALIAS/BUCKET` | Older form: `ilm add --expiry-days N` |
| `admin user add ALIAS USER SECRET` | |
| `admin policy create ALIAS NAME FILE` | Older form: `admin policy add` |
| `admin policy attach ALIAS POLICY --user USER \| --group GROUP` | Older form: `admin policy set ALIAS POLICY user=USER` (attaches; it does not replace the user's other policies) |
| `admin group add ALIAS GROUP MEMBER...` | |
| `admin user svcacct add [--access-key K --secret-key S] ALIAS USER` | |
| `cp`, `mirror`, `rm -r --force`, `rb --force`, `ls`, `cat`, `quota set`, `event add` | |
| `ready ALIAS` | |

mc's global flags (`--quiet`, `--no-color`, `--config-dir`/`-C`,
`--insecure`, `--json`) are accepted. `--insecure` does not turn off
certificate checks: give the CA with `FSC_CA_FILE` or `alias set --ca FILE`.

## What a swap does not cover

* **`mc admin config set` and `mc admin service restart`.** Server settings
  that MinIO keeps in its configuration (notification targets, for
  instance) are environment variables here: `MINIO_NOTIFY_WEBHOOK_ENDPOINT_1`
  and the like in the server's `environment:` work as they do on MinIO.
  An init script that sets them with `mc admin config set` needs that
  change.
* **Default credentials.** With no root credentials set, Flashscribe uses
  `minioadmin:minioadmin`, as MinIO does (with a warning at startup), so a
  compose file whose clients rely on that default works unchanged.
* **Data written by MinIO.** Flashscribe does not read MinIO's on-disk
  format. A compose file that mounts an existing MinIO data directory
  needs a migration (`fsc migrate`), not a swap.
* **Other MinIO images.** `bitnami/minio` takes its own variables
  (`MINIO_DEFAULT_BUCKETS`, ...); the script leaves it alone.
