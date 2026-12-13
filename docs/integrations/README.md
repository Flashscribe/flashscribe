# Integration guides

How to point other software at Flashscribe. Where the guide says **tested in
CI**, a script in `tests/integrations/` runs that software against a
Flashscribe server on every change (CI job `integrations`), and the
configuration below is the one it uses.

| Software | What it stores | Guide | Tested in CI |
|---|---|---|---|
| Grafana Loki | log chunks and index | [loki.md](loki.md) | Yes: `tests/integrations/loki.sh` |
| Grafana Mimir, Tempo | metrics blocks, traces | [loki.md](loki.md#mimir-and-tempo) | No (same S3 settings as Loki) |
| Nextcloud | every file, as primary storage | [nextcloud.md](nextcloud.md) | Yes: `tests/integrations/nextcloud.sh` |
| Apache Iceberg with Trino | table data and metadata | [iceberg.md](iceberg.md) | Yes: `tests/integrations/trino-iceberg.sh` |
| Apache Iceberg with Spark | table data and metadata | [iceberg.md](iceberg.md#spark) | Yes: the Spark quickstart in `tests/compose/cases/` |
| Velero | Kubernetes backups and volume data | [velero.md](velero.md) | Yes: `tests/integrations/velero.sh` |
| restic, rclone | backups, sync | [backup.md](backup.md) | Yes: `tests/workloads/run.sh` |
| LangChain, LlamaIndex, Haystack | vectors (S3 Vectors API), agent tools (MCP) | [ai-frameworks.md](ai-frameworks.md) | Yes: `tests/ai-frameworks/run.sh` |
| GitLab | artifacts, LFS, uploads, packages, registry | [gitlab.md](gitlab.md) | No |
| Harbor | container images | [harbor.md](harbor.md) | No |

Most software that speaks S3 needs the same four things: the endpoint URL,
**path-style addressing** (or a wildcard DNS name for virtual-host style),
a region (any value; `us-east-1` is the usual one), and an access key with
a policy for its bucket. Give each application its own user or service
account:

```bash
fsc mb local/loki
fsc admin user add local loki 'a-long-secret'
fsc admin policy attach local readwrite --user loki
```
