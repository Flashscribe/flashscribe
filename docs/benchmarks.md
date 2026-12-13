# Benchmarks

Every number Flashscribe publishes comes from a script in this repository
that anyone can run on their own machine. Numbers that cannot be reproduced
are not published.

## `make bench`

```bash
make bench                                   # 20 s per run, 16 workers, 4 drive directories
BENCH_DIR=/mnt/nvme BENCH_SECS=60 make bench # measure a particular disk, longer runs
```

`scripts/bench/run.sh` builds this checkout (or uses `FS_BIN_DIR`), starts
one server on `BENCH_DRIVES` drive directories, and runs `fsc bench` at 4 KiB,
64 KiB, 1 MiB and 16 MiB. `fsc bench` is a warp-style mixed load: 60% GET
(every body verified), 15% STAT, 20% PUT, 5% DELETE. The report
(`bench-results/<time>/report.md`) puts the machine (CPU, memory,
filesystem, kernel), the Flashscribe version and commit and every setting
next to the numbers, and the raw JSON beside it.

## Comparing with other servers

The same client and settings run against any S3 server:

```bash
BENCH_TARGETS="minio=http://KEY:SECRET@127.0.0.1:9100 garage=http://KEY:SECRET@127.0.0.1:3900" make bench
```

Run each server the way its own documentation recommends for production on
that machine. Maintainers of other servers are welcome to send tuning (a
setting, a different layout) as a pull request to the scripts here: a
comparison is only worth publishing when every server is configured as its
authors would configure it.

## Other scripts

| Script | Measures |
|---|---|
| `tests/perf/compare.sh` | warp's own benchmarks against MinIO's last community release and Flashscribe, one at a time on the same machine (needs `warp`) |
| `scripts/bench/warp-vs-minio.sh` | warp against Flashscribe and MinIO side by side, runs alternating between the servers, with a CPU profile of the measured window |
| `scripts/bench/cluster.sh` | a 4-node cluster on one machine: the cross-node data path |
| `scripts/bench/metadata-memory.sh` | node memory against metadata size on a 3-node cluster |
| `scripts/bench/io-uring.sh` | whether an io_uring backend could help: fio against Flashscribe's I/O patterns |
