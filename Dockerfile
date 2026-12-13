# Flashscribe server image.
#
#   docker build -t flashscribe .
#   docker run -p 9000:9000 -p 9001:9001 -v data:/data \
#     -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=change-me-please \
#     flashscribe server /data --console-address :9001
#
# Console: http://localhost:9001/ with --console-address :9001 (as MinIO
# compose files run it), and always http://localhost:9000/flashscribe/console/.
# Several drives: mount each and set FLASHSCRIBE_VOLUMES="/data{1...4}".
# MINIO_* variables and MinIO's server flags are accepted too, so a MinIO
# compose file works with only its image line changed (with an mc init
# container: docs/minio-compose.md).

FROM rust:1.97-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p fs-server -p fs-cli -p fs-operator \
 && strip target/release/flashscribe target/release/fsc target/release/flashscribe-operator

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 1000 --home-dir /data flashscribe \
 && mkdir -p /data && chown flashscribe /data
COPY --from=build /src/target/release/flashscribe /src/target/release/fsc /src/target/release/flashscribe-operator /usr/local/bin/
# `minio` and `mc` as aliases, for compose files that run them by name from a
# shell (`sh -c 'mkdir -p /data/x && minio server /data'`) or in a health
# check (`mc ready local`). `minio server ...` is `flashscribe server ...`;
# `mc` is `fsc`, whose commands carry mc's names.
RUN printf '#!/bin/sh\nexec flashscribe "$@"\n' > /usr/local/bin/minio \
 && printf '#!/bin/sh\nexec fsc "$@"\n' > /usr/local/bin/mc \
 && chmod 755 /usr/local/bin/minio /usr/local/bin/mc
# Starts as root, as MinIO's image does, and the server then runs as
# flashscribe (uid 1000): an empty data directory, such as one Docker creates
# for a bind mount like ./data:/data, is handed to that user first. A data
# directory holding someone else's files keeps the server root
# (FLASHSCRIBE_RUN_AS, crates/fs-server/src/privs.rs).
# The defaults are under the MINIO_* names, which FLASHSCRIBE_* overrides:
# a compose file's own MINIO_ADDRESS or MINIO_VOLUMES then replaces them, as
# it would in MinIO's image.
ENV MINIO_ADDRESS=:9000 \
    MINIO_VOLUMES=/data \
    FLASHSCRIBE_RUN_AS=flashscribe
VOLUME ["/data"]
EXPOSE 9000 9001
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
  CMD curl -fsS http://127.0.0.1:9000/health/live || exit 1
# The MCP registry checks that the image names its server.json entry.
LABEL io.modelcontextprotocol.server.name="io.github.flashscribe/flashscribe"
ENTRYPOINT ["flashscribe"]
CMD ["server"]
