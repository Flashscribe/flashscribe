#!/usr/bin/env python3
"""Swap MinIO for Flashscribe in a docker compose file.

    scripts/minio-compose-swap.py docker-compose.yml            # print the result
    scripts/minio-compose-swap.py -i docker-compose.yml         # rewrite in place
    scripts/minio-compose-swap.py --image flashscribe:dev -i docker-compose.yml

What changes (docs/minio-compose.md):

* `image: minio/minio[:tag]` (also `docker.io/` and `quay.io/` forms, the
  Chainguard build `cgr.dev/chainguard/minio` and Milvus's `milvusdb/minio`)
  becomes the Flashscribe image. `command: server /data --console-address ":9001"`
  stays as it is: the server takes MinIO's flags.
* `image: minio/mc[:tag]` (or `cgr.dev/chainguard/minio-client`) becomes the
  Flashscribe image too, which has `fsc` (and `mc` and `minio` as aliases).
  A service that relied on mc's image entrypoint gets `entrypoint: ["fsc"]`,
  and one with no health check of its own gets `healthcheck: {disable: true}`:
  mc's image has none, and the Flashscribe image's checks a server that a
  client container does not run.
* `mc` (and `/usr/bin/mc`) as a command word in `entrypoint:`, `command:`
  and `healthcheck:` values becomes `fsc`, whose command names are mc's.
  Elsewhere (a service named `mc`, `depends_on`, comments) it stays.

Everything else is left alone. Review the diff (printed on stderr with -i).
"""
import argparse
import difflib
import re
import sys

DEFAULT_IMAGE = "ghcr.io/flashscribe/flashscribe:latest"

# A tag, a digest, or both.
_REF = r"(?::[\w.\-]+)?(?:@sha256:[0-9a-f]{64})?"
SERVER_IMAGE = re.compile(
    r"^(\s*(?:-\s+)?image:\s*)[\"']?"
    r"(?:(?:docker\.io/|quay\.io/)?minio/minio|cgr\.dev/chainguard/minio|(?:docker\.io/)?milvusdb/minio)"
    + _REF + r"[\"']?\s*$")
MC_IMAGE = re.compile(
    r"^(\s*(?:-\s+)?image:\s*)[\"']?"
    r"(?:(?:docker\.io/|quay\.io/)?minio/mc|cgr\.dev/chainguard/minio-client)"
    + _REF + r"[\"']?\s*$")
# `mc` as a command word: at the start of a shell word, before a space or the
# end of a quoted word; not inside paths, names or longer words.
MC_WORD = re.compile(r"(?<![\w.\-/$])(?:/usr/bin/|/usr/local/bin/|/bin/)?mc(?=[\s\"'\],;)]|$)")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def service_has(lines, image_at, key):
    """Whether the service whose `image:` line is at `image_at` sets `key`."""
    ind = indent_of(lines[image_at])
    start = image_at
    while start > 0 and (not lines[start - 1].strip() or indent_of(lines[start - 1]) >= ind):
        start -= 1
    end = image_at + 1
    while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) >= ind):
        end += 1
    return any(re.match(rf"\s*{key}\s*:", lines[i]) for i in range(start, end)
               if indent_of(lines[i]) == ind)


KEY = re.compile(r"^\s*(?:-\s+)?([A-Za-z_][\w.\-]*)\s*:(?:\s|$)")
# Values in which `mc` is a program being run.
RUNS = {"entrypoint", "command", "healthcheck", "test"}


def swap(text, image):
    lines = text.splitlines(keepends=True)
    out = []
    stack = []  # (indent, key) of the keys enclosing the current line
    for i, line in enumerate(lines):
        if line.strip() and not line.lstrip().startswith("#"):
            ind = indent_of(line)
            while stack and stack[-1][0] >= ind:
                stack.pop()
            m = KEY.match(line)
            if m:
                stack.append((ind, m.group(1)))
        runs = any(k in RUNS for _, k in stack)
        m = SERVER_IMAGE.match(line.rstrip("\n"))
        if m:
            out.append(f"{m.group(1)}{image}\n")
            continue
        m = MC_IMAGE.match(line.rstrip("\n"))
        if m:
            out.append(f"{m.group(1)}{image}\n")
            if not service_has(lines, i, "entrypoint"):
                # mc's image runs `mc`; this image runs the server.
                out.append(" " * indent_of(line) + 'entrypoint: ["fsc"]\n')
            if not service_has(lines, i, "healthcheck"):
                # mc's image has no health check; this image's checks the
                # server, which a client container does not run.
                out.append(" " * indent_of(line) + "healthcheck: {disable: true}\n")
            continue
        if line.lstrip().startswith("#") or not runs:
            out.append(line)
            continue
        out.append(MC_WORD.sub("fsc", line))
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("-i", "--in-place", action="store_true", help="rewrite the file; the diff goes to stderr")
    ap.add_argument("--image", default=DEFAULT_IMAGE, help=f"image to use (default {DEFAULT_IMAGE})")
    args = ap.parse_args()
    text = open(args.file).read()
    new = swap(text, args.image)
    if not args.in_place:
        sys.stdout.write(new)
        return 0
    sys.stderr.writelines(difflib.unified_diff(text.splitlines(keepends=True), new.splitlines(keepends=True),
                                               args.file, args.file))
    open(args.file, "w").write(new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
