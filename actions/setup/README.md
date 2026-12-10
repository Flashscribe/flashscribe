# setup-flashscribe

A GitHub Action that starts a [Flashscribe](../../README.md) S3 server inside your job, with buckets
ready, for tests that need S3. It installs a release, starts the server on `127.0.0.1`, waits until it
is ready, and creates the buckets you list. Linux and macOS runners.

```yaml
steps:
  - uses: actions/checkout@v4
  - id: s3
    uses: flashscribe/flashscribe/actions/setup@master   # pin a tag once releases exist
    with:
      buckets: uploads, logs
      export-aws-env: true        # the AWS CLI and SDKs in later steps use this server
  - run: aws s3 cp README.md s3://uploads/
  - run: npm test
    env:
      S3_ENDPOINT: ${{ steps.s3.outputs.endpoint }}
      S3_ACCESS_KEY: ${{ steps.s3.outputs.access-key }}
      S3_SECRET_KEY: ${{ steps.s3.outputs.secret-key }}
```

The server keeps running until the job ends. `fsc` (the command-line client) is on `PATH`, with the
alias `flashscribe` set up: `fsc ls flashscribe/uploads`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `version` | `latest` | Release tag to install, e.g. `v0.1.0` |
| `access-key` | `flashscribe` | Root access key |
| `secret-key` | `flashscribe-secret` | Root secret key (at least 8 characters) |
| `port` | `9000` | Port to serve S3 on |
| `buckets` | | Buckets to create, separated by spaces, commas or new lines |
| `versioned-buckets` | | Buckets to create with versioning on |
| `drives` | `1` | Number of drives. 4 or more gives erasure coding, as in production |
| `data-dir` | runner temp | Where the drives go |
| `server-args` | | Extra arguments for `flashscribe server` |
| `export-aws-env` | `false` | Set `AWS_ENDPOINT_URL`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_REGION` for later steps. Off by default because it replaces AWS credentials the job may already have |
| `binary-dir` | | Use `flashscribe` and `fsc` from this directory instead of downloading (e.g. your own build) |

## Outputs

`endpoint` (`http://127.0.0.1:9000`), `access-key`, `secret-key`, `alias` (`flashscribe`), `log` (the
server's log file, worth uploading when a test fails), `version`.

```yaml
  - if: failure()
    uses: actions/upload-artifact@v4
    with: { name: flashscribe-log, path: "${{ steps.s3.outputs.log }}" }
```

## Notes

- The download is checked against the release's SHA-256 file (the same installer as
  `scripts/install.sh`). Releases are also signed with cosign; see "Verifying a release" in the main README.
- Windows runners and jobs that already run in a container can use the image as a
  [service container](https://docs.github.com/en/actions/using-containerized-services/about-service-containers)
  instead: `ghcr.io/flashscribe/flashscribe` with `FLASHSCRIBE_ROOT_USER` and `FLASHSCRIBE_ROOT_PASSWORD`.
- This action is tested in this repository's CI (`setup-action` job in `.github/workflows/ci.yml`).
