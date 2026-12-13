# Nextcloud on Flashscribe (primary storage)

**Tested in CI** (`tests/integrations/nextcloud.sh`): Nextcloud 30 installs
itself with Flashscribe as primary storage, then a file uploaded over WebDAV
is stored as one object, read back byte for byte, and its object deleted
when the file is deleted and the trash emptied.

With the official image, primary storage is set by environment variables on
first start:

```yaml
services:
  nextcloud:
    image: nextcloud:30-apache
    environment:
      OBJECTSTORE_S3_BUCKET: nextcloud
      OBJECTSTORE_S3_HOST: storage.example.com
      OBJECTSTORE_S3_PORT: "9000"
      OBJECTSTORE_S3_KEY: nextcloud
      OBJECTSTORE_S3_SECRET: a-long-secret
      OBJECTSTORE_S3_SSL: "true"
      OBJECTSTORE_S3_USEPATH_STYLE: "true"
      OBJECTSTORE_S3_REGION: us-east-1
      OBJECTSTORE_S3_AUTOCREATE: "false"   # create the bucket with fsc mb first
```

On an existing installation the same settings go in `config.php` under
`objectstore` (class `\OC\Files\ObjectStore\S3`, with `hostname`, `port`,
`use_ssl`, `use_path_style`). Moving an existing installation's files from
local disk to primary object storage is not something Nextcloud does by
itself; plan primary storage before the first upload. External storage
(the "External storage support" app, type Amazon S3) works too, with the
same endpoint settings.

Nextcloud names objects `urn:oid:<file id>`, so the bucket is not readable
as a directory tree; back it up with Nextcloud's database.
