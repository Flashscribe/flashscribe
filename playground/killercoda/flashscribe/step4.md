# Migrate from MinIO

Start a MinIO server and put a few versions of an object in it:

`docker run -d --name minio -p 9100:9000 -e MINIO_ROOT_USER=minio -e MINIO_ROOT_PASSWORD=minio-secret minio/minio server /data`{{exec}}

`until fsc alias set old http://localhost:9100 minio minio-secret >/dev/null 2>&1; do sleep 1; done; fsc mb --with-versioning old/archive && for i in 1 2 3; do echo "v$i" | fsc pipe old/archive/report.txt; done; fsc ls --versions old/archive`{{exec}}

See what a migration would copy, then run it:

`fsc migrate --dry-run old local`{{exec}}

`fsc migrate old local`{{exec}}

`fsc ls --versions local/archive`{{exec}}

The three versions arrived with their order, and the copy was
checksum-verified. `fsc migrate` resumes where it stopped if interrupted.
