# Buckets, objects and versions

`fsc` uses mc's command names.

`fsc mb local/photos`{{exec}}

`echo "hello" > hello.txt && fsc cp hello.txt local/photos/`{{exec}}

`fsc ls local/photos`{{exec}}

Turn versioning on, overwrite the object and list every version:

`fsc version enable local/photos`{{exec}}

`echo "hello again" > hello.txt && fsc cp hello.txt local/photos/ && fsc ls --versions local/photos`{{exec}}

The console shows the same bucket and its versions.
