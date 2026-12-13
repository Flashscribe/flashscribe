# The server and the console

The server runs in a container, started with:

```
docker run -d -p 9000:9000 -p 9001:9001 -v fsdata:/data \
  -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=killercoda \
  ghcr.io/flashscribe/flashscribe server /data --console-address :9001
```

Check that it answers:

`fsc admin info local`{{exec}}

Open the [console]({{TRAFFIC_HOST1_9001}}) and sign in as `admin` /
`killercoda`. The S3 API is on port 9000; any S3 client works with it.
