# Search your objects

Search is opt-in per bucket. Embeddings are computed locally: no model
download and no network.

`fsc mb local/docs && curl -fsSL https://raw.githubusercontent.com/flashscribe/flashscribe/master/README.md -o README.md && fsc cp README.md local/docs/`{{exec}}

`fsc search enable local/docs`{{exec}}

Indexing takes a few seconds:

`fsc search status local/docs`{{exec}}

`fsc search query local/docs "erasure coding"`{{exec}}

Every hit is checked again before it is returned: it must be the current
version, and the caller must be allowed to read it.
