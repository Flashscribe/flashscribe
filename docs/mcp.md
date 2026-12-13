# MCP server

Flashscribe serves the [Model Context Protocol](https://modelcontextprotocol.io) so AI agents can work with the store directly. An agent authenticates as an IAM principal and sees only what that principal may see. Every tool goes through the same authorization as S3 requests.

- **Endpoint:** `POST /flashscribe/mcp` on the S3 port. This is MCP's Streamable HTTP transport: JSON-RPC 2.0, protocol `2025-06-18`, with `2025-03-26` and `2024-11-05` also accepted. The server is stateless. It answers each POST with one JSON body and offers no server-sent events and no session id, so `GET` and `DELETE` return 405.
- **Authentication:** either of these:
  - SigV4, as for any S3 request. `fsc mcp` does this for you.
  - `Authorization: Bearer ACCESS_KEY:SECRET_KEY`, for HTTP clients that only send bearer tokens. Temporary credentials use `ACCESS_KEY:SECRET_KEY:SESSION_TOKEN`. Use bearer tokens over HTTPS only, because the secret travels with every request. A service account limited to what the agent needs is the right principal for this.
- **stdio:** `fsc mcp ALIAS` reads JSON-RPC lines on stdin, forwards each one to the alias's server (signed as the alias's user) and writes the answers to stdout. Most desktop clients use this form.

## Tools

| Tool | What it does | Authorization |
|---|---|---|
| `list` | Without `bucket`, lists the buckets. With `bucket`, lists objects and folders under `prefix`, paged with `continuationToken`. | `s3:ListAllMyBuckets`, `s3:ListBucket` |
| `get_object` | Reads an object or a byte range (`offset`, `length`), capped at `maxBytes` (1 MiB by default, 8 MiB at most). Text is returned as text and binary as base64. With `extract: true` it returns the text of PDF, DOCX/PPTX/XLSX/ODF, HTML and similar files. | `s3:GetObject` (SSE-C objects cannot be read) |
| `search` | Hybrid, text or vector search over a bucket with search enabled (`fsc search enable`). Each hit is rechecked: it must be the current version, and the caller must be allowed to read it now. | `s3:GetObject` per hit |
| `graph_neighbors` | An object's neighbours in the bucket's graph (links, lineage, similar objects, shared tags, prefix, versions), or the subgraph around it with `depth`. Nodes the caller cannot read are neither returned nor followed. | `s3:GetObject` per object |
| `prompt_object` | Asks the server's language model about one object: the object is read as the caller, and its most relevant passages are sent with the question. This spends the bucket's AI budget. See `docs/ai.md`. | `s3:GetObject` |
| `recall` | The memories in a namespace most relevant to a query, ranked by relevance, importance and age. The bucket needs search. | `s3:GetObject` per memory |
| `sql` | Runs S3 Select on one CSV, JSON (document or lines) or Parquet object, optionally GZIP/BZIP2. The format comes from `format`, else the content type or extension. Rows are returned as JSON objects, up to 1 MiB. | `s3:GetObject` |
| `explain_access` | Says whether an action (`s3:GetObject`, `s3:PutObject`...) on a bucket or object is allowed, and why. It names the identity policies and statements (by `Sid`) that apply, the bucket policy, ownership and ACLs. With `user`, it explains another principal (needs `admin:GetUser`). It uses the evaluator that S3 requests use. | none (own access) |
| `put_object` | Writes an object from `text` or `base64`. It is offered only when the server runs with `FLASHSCRIBE_MCP_WRITES=on`. | `s3:PutObject` |
| `remember`, `forget` | Store a memory under a namespace, or delete one. These are offered only with `FLASHSCRIBE_MCP_WRITES=on`. | `s3:PutObject`, `s3:DeleteObject` |

A tool that fails, for example because access is denied or a key is missing, returns `isError: true` with the S3 error code and message, so the model can read why. Successful results carry the answer twice: as JSON text, which every client shows, and as `structuredContent`.

## Client configuration

First make an alias with the agent's credentials:

```bash
fsc alias set agent https://storage.example.com AGENT_ACCESS_KEY AGENT_SECRET_KEY
```

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "flashscribe": { "command": "fsc", "args": ["mcp", "agent"] }
  }
}
```

**Claude Code:**

```bash
claude mcp add flashscribe -- fsc mcp agent
```

Over HTTP without `fsc`, for clients that take a URL and headers:

```bash
claude mcp add --transport http flashscribe https://storage.example.com/flashscribe/mcp \
  --header "Authorization: Bearer AGENT_ACCESS_KEY:AGENT_SECRET_KEY"
```

**Cursor, VS Code, Windsurf and others** use the same `command`/`args` form (`fsc mcp agent`), or the URL with an `Authorization` header.

**In a container**, with no `fsc` installed: the image carries `fsc`, and `MC_HOST_<alias>` replaces the alias file (percent-encode special characters in the secret):

```bash
docker run -i --rm --entrypoint fsc -e MC_HOST_flashscribe=https://AGENT_ACCESS_KEY:AGENT_SECRET_KEY@storage.example.com \
  ghcr.io/flashscribe/flashscribe mcp flashscribe
```

## Directory listings

The repository holds the files the MCP directories read:

- `server.json`, for the [official MCP registry](https://registry.modelcontextprotocol.io) as `io.github.flashscribe/flashscribe`: the container above (stdio) and the server's own endpoint (Streamable HTTP, with your host and a bearer header). It passes `mcp-publisher validate`. The image carries the `io.modelcontextprotocol.server.name` label the registry checks. Publish it with `mcp-publisher login github` (as the GitHub owner) and `mcp-publisher publish`, after the image version it names exists.
- `smithery.yaml`, for [Smithery](https://smithery.ai): runs the container with your endpoint and keys.
- `glama.json`, for [Glama](https://glama.ai/mcp/servers), which indexes public repositories and reads the maintainers from it.

## Testing

- `crates/fs-s3/src/handler/request_tests.rs` (`mcp_*`) covers the protocol (initialize, versions, batches, notifications, errors), bearer and SigV4 authentication, and each tool. That includes per-user visibility, search rechecks, the writes switch and `explain_access` agreeing with what S3 does.
- `tests/mcp/run.sh` (CI) drives `fsc mcp` over stdio, as a client would, against a running server. It runs as root and as a user limited to `public/`, then checks bearer tokens and writes.
