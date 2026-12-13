# AI features: promptObject, agent memory, LLM graph and GNN

Flashscribe can ask a language model about an object and keep memories for AI agents. Both run as the caller: they read and write through the S3 request path, so IAM, bucket policies, encryption, versioning and replication apply exactly as they do for S3. Nothing reaches the model unless the caller may read it.

## The model

The server talks to one OpenAI-compatible chat endpoint (`POST {endpoint}/v1/chat/completions`). That covers Ollama, llama.cpp, vLLM, TGI and hosted APIs.

| Variable | Meaning |
|---|---|
| `FLASHSCRIBE_LLM_ENDPOINT` | Base URL, e.g. `http://127.0.0.1:11434`. If it is unset, no AI call is made (503 `AIUnavailable`) and nothing is sent anywhere. |
| `FLASHSCRIBE_LLM_MODEL` | The model name sent (default `default`). |
| `FLASHSCRIBE_LLM_TOKEN` | Optional bearer token for the endpoint. |

## Budgets

Every model call is charged to a bucket, and a bucket without a budget makes no calls.

```bash
fsc ai budget ALIAS/BUCKET --tokens-per-day 200000 --max-tokens-per-call 8000
```

```bash
fsc ai status ALIAS[/BUCKET]
```

- Setting a budget needs `s3:PutBucketAIConfiguration` on the bucket, and the status needs `s3:GetBucketAIConfiguration`. Root has both.
- `--tokens-per-day 0` turns AI off for the bucket.
- `fsc ai status` shows the model, each budget, and today's usage: tokens, calls, and calls refused for budget.

Each call goes through three steps:

1. **Reserve:** the call reserves its worst case, which is the prompt's characters ÷ 4 plus `maxTokens`.
2. **Refuse:** the server answers 429 `AIBudgetExceeded` if that worst case is over the per-call cap, or would take the day past its budget. The day is the UTC day.
3. **Settle:** when the model answers, the reservation is settled to the usage the model reports. If the call fails, the reservation is released.

Usage is recorded per bucket, day and node, and is summed across nodes.

## promptObject

```bash
fsc ai prompt ALIAS/BUCKET/KEY "What does this contract say about renewal?" [--version-id V] [--max-tokens N]
```

`POST /flashscribe/ai/v1/prompt-object`, signed with SigV4:

```json
{"bucket": "docs", "key": "contracts/acme.pdf", "prompt": "...", "versionId": "...", "maxTokens": 512}
```

1. The object is read through the S3 GET path as the caller. A denied or missing object fails with the S3 error, and nothing is sent to the model.
2. Text is extracted the same way the search tier does it, covering text, JSON, CSV, HTML, PDF, DOCX/PPTX/XLSX and ODF.
3. If the text fits the prompt budget (48,000 characters), all of it is sent. If not, it is split into 200-word passages, and the passages most relevant to the question are chosen by hybrid search, then sent in document order.
4. The passages are numbered, and the model is told to cite them as `[n]` and to treat the document as data.

The response:

```json
{"bucket": "docs", "key": "contracts/acme.pdf", "versionId": "...", "etag": "...", "model": "...",
 "answer": "The contract renews yearly [2].",
 "passages": [{"n": 1, "start": 0, "end": 1840}, {"n": 2, "start": 1500, "end": 3210}],
 "usage": {"promptTokens": 912, "completionTokens": 41}}
```

`start` and `end` are character offsets into the extracted text. Each call is added to the search audit chain (`fsc search audit`) with the object version and a SHA-256 of the prompt, but not the prompt itself.

## Agent memory

A memory is an ordinary object, `BUCKET/NAMESPACE/mem-<ms>-<random>.json`, containing `{"text", "tags", "importance", "createdMs"}`. Give each agent, or each user and agent pair, its own namespace, and grant it a prefix:

```json
{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
 "Resource": ["arn:aws:s3:::memory/agents/planner/*"]}
```

Add `s3:ListBucket` with an `s3:prefix` condition on the same prefix if the agent should consolidate its memories.

| Command | API (`POST /flashscribe/ai/v1/...`) | What it does |
|---|---|---|
| `fsc ai remember ALIAS/BUCKET NS "TEXT" [--tag T]... [--importance 0..1]` | `memory/remember` | Writes a memory. Importance defaults to 0.5. |
| `fsc ai recall ALIAS/BUCKET NS "QUERY" [-k N] [--min-seq S]` | `memory/recall` | Returns the `k` memories most relevant to the query (default 5, at most 50). |
| `fsc ai forget ALIAS/BUCKET/KEY` | `memory/forget` | Deletes a memory. In a versioned bucket, this adds a delete marker. |
| `fsc ai consolidate ALIAS/BUCKET NS [--older-than-days D] [--delete-originals]` | `memory/consolidate` | Merges memories into one. |

How `recall` works:

- **Search is required:** recall searches the namespace with the bucket's search index, so run `fsc search enable ALIAS/BUCKET` first. The search runs with the usual per-hit recheck, so a memory the caller may not read is never returned.
- **Ranking:** hits are reranked by `(0.5 + 0.5 × importance) × 0.5^(age / halfLifeDays) ÷ (rank + 1)`. The half-life defaults to 30 days.
- **Fresh writes:** pass the `seq` returned by `remember` as `minSeq` to wait until that memory is searchable.

How `consolidate` works:

1. It lists the namespace and takes up to 50 memories older than `olderThanDays` (default 0, meaning all), oldest first.
2. It asks the model to merge them into one memory, keeping every distinct fact and preferring newer memories where they disagree. This call needs a budget.
3. It writes the merged memory. Its tags are the union of the sources' tags, and its importance is their maximum. It lists its sources in `consolidatedFrom` and in `x-amz-meta-derived-from`, so the graph (`fsc graph neighbors`) shows its lineage.
4. With `deleteOriginals`, it then deletes the sources.

## LLM graph

A model can read the objects under chosen prefixes and name the entities in them and the relations between them. They join the search graph (`fsc graph neighbors`, search `--expand`, MCP `graph_neighbors`):

```bash
fsc search enable ALIAS/BUCKET                 # the LLM graph extends the search graph
fsc ai budget ALIAS/BUCKET --tokens-per-day 500000
fsc graph llm enable ALIAS/BUCKET docs/ wiki/ [--per-pass N]   # "" for the whole bucket
fsc graph llm status ALIAS[/BUCKET]            # extracted, pending, entities, relations, tokens, why it stopped
fsc graph neighbors ALIAS/BUCKET e:acme        # who mentions an entity, and what it relates to
fsc graph llm disable ALIAS/BUCKET             # removes the layer and the stored extractions
```

- **What is sent:** after each search pass, up to `--per-pass` (default 8) indexed objects under the prefixes that have no extraction for their indexed version, each one's first 12,000 characters of extracted text. Objects outside the prefixes never reach the model. SSE-C objects are never read.
- **What is kept:** the answer is only parsed for at most 32 entity names and 48 relations between them, never followed. Names are case-folded. The extraction is stored with the version and ETag it came from; edges are `mentions` (`o:KEY` → `e:NAME`) and `relates` (`e:A` → `e:B`), provenance `llm:<model>`.
- **Freshness:** overwriting or deleting an object drops its extraction from the graph at once; the next pass extracts the new version.
- **Permissions:** an edge is followed only if the object it came from is readable by the caller and current. A user who cannot read `secret/x` never sees what only `secret/x` says, a relation between two entities included.
- **Cost:** every call goes through the bucket's budget. With none, or once the day's is spent, the pass stops (`status` shows `AIBudgetExceeded`) and resumes when the budget allows.

## GNN: suggested links and reranking

A small graph neural network (one GraphSAGE-style layer over the objects' embeddings and the graph) is trained per bucket by link prediction, at most once a minute, on demand. It needs no model endpoint and no budget.

```bash
fsc graph suggest ALIAS/BUCKET/KEY [-k N]                 # unlinked objects predicted to be related; near duplicates flagged
fsc search query ALIAS/BUCKET WORDS --expand --rerank gnn  # order expanded objects by predicted affinity
```

Suggestions and reranked hits are checked like any graph node or hit. Reranking is opt-in: in our evaluation it does not beat plain expansion.

## LangChain, LlamaIndex and Haystack

Their S3 Vectors stores work against Flashscribe unchanged, and their MCP clients load the tools of `docs/mcp.md`: see [docs/integrations/ai-frameworks.md](integrations/ai-frameworks.md).

## MCP

The MCP server (`docs/mcp.md`) has these tools:

- `prompt_object` and `recall`, always.
- `remember` and `forget`, only when the server runs with `FLASHSCRIBE_MCP_WRITES=on`.

They take the same fields as the API and run as the MCP caller.

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `InvalidArgument` / `InvalidRequest` | A field is missing or out of range, the object has no readable text, or recall is used on a bucket without search. |
| 403 | `AccessDenied` | The S3 read, write, list or delete is denied. |
| 429 | `AIBudgetExceeded` | There is no budget, the call is over the per-call cap, or the day's budget is spent. |
| 503 | `AIUnavailable` | No model is configured, or the model call failed. A failed call is not charged. |
