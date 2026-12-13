# LangChain, LlamaIndex and Haystack

**Tested in CI** (`tests/ai-frameworks/run.sh`, job `ai-frameworks`): each
example below runs against a Flashscribe server on every change.

Two ways in:

- **Vector store:** LangChain's and LlamaIndex's Amazon S3 Vectors stores
  work unchanged against Flashscribe's S3 Vectors API: point them at your
  server instead of AWS. Your vectors stay on your hardware, under your IAM
  policies.
- **Agent tools:** Flashscribe's MCP server gives an agent `list`,
  `get_object`, `search`, `sql` and the other tools of `docs/mcp.md`, as the
  IAM principal whose keys it holds. LangChain and Haystack load them over
  Streamable HTTP.

Use a service account limited to the buckets the application needs; the
examples use `ACCESS_KEY` and `SECRET_KEY` for its keys.

## LangChain: S3 Vectors store

```python
import boto3
from langchain_aws.vectorstores import AmazonS3Vectors

endpoint = "https://storage.example.com:9000"
boto3.client("s3vectors", endpoint_url=endpoint, region_name="us-east-1",
             aws_access_key_id=ACCESS_KEY, aws_secret_access_key=SECRET_KEY
             ).create_vector_bucket(vectorBucketName="rag")

store = AmazonS3Vectors(
    vector_bucket_name="rag", index_name="docs", embedding=embeddings,  # any LangChain Embeddings
    endpoint_url=endpoint, region_name="us-east-1",
    aws_access_key_id=ACCESS_KEY, aws_secret_access_key=SECRET_KEY)
store.add_texts(["Erasure coding splits each object into shards."], metadatas=[{"topic": "storage"}])
store.similarity_search("how are objects protected", k=3, filter={"topic": "storage"})
```

The index is created on first write (`create_index_if_not_exist`).

## LlamaIndex: S3 Vectors store

LlamaIndex creates its client from a boto3 session, so set the endpoint
with botocore's per-service variable:

```python
import os, boto3
os.environ["AWS_ENDPOINT_URL_S3VECTORS"] = "https://storage.example.com:9000"

from llama_index.core import StorageContext, VectorStoreIndex
from llama_index.vector_stores.s3 import S3VectorStore

session = boto3.Session(aws_access_key_id=ACCESS_KEY, aws_secret_access_key=SECRET_KEY,
                        region_name="us-east-1")
session.client("s3vectors").create_vector_bucket(vectorBucketName="rag")
store = S3VectorStore.create_index_from_bucket(
    bucket_name_or_arn="rag", index_name="docs", dimension=1536,  # your model's dimension
    distance_metric="cosine", data_type="float32", sync_session=session)
index = VectorStoreIndex.from_documents(documents, storage_context=StorageContext.from_defaults(vector_store=store))
index.as_retriever(similarity_top_k=3).retrieve("how are objects protected")
```

## LangChain: MCP tools

```python
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({"flashscribe": {
    "transport": "streamable_http",
    "url": "https://storage.example.com:9000/flashscribe/mcp",
    "headers": {"Authorization": f"Bearer {ACCESS_KEY}:{SECRET_KEY}"}}})
tools = await client.get_tools()   # hand these to your agent
```

## Haystack: MCP tools

```python
from haystack.utils import Secret
from haystack_integrations.tools.mcp import MCPToolset, StreamableHttpServerInfo

toolset = MCPToolset(
    server_info=StreamableHttpServerInfo(
        url="https://storage.example.com:9000/flashscribe/mcp",
        headers={"Authorization": Secret.from_env_var("FLASHSCRIBE_MCP_AUTH")}),  # "Bearer KEY:SECRET"
    tool_names=["list", "get_object", "search"])
# Agent(chat_generator=..., tools=toolset)
```

Haystack has no S3 Vectors document store; use the MCP `search` tool, which
searches a bucket with search enabled and re-checks each hit's permissions,
or any Haystack document store alongside.

Bearer tokens carry the secret on every request: use HTTPS.
