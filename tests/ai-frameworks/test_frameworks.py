"""LangChain, LlamaIndex and Haystack against a running Flashscribe server.

  FS_ENDPOINT=http://127.0.0.1:9000 FS_ACCESS_KEY=... FS_SECRET_KEY=... python test_frameworks.py

- LangChain's AmazonS3Vectors and LlamaIndex's S3VectorStore keep their
  vectors in Flashscribe's S3 Vectors API, unchanged;
- LangChain (langchain-mcp-adapters) and Haystack (mcp-haystack) agents get
  Flashscribe's MCP tools over Streamable HTTP with a bearer token.

The embeddings are a deterministic bag-of-words hash, so no model or
network is needed; with a real model the code is the same.
"""
import asyncio
import hashlib
import math
import os
import re
import uuid

import boto3

EP = os.environ["FS_ENDPOINT"]
AK = os.environ["FS_ACCESS_KEY"]
SK = os.environ["FS_SECRET_KEY"]
DIM = 128
RUN = uuid.uuid4().hex[:8]

DOCS = [
    ("Erasure coding splits each object into data and parity shards.", {"topic": "storage"}),
    ("Object lock keeps a version from being deleted until its retention ends.", {"topic": "compliance"}),
    ("The MCP server lets AI agents list, read and search objects.", {"topic": "ai"}),
    ("Lifecycle rules expire old versions or move them to a remote tier.", {"topic": "storage"}),
]


def embed(text: str) -> list[float]:
    v = [0.0] * DIM
    for w in re.findall(r"[a-z]+", text.lower()):
        v[int(hashlib.sha256(w.encode()).hexdigest(), 16) % DIM] += 1.0
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def check(cond, msg):
    if not cond:
        raise SystemExit(f"FAIL: {msg}")
    print(f"ok - {msg}")


def langchain_vectors():
    from langchain_aws.vectorstores import AmazonS3Vectors
    from langchain_core.embeddings import Embeddings

    class Hash(Embeddings):
        def embed_documents(self, texts):
            return [embed(t) for t in texts]

        def embed_query(self, text):
            return embed(text)

    bucket = f"lc-{RUN}"
    boto3.client("s3vectors", endpoint_url=EP, region_name="us-east-1",
                 aws_access_key_id=AK, aws_secret_access_key=SK).create_vector_bucket(vectorBucketName=bucket)
    store = AmazonS3Vectors(vector_bucket_name=bucket, index_name="docs", embedding=Hash(),
                            endpoint_url=EP, region_name="us-east-1",
                            aws_access_key_id=AK, aws_secret_access_key=SK)
    ids = store.add_texts([t for t, _ in DOCS], metadatas=[m for _, m in DOCS])
    check(len(ids) == 4, "LangChain AmazonS3Vectors: four texts added")
    hits = store.similarity_search("which shards does erasure coding make", k=1)
    check(hits and "Erasure coding" in hits[0].page_content, "LangChain: nearest text found")
    hits = store.similarity_search("rules for old versions", k=4, filter={"topic": "storage"})
    check(hits and all(h.metadata["topic"] == "storage" for h in hits), "LangChain: metadata filter applied")
    store.delete(ids=[ids[0]])
    hits = store.similarity_search("erasure coding shards", k=4)
    check(all("Erasure coding" not in h.page_content for h in hits), "LangChain: deleted text no longer returned")


def llamaindex_vectors():
    os.environ["AWS_ENDPOINT_URL_S3VECTORS"] = EP  # botocore's per-service endpoint
    from llama_index.core import Document, Settings, StorageContext, VectorStoreIndex
    from llama_index.core.embeddings import BaseEmbedding
    from llama_index.core.vector_stores import ExactMatchFilter, MetadataFilters
    from llama_index.vector_stores.s3 import S3VectorStore

    class Hash(BaseEmbedding):
        def _get_query_embedding(self, query):
            return embed(query)

        async def _aget_query_embedding(self, query):
            return embed(query)

        def _get_text_embedding(self, text):
            return embed(text)

    Settings.embed_model = Hash()
    Settings.llm = None
    session = boto3.Session(aws_access_key_id=AK, aws_secret_access_key=SK, region_name="us-east-1")
    bucket = f"li-{RUN}"
    session.client("s3vectors").create_vector_bucket(vectorBucketName=bucket)
    store = S3VectorStore.create_index_from_bucket(
        bucket_name_or_arn=bucket, index_name="docs", dimension=DIM,
        distance_metric="cosine", data_type="float32", sync_session=session)
    docs = [Document(text=t, metadata=m) for t, m in DOCS]
    index = VectorStoreIndex.from_documents(docs, storage_context=StorageContext.from_defaults(vector_store=store))
    nodes = index.as_retriever(similarity_top_k=1).retrieve("data and parity shards")
    check(nodes and "Erasure coding" in nodes[0].get_content(), "LlamaIndex S3VectorStore: nearest node found")
    flt = MetadataFilters(filters=[ExactMatchFilter(key="topic", value="compliance")])
    nodes = index.as_retriever(similarity_top_k=3, filters=flt).retrieve("retention")
    check(nodes and all(n.metadata["topic"] == "compliance" for n in nodes), "LlamaIndex: metadata filter applied")


def seed_objects():
    s3 = boto3.client("s3", endpoint_url=EP, region_name="us-east-1",
                      aws_access_key_id=AK, aws_secret_access_key=SK)
    bucket = f"agent-{RUN}"
    s3.create_bucket(Bucket=bucket)
    s3.put_object(Bucket=bucket, Key="notes/plan.txt", Body=b"The quarterly plan: ship the S3 Vectors demo.")
    return bucket


def langchain_mcp(bucket):
    from langchain_mcp_adapters.client import MultiServerMCPClient

    async def run():
        client = MultiServerMCPClient({"flashscribe": {
            "transport": "streamable_http", "url": f"{EP}/flashscribe/mcp",
            "headers": {"Authorization": f"Bearer {AK}:{SK}"}}})
        tools = {t.name: t for t in await client.get_tools()}
        check({"list", "get_object", "search"} <= set(tools), "LangChain MCP adapters: Flashscribe tools loaded")
        out = await tools["get_object"].ainvoke({"bucket": bucket, "key": "notes/plan.txt"})
        check("quarterly plan" in str(out), "LangChain MCP adapters: get_object read the object")

    asyncio.run(run())


def haystack_mcp(bucket):
    from haystack.utils import Secret
    from haystack_integrations.tools.mcp import MCPToolset, StreamableHttpServerInfo

    info = StreamableHttpServerInfo(url=f"{EP}/flashscribe/mcp",
                                    headers={"Authorization": Secret.from_token(f"Bearer {AK}:{SK}")})
    toolset = MCPToolset(server_info=info, tool_names=["list", "get_object"], eager_connect=True)
    try:
        tools = {t.name: t for t in toolset}
        check(set(tools) == {"list", "get_object"}, "Haystack MCPToolset: Flashscribe tools loaded")
        out = tools["list"].invoke(bucket=bucket, prefix="notes/")
        check("plan.txt" in str(out), "Haystack MCPToolset: list found the object")
    finally:
        toolset.close()


if __name__ == "__main__":
    langchain_vectors()
    llamaindex_vectors()
    bucket = seed_objects()
    langchain_mcp(bucket)
    haystack_mcp(bucket)
    print("PASS: LangChain, LlamaIndex and Haystack work with Flashscribe")
