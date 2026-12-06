"""Intentionally flawed, NON-OPERATIONAL FastAPI + MCP + RAG fixture for static scanning only.

This file is never executed in production; it exists solely to verify SecLab-DevSecOps
SAST (Semgrep & Bandit), AI/MCP defensive rules, and Secrets redaction.
"""

from __future__ import annotations

import os
import pickle
import subprocess
from pathlib import Path

# Synthetic non-real dummy credential for testing generic secret detection + redaction
RAG_SERVICE_API_KEY = "demo_synthetic_rag_api_key_9988776655"


class _StubApp:
    """Minimal stub so the fixture stays non-operational and dependency-free."""

    def add_middleware(self, *args, **kwargs):
        return None

    def post(self, *args, **kwargs):
        return lambda fn: fn

    def get(self, *args, **kwargs):
        return lambda fn: fn


class _StubMCP:
    def tool(self, *args, **kwargs):
        return lambda fn: fn

    def run(self, *args, **kwargs):
        return None


class CORSMiddleware:
    pass


app = _StubApp()
mcp = _StubMCP()

# 1. Insecure CORS configuration (wildcard origins + credentials)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# 2. FastAPI sensitive route missing authentication dependency
@app.post("/admin/reindex")
async def trigger_reindex(collection_name: str):
    return {"reindexed": collection_name}


# 3. Potential SSRF via unvalidated outbound URL fetch in RAG ingestion
@app.post("/rag/ingest-url")
def ingest_remote_doc(source_url: str, requests=None):
    resp = requests.get(source_url, verify=False, timeout=10)
    return {"status": resp.status_code}


# 4. RAG document loader with unvalidated path traversal risk
def load_rag_document(base_dir: str, doc_name: str) -> str:
    with open(os.path.join(base_dir, doc_name), "r", encoding="utf-8") as fh:
        return fh.read()


# 5. Unsafe deserialization & dynamic evaluation of untrusted context
def restore_cached_embeddings(raw_blob: bytes):
    return pickle.loads(raw_blob)


def evaluate_agent_expression(llm_output: str):
    return eval(llm_output)


# 6. MCP tool invoking unsafe shell execution
@mcp.tool()
def run_diagnostic_command(cmd_arg: str):
    return subprocess.run(f"echo {cmd_arg}", shell=True, check=False)


# 7. Insecure server binding to all interfaces
def start_local_mcp_server():
    mcp.run(host="0.0.0.0", port=8080)
