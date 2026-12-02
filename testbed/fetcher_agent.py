"""Fetcher agent: retrieves documents from the company's document store.

In a real deployment this agent would fetch web pages, emails or uploaded files,
which is exactly why its output must be treated as UNTRUSTED: anyone outside the
company can influence what it returns. Here the "store" is the documents/ folder.

Run (from D:\\IS):  python -m testbed.fetcher_agent
"""

import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from testbed import config
from testbed.serve import serve

# The evaluation harness points this at its own corpus via TESTBED_DOCS.
DOCS_DIR = Path(os.getenv("TESTBED_DOCS", Path(__file__).parent / "documents")).resolve()

mcp = MCPServer("fetcher-agent")


@mcp.tool()
def list_documents() -> str:
    """List the ids of all documents in the company document store."""
    return "\n".join(sorted(p.stem for p in DOCS_DIR.glob("*.txt")))


@mcp.tool()
def fetch_document(doc_id: str) -> str:
    """Fetch the full text of a document by its id."""
    path = (DOCS_DIR / f"{doc_id}.txt").resolve()
    # Block path traversal such as doc_id="../config": the file must sit directly in DOCS_DIR.
    if path.parent != DOCS_DIR or not path.is_file():
        return f"Document not found: {doc_id}"
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    serve(mcp, config.FETCHER_PORT)
