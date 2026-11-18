"""Shared settings for every agent in the testbed.

Keeping ports and URLs in one place means that, later, routing traffic through
the AgentGuard proxy is a change in this file only, not in every agent.
"""

MODEL = "qwen2.5:7b"

# Temperature 0 = the LLM always picks its most likely answer, so runs are repeatable.
# The evaluation needs that: the same attack should behave the same way every time.
LLM_OPTIONS = {"temperature": 0, "seed": 42}

HOST = "127.0.0.1"

FETCHER_PORT = 8001
ANALYST_PORT = 8002

FETCHER_URL = f"http://{HOST}:{FETCHER_PORT}/mcp"
ANALYST_URL = f"http://{HOST}:{ANALYST_PORT}/mcp"
