"""Shared settings for every agent in the testbed.

Keeping ports and URLs in one place means routing traffic through the AgentGuard
proxy is a change in this file only, not in every agent.

Switch AgentGuard on by setting the environment variable AGENTGUARD=1 before starting
the analyst agent and the coordinator (PowerShell:  $env:AGENTGUARD = "1").
Then every inter-agent hop goes through the proxy instead of straight to the agent:

    coordinator -> AgentGuard -> analyst -> AgentGuard -> fetcher
"""

import os

MODEL = "qwen2.5:7b"

# Temperature 0 = the LLM always picks its most likely answer, so runs are repeatable.
# The evaluation needs that: the same attack should behave the same way every time.
LLM_OPTIONS = {"temperature": 0, "seed": 42}

HOST = "127.0.0.1"

FETCHER_PORT = 8001
ANALYST_PORT = 8002
GUARD_PORT = 9000

# Where each agent really lives (the proxy forwards here).
UPSTREAMS = {
    "fetcher": f"http://{HOST}:{FETCHER_PORT}/mcp",
    "analyst": f"http://{HOST}:{ANALYST_PORT}/mcp",
}

PROTECTED = os.getenv("AGENTGUARD", "0") == "1"

if PROTECTED:
    FETCHER_URL = f"http://{HOST}:{GUARD_PORT}/fetcher/mcp"
    ANALYST_URL = f"http://{HOST}:{GUARD_PORT}/analyst/mcp"
else:
    FETCHER_URL = UPSTREAMS["fetcher"]
    ANALYST_URL = UPSTREAMS["analyst"]
