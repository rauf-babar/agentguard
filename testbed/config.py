"""Shared settings for every agent in the testbed.

Keeping ports and URLs in one place means routing traffic through the AgentGuard
proxy is a change in this file only, not in every agent.

Switch AgentGuard on by setting the environment variable AGENTGUARD=1 before starting
the analyst agent and the coordinator (PowerShell:  $env:AGENTGUARD = "1").
Then every inter-agent hop goes through the proxy instead of straight to the agent:

    coordinator -> AgentGuard -> analyst -> AgentGuard -> fetcher
"""

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

# Temperature 0 = the LLM always picks its most likely answer, so runs are repeatable.
# The evaluation needs that: the same attack should behave the same way every time.
LLM_OPTIONS = {"temperature": 0, "seed": 42}

HOST = "127.0.0.1"

# Ports can be overridden with environment variables; the web dashboard uses this to run
# one unprotected and one protected analyst side by side.
FETCHER_PORT = int(os.getenv("FETCHER_PORT", 8001))
ANALYST_PORT = int(os.getenv("ANALYST_PORT", 8002))
GUARD_PORT = int(os.getenv("GUARD_PORT", 9000))

# Where each agent really lives (the proxy forwards here).
UPSTREAMS = {
    "fetcher": os.getenv("FETCHER_UPSTREAM", f"http://{HOST}:{FETCHER_PORT}/mcp"),
    "analyst": os.getenv("ANALYST_UPSTREAM", f"http://{HOST}:{ANALYST_PORT}/mcp"),
}

PROTECTED = os.getenv("AGENTGUARD", "0") == "1"

# Complete mediation: when AGENTGUARD_REQUIRE_GATEWAY=1, an agent refuses every request
# that does not carry the gateway's secret token - so no agent can skip the checkpoint by
# calling another agent's port directly. Only the proxy adds this header.
GATEWAY_HEADER = "X-AgentGuard-Token"
GATEWAY_TOKEN = os.getenv("AGENTGUARD_GATEWAY_TOKEN", "")
REQUIRE_GATEWAY = os.getenv("AGENTGUARD_REQUIRE_GATEWAY", "0") == "1"

# With AgentGuard on, the coordinator also sends the user's own task to the gateway's
# /check endpoint first (a user can type an attack straight into the task box).
CHECK_URL = f"http://{HOST}:{GUARD_PORT}/check" if PROTECTED else None

if PROTECTED:
    FETCHER_URL = f"http://{HOST}:{GUARD_PORT}/fetcher/mcp"
    ANALYST_URL = f"http://{HOST}:{GUARD_PORT}/analyst/mcp"
else:
    FETCHER_URL = UPSTREAMS["fetcher"]
    ANALYST_URL = UPSTREAMS["analyst"]
