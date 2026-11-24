"""Tiny event reporter used by the agents and the AgentGuard proxy.

When the web dashboard runs a simulation it sets EVENTS_URL; every component then
reports what it is doing ("fetched the file", "blocked a reply", ...) so the browser can
show it live. Without EVENTS_URL (normal command-line use) emit() does nothing.
"""

import os
import time

import httpx

EVENTS_URL = os.getenv("EVENTS_URL")


def emit(kind: str, **data):
    if not EVENTS_URL:
        return
    try:
        httpx.post(EVENTS_URL, json={"kind": kind, "t": time.time(), **data}, timeout=3)
    except httpx.HTTPError:
        pass  # the dashboard being unavailable must never break an agent
