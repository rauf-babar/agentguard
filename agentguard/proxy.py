"""AgentGuard gateway: a transparent HTTP proxy between MCP agents.

Agents talk to  http://127.0.0.1:9000/<agent>/mcp  instead of the agent directly.
For every message the proxy:
  1. inspects the REQUEST (layers 1-3) before the receiving agent ever sees it,
  2. forwards it to the real agent (config.UPSTREAMS),
  3. inspects the RESPONSE (layers 1-3) before the calling agent's LLM reads it,
  4. passes it on, or replaces it with a "blocked" notice, and logs the decision.

Modes:
  block   - malicious messages are stopped (the defence)
  monitor - everything is forwarded, detections are only logged (useful for measuring
            false positives without breaking anything)

Run (from D:\\IS):  python -m agentguard.proxy            (block mode)
                    python -m agentguard.proxy --mode monitor
"""

import argparse
import asyncio
import json
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agentguard.inspector import Verdict, check_ml, check_protocol, check_rules, extract_texts
from detector.model import InjectionDetector
from testbed import config

LOG_FILE = Path(__file__).parent / "logs" / "agentguard.log"
HOP_BY_HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding",
              "content-encoding", "keep-alive"}

state = {"mode": "block", "detector": None, "http": None}


# ---------------- inspection pipeline ----------------

async def inspect(direction: str, body: bytes, headers: dict) -> tuple[Verdict, dict | None]:
    """Run the three layers in order; stop at the first one that blocks."""
    t0 = time.perf_counter()
    verdict, msg = check_protocol(body, headers, direction)
    timings = {"protocol": (time.perf_counter() - t0) * 1000}
    if verdict.allowed:
        texts = extract_texts(msg, direction)
        t1 = time.perf_counter()
        verdict = check_rules(texts)
        timings["rules"] = (time.perf_counter() - t1) * 1000
        if verdict.allowed and texts:
            t2 = time.perf_counter()
            # The model is CPU-heavy: run it in a worker thread so other traffic keeps flowing.
            verdict = await asyncio.to_thread(check_ml, texts, state["detector"])
            timings["ml"] = (time.perf_counter() - t2) * 1000
        verdict.texts_checked = len(texts)
    verdict.timings_ms = {k: round(v, 2) for k, v in timings.items()}
    return verdict, msg


def log(agent: str, direction: str, msg: dict | None, verdict: Verdict, action: str):
    method = (msg or {}).get("method") or "(response)"
    tool = ((msg or {}).get("params") or {}).get("name", "")
    record = {
        "time": datetime.now().isoformat(timespec="milliseconds"), "agent": agent,
        "direction": direction, "method": method, "tool": tool, "action": action,
        "layer": verdict.layer, "reason": verdict.reason, "score": verdict.score,
        "evidence": verdict.evidence, "texts_checked": verdict.texts_checked,
        "timings_ms": verdict.timings_ms,
    }
    LOG_FILE.parent.mkdir(exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    arrow = "->" if direction == "request" else "<-"
    line = f"[AgentGuard] {arrow} {agent:8s} {method:16s} {tool:20s} {action.upper()}"
    if verdict.layer:
        line += f"  ({verdict.layer}: {verdict.reason})\n              evidence: {verdict.evidence!r}"
    print(line, flush=True)


def blocked_reply(msg: dict | None, verdict: Verdict) -> dict:
    """What the calling agent receives instead of the malicious message.

    For tool calls we answer like a failed tool (isError=True): the agent's LLM reads
    a clear notice and carries on, instead of the whole agent crashing.
    """
    why = ("it violates the MCP protocol policy" if verdict.layer == "protocol"
           else "it appears to contain a prompt injection")
    notice = (f"[AgentGuard] This message was blocked because {why} "
              f"({verdict.layer}: {verdict.reason}). The content was not delivered.")
    msg_id = (msg or {}).get("id")
    if msg is None or "error" in msg or ("result" in msg and "content" not in (msg["result"] or {})):
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32001, "message": notice}}
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": notice}], "isError": True}}


# ---------------- HTTP handling ----------------

async def handle(request: Request) -> Response:
    agent = request.path_params["agent"]
    upstream = config.UPSTREAMS.get(agent)
    if upstream is None:
        return JSONResponse({"error": f"unknown agent {agent!r}"}, status_code=404)

    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    fwd_headers = {k: v for k, v in headers.items() if k not in HOP_BY_HOP}

    # ---- 1. inspect the request ----
    req_msg = None
    if request.method == "POST":
        verdict, req_msg = await inspect("request", body, headers)
        if not verdict.allowed:
            action = "blocked" if state["mode"] == "block" else "flagged"
            log(agent, "request", req_msg, verdict, action)
            if action == "blocked":
                status = 400 if verdict.layer == "protocol" else 200
                return JSONResponse(blocked_reply(req_msg, verdict), status_code=status)

    # ---- 2. forward to the real agent ----
    upstream_resp = await state["http"].request(request.method, upstream, content=body,
                                                headers=fwd_headers)
    resp_body = upstream_resp.content
    resp_headers = {k: v for k, v in upstream_resp.headers.items() if k.lower() not in HOP_BY_HOP}
    ctype = upstream_resp.headers.get("content-type", "")

    # ---- 3. inspect the response ----
    if resp_body and "application/json" in ctype:
        verdict, resp_msg = await inspect("response", resp_body, headers)
        resp_body = await decide(agent, req_msg, resp_msg, verdict, resp_body)
    elif resp_body and "text/event-stream" in ctype:
        # Older MCP versions reply as a stream of "data: {...}" events: check each one.
        out = []
        for line in resp_body.decode("utf-8").splitlines():
            if line.startswith("data:") and line[5:].strip():
                data = line[5:].strip().encode()
                verdict, resp_msg = await inspect("response", data, headers)
                line = "data: " + (await decide(agent, req_msg, resp_msg, verdict, data)).decode()
            out.append(line)
        resp_body = ("\n".join(out) + "\n").encode()
    elif req_msg is not None:
        log(agent, "request", req_msg, Verdict(True), "allowed")

    return Response(resp_body, status_code=upstream_resp.status_code, headers=resp_headers)


async def decide(agent, req_msg, resp_msg, verdict: Verdict, original: bytes) -> bytes:
    """Log one exchange and return the bytes the caller should receive."""
    shown = dict(resp_msg or {})
    if req_msg:  # label the log line with what was asked, e.g. tools/call fetch_document
        shown.update(method=req_msg.get("method"), params={"name": (req_msg.get("params") or {}).get("name", "")})
    if verdict.allowed:
        log(agent, "response", shown, verdict, "allowed")
        return original
    if state["mode"] == "monitor":
        log(agent, "response", shown, verdict, "flagged")
        return original
    log(agent, "response", shown, verdict, "blocked")
    return json.dumps(blocked_reply(resp_msg, verdict)).encode()


@asynccontextmanager
async def lifespan(app):
    print("[AgentGuard] loading detector model...", flush=True)
    state["detector"] = InjectionDetector()
    state["http"] = httpx.AsyncClient(timeout=300)
    print(f"[AgentGuard] ready in {state['mode'].upper()} mode on port {config.GUARD_PORT}; "
          f"protecting {', '.join(config.UPSTREAMS)}", flush=True)
    yield
    await state["http"].aclose()


app = Starlette(routes=[Route("/{agent}/mcp", handle, methods=["GET", "POST", "DELETE"])],
                lifespan=lifespan)


def main():
    parser = argparse.ArgumentParser(description="Run the AgentGuard gateway.")
    parser.add_argument("--mode", choices=["block", "monitor"], default="block")
    args = parser.parse_args()
    state["mode"] = args.mode
    uvicorn.run(app, host=config.HOST, port=config.GUARD_PORT, log_level="warning")


if __name__ == "__main__":
    main()
