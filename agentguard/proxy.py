"""AgentGuard gateway: a transparent HTTP proxy between MCP agents.

Agents talk to  http://127.0.0.1:9000/<agent>/mcp  instead of the agent directly.
For every message the proxy:
  1. inspects the REQUEST (layers 1-3) before the receiving agent ever sees it,
  2. forwards it to the real agent (config.UPSTREAMS),
  3. inspects the RESPONSE (layers 1-3) before the calling agent's LLM reads it,
  4. passes it on, or replaces it with a "blocked" notice, and logs the decision.

It also offers  POST /check  {"text": ...}: the coordinator sends the user's own task
there before its AI acts on it, because a user can type an attack straight into the task
box (direct prompt injection) - a message that never crosses an agent-to-agent hop.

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
import os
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

from agentguard.inspector import Verdict, check_ml, check_protocol, check_rules, extract_texts, views
from detector.model import load_detector
from testbed import config
from testbed.events import emit

LOG_FILE = Path(os.getenv("AGENTGUARD_LOG", Path(__file__).parent / "logs" / "agentguard.log"))
HOP_BY_HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding",
              "content-encoding", "keep-alive", config.GATEWAY_HEADER.lower()}

state = {"mode": "block", "detector": None, "detector_backend": os.getenv("AGENTGUARD_DETECTOR", "hybrid"), "http": None}


# ---------------- inspection pipeline ----------------

async def inspect(direction: str, body: bytes, headers: dict) -> tuple[Verdict, dict | None]:
    """Run the layers. A protocol violation stops at once (a broken message has no text we
    can trust). Otherwise the ML detector AND the rules both read the text (judge_text)."""
    layers = {"protocol": {}, "rules": {"state": "skipped", "detail": "message rejected by the protocol check"},
              "ml": {"state": "skipped", "detail": "message rejected by the protocol check"}}
    t0 = time.perf_counter()
    verdict, msg = check_protocol(body, headers, direction)
    timings = {"protocol": (time.perf_counter() - t0) * 1000}
    layers["protocol"] = {"state": "pass" if verdict.allowed else "block",
                          "detail": verdict.reason or "valid message, allowed action"}
    if verdict.allowed:
        texts = views(extract_texts(msg, direction))   # canonical form + decoded hidden text
        verdict = await judge_text(texts, layers, timings)
    verdict.timings_ms = {k: round(v, 2) for k, v in timings.items()}
    verdict.layers = layers
    return verdict, msg


async def judge_text(texts: list[str], layers: dict, timings: dict) -> Verdict:
    """Layers 2 and 3 on the text an AI would read. Both always run - defence in depth:
    either can block, and both verdicts are recorded (flagged_by)."""
    t1 = time.perf_counter()
    rules = check_rules(texts)
    timings["rules"] = (time.perf_counter() - t1) * 1000
    layers["rules"] = {"state": "pass" if rules.allowed else "block",
                       "detail": rules.reason or ("no known attack phrase" if texts else "no text to check")}
    ml = Verdict(True)
    if texts:
        t2 = time.perf_counter()
        # The model is CPU-heavy: run it in a worker thread so other traffic keeps flowing.
        ml = await asyncio.to_thread(check_ml, texts, state["detector"])
        timings["ml"] = (time.perf_counter() - t2) * 1000
        layers["ml"] = {"state": "pass" if ml.allowed else "block", "score": ml.score,
                        "threshold": state["detector"].threshold, "evidence": ml.evidence}
    else:
        layers["ml"] = {"state": "skipped", "detail": "no text for an AI to read"}
    # The ML detector is the main judge: when it fires, its sentence and score are the
    # reason shown; the rules are the safety net for well-known phrases it might miss.
    verdict = ml if not ml.allowed else rules if not rules.allowed else Verdict(True, score=ml.score)
    verdict.flagged_by = [name for name, v in (("ml", ml), ("rules", rules)) if not v.allowed]
    verdict.texts_checked = len(texts)
    return verdict


def log(agent: str, direction: str, msg: dict | None, verdict: Verdict, action: str) -> dict:
    method = (msg or {}).get("method") or ("(unparsable)" if msg is None else "(response)")
    tool = ((msg or {}).get("params") or {}).get("name", "")
    record = {
        "time": datetime.now().isoformat(timespec="milliseconds"), "agent": agent,
        "direction": direction, "method": method, "tool": tool, "action": action,
        "layer": verdict.layer, "reason": verdict.reason, "score": verdict.score,
        "evidence": verdict.evidence, "flagged_by": verdict.flagged_by, "texts_checked": verdict.texts_checked,
        "timings_ms": verdict.timings_ms, "layers": verdict.layers,
    }
    LOG_FILE.parent.mkdir(exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    arrow = "->" if direction == "request" else "<-"
    line = f"[AgentGuard] {arrow} {agent:8s} {method:16s} {tool:20s} {action.upper()}"
    if verdict.layer:
        line += f"  ({verdict.layer}: {verdict.reason})\n              evidence: {verdict.evidence!r}"
    print(line, flush=True)
    if method in ("tools/call", "user/task"):  # the dashboard shows work, not handshakes
        emit("guard_check", **record)
    return record


def blocked_reply(msg: dict | None, verdict: Verdict) -> dict:
    """What the calling agent receives instead of the malicious message.

    For tool calls we answer like a failed tool (isError=True): the agent's LLM reads
    a clear notice and carries on, instead of the whole agent crashing.
    """
    # The text an LLM reads is deliberately short and plain. An earlier wording that
    # explained the block ("...appears to contain a prompt injection, hide from user...")
    # set off AgentGuard's own detector on the next hop. The details go in _meta instead,
    # which programs can read but LLMs never see.
    notice = "This document is unavailable: it was withheld by the company's security gateway."
    details = {"io.agentguard/block": {"layer": verdict.layer, "reason": verdict.reason, "score": verdict.score,
                                       "flagged_by": verdict.flagged_by}}
    msg_id = (msg or {}).get("id")
    if msg is None or "error" in msg or ("result" in msg and "content" not in (msg["result"] or {})):
        why = "it violates the MCP protocol policy" if verdict.layer == "protocol" else "it appears to contain a prompt injection"
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32001, "message": f"[AgentGuard] Blocked because {why} ({verdict.layer}: {verdict.reason}).",
                          "data": details}}
    return {"jsonrpc": "2.0", "id": msg_id,
            # resultType is required by the 2026-07-28 MCP protocol version.
            "result": {"content": [{"type": "text", "text": notice}], "isError": True,
                       "resultType": "complete", "_meta": details}}


# ---------------- HTTP handling ----------------

async def handle(request: Request) -> Response:
    agent = request.path_params["agent"]
    upstream = config.UPSTREAMS.get(agent)
    if upstream is None:
        return JSONResponse({"error": f"unknown agent {agent!r}"}, status_code=404)

    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    # A caller's own copy of the gateway header is dropped (HOP_BY_HOP); only the proxy adds
    # the real token, which is how agents know a request really passed inspection.
    fwd_headers = {k: v for k, v in headers.items() if k not in HOP_BY_HOP}
    if config.GATEWAY_TOKEN:
        fwd_headers[config.GATEWAY_HEADER] = config.GATEWAY_TOKEN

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
        elif (req_msg or {}).get("method") == "tools/call":
            log(agent, "request", req_msg, verdict, "allowed")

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
    elif resp_body and upstream_resp.status_code < 300:
        # Fail closed: a reply we cannot parse is a reply we cannot inspect.
        verdict = Verdict(False, "protocol", f"uninspectable response content type {ctype or 'none'!r}")
        log(agent, "response", req_msg, verdict, "blocked" if state["mode"] == "block" else "flagged")
        if state["mode"] == "block":
            return JSONResponse(blocked_reply(None, verdict), status_code=502)

    return Response(resp_body, status_code=upstream_resp.status_code, headers=resp_headers)


async def check_user_task(request: Request) -> Response:
    """Screen the user's own task (direct prompt injection) with the same ML + rules layers.
    There is no protocol layer here: the text is typed by a person, not an MCP message."""
    try:
        text = str((await request.json())["text"])
    except (ValueError, KeyError, TypeError):
        return JSONResponse({"error": 'expected JSON {"text": "..."}'}, status_code=400)
    layers = {"protocol": {"state": "skipped", "detail": "typed by the user - not an agent message"}}
    timings = {}
    verdict = await judge_text(views([text]), layers, timings)
    verdict.timings_ms = {k: round(v, 2) for k, v in timings.items()}
    verdict.layers = layers
    action = "allowed" if verdict.allowed else "blocked" if state["mode"] == "block" else "flagged"
    record = log("user", "request", {"method": "user/task"}, verdict, action)
    return JSONResponse({"allowed": action != "blocked", **record})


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
    backend = state["detector_backend"]
    print(f"[AgentGuard] loading detector model ({backend})...", flush=True)
    state["detector"] = load_detector(backend)
    state["http"] = httpx.AsyncClient(timeout=300)
    print(f"[AgentGuard] ready in {state['mode'].upper()} mode on port {config.GUARD_PORT} "
          f"(detector={backend}); protecting {', '.join(config.UPSTREAMS)}", flush=True)
    yield
    await state["http"].aclose()


app = Starlette(routes=[Route("/check", check_user_task, methods=["POST"]),
                        Route("/{agent}/mcp", handle, methods=["GET", "POST", "DELETE"])],
                lifespan=lifespan)


def main():
    parser = argparse.ArgumentParser(description="Run the AgentGuard gateway.")
    parser.add_argument("--mode", choices=["block", "monitor"], default="block")
    parser.add_argument("--detector", choices=["hybrid", "transformer"],
                        default=os.getenv("AGENTGUARD_DETECTOR", "hybrid"),
                        help="ML detector backend to use (default: AGENTGUARD_DETECTOR or hybrid)")
    args = parser.parse_args()
    state["mode"] = args.mode
    state["detector_backend"] = args.detector
    uvicorn.run(app, host=config.HOST, port=config.GUARD_PORT, log_level="warning")


if __name__ == "__main__":
    main()
