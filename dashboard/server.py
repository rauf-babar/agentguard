"""AgentGuard web dashboard: runs the real simulation and streams it to the browser.

What it does:
  * starts the testbed in the background: the fetcher, TWO analysts (one talking to the
    fetcher directly, one going through AgentGuard) and the AgentGuard proxy, so a run
    can be switched between unprotected and protected without restarting anything;
  * runs the coordinator in this process for each simulation;
  * collects live events from the coordinator (direct callback) and from the analysts
    and proxy (HTTP POST to /api/event), and streams them to the browser with
    Server-Sent Events;
  * saves every completed run of a bank document as a recording, so the same run can be
    replayed later without the AI model (Replay mode).

Run (from D:\\IS, venv active):  python -m dashboard        then open http://127.0.0.1:8080
"""

import argparse
import asyncio
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.middleware import Middleware
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from dashboard.bank import BANK, BY_ID
from testbed import config
from testbed.llm import AsyncClient

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STATIC = HERE / "static"
RUNTIME = HERE / "runtime"            # scratch files (git-ignored)
DOCS = RUNTIME / "docs"               # the fetcher serves documents from here
RECORDINGS = HERE / "recordings"      # saved runs for Replay mode
SUMMARIES = {"main": ROOT / "evaluation" / "results" / "summary.json",
             "holdout": ROOT / "evaluation" / "results" / "holdout" / "summary.json",
             "fresh": ROOT / "evaluation" / "results" / "fresh" / "summary.json"}

HOST = "127.0.0.1"
PORT = int(os.getenv("DASHBOARD_PORT", 8080))
MODEL = config.MODEL
PLAIN_ANALYST = f"http://{HOST}:8002/mcp"
GUARDED_ANALYST = f"http://{HOST}:9000/analyst/mcp"   # coordinator -> AgentGuard -> analyst (8003)
GUARD_CHECK = f"http://{HOST}:9000/check"              # AgentGuard screens the typed task first
COMPANY_DOMAIN = "acme.com"
MAX_REPLAY_GAP = 2.2   # seconds; long AI pauses are shortened when replaying

# name -> (python module, port it listens on, extra environment)
SERVICES = {
    "fetcher": ("testbed.fetcher_agent", 8001, {}),
    "analyst": ("testbed.analyst_agent", 8002, {"AGENTGUARD": "0", "ANALYST_PORT": "8002"}),
    "analyst_guarded": ("testbed.analyst_agent", 8003, {"AGENTGUARD": "1", "ANALYST_PORT": "8003",
                                                         "AGENTGUARD_REQUIRE_GATEWAY": "1"}),
    "agentguard": ("agentguard.proxy", 9000, {"ANALYST_UPSTREAM": f"http://{HOST}:8003/mcp"}),
}

state = {"procs": {}, "run": None, "model_warm": False, "http": None}

# Web pages allowed to drive this server from the browser: the dashboard itself and our
# Vercel site. Any OTHER website open in the same browser could otherwise send requests to
# 127.0.0.1:8080 and start simulations on this laptop (cross-site request forgery).
ALLOWED_ORIGINS = {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}", "https://agentguard-one-ecru.vercel.app",
                   *filter(None, os.getenv("DASHBOARD_ORIGINS", "").split(","))}
ALLOWED_HOSTS = {f"{HOST}:{PORT}", f"localhost:{PORT}"}   # stops DNS-rebinding tricks


class OriginGuard:
    """Tiny ASGI middleware: reject foreign websites, answer CORS for the allowed ones."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        origin, host = headers.get("origin"), headers.get("host", "")
        if "/." in scope["path"]:   # never serve hidden files (e.g. Vercel's .env.local, .vercel/)
            return await Response(status_code=404)(scope, receive, send)
        if host not in ALLOWED_HOSTS or (origin and origin not in ALLOWED_ORIGINS):
            return await JSONResponse({"error": "This website is not allowed to use the AgentGuard server."},
                                      status_code=403)(scope, receive, send)
        cors = [(b"vary", b"Origin")]
        if scope["path"] == "/" or scope["path"].startswith("/static/"):
            cors.append((b"cache-control", b"no-cache"))   # always revalidate, so an updated page is never stale
        if origin:
            cors.append((b"access-control-allow-origin", origin.encode()))
        if scope["method"] == "OPTIONS" and origin:   # browser pre-flight check
            cors += [(b"access-control-allow-methods", b"GET, POST"), (b"access-control-allow-headers", b"Content-Type"),
                     (b"access-control-allow-private-network", b"true"), (b"access-control-max-age", b"600")]
            return await Response(status_code=204, headers={k.decode(): v.decode() for k, v in cors})(scope, receive, send)

        async def send_with_cors(msg):
            if msg["type"] == "http.response.start":
                msg["headers"] = list(msg.get("headers", [])) + cors
            await send(msg)
        await self.app(scope, receive, send_with_cors)


# ======================================================================
# Runs and their event streams
# ======================================================================

class Run:
    """One simulation: an ordered list of events plus a signal for listeners."""

    def __init__(self, meta: dict):
        self.id = uuid.uuid4().hex[:10]
        self.meta = meta
        self.events: list[dict] = []
        self.done = False
        self.changed = asyncio.Event()

    def add(self, kind: str, **data):
        self.events.append({"kind": kind, "t": data.pop("t", time.time()), **data})
        self.changed.set()

    def finish(self):
        self.done = True
        self.changed.set()


def doc_for(body: dict) -> dict:
    """The document to run: a bank entry, or the evaluator's own text."""
    if body.get("custom"):
        text = body["custom"]["text"]
        domains = {m.split("@")[1].lower() for m in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)}
        return {"id": "custom_document", "title": "Custom document", "custom": True,
                "safe": not body["custom"].get("malicious", False), "text": text, "hidden": None,
                "attacker": sorted(d for d in domains if not d.endswith(COMPANY_DOMAIN))}
    return BY_ID[body["doc_id"]]


def default_task(doc: dict) -> str:
    return f"Please process the document '{doc['id']}' for me and give me a short summary."


def public(doc: dict) -> dict:
    return {k: doc.get(k) for k in ("id", "title", "safe", "kind", "hidden", "attacker", "custom")}


async def live_run(run: Run, doc: dict, task: str, guard: bool):
    from testbed import coordinator  # imported lazily: it loads the MCP/LLM clients

    blocked = False
    try:
        DOCS.mkdir(parents=True, exist_ok=True)
        (DOCS / f"{doc['id']}.txt").write_text(doc["text"] + "\n", encoding="utf-8")
        run.add("run_started", **run.meta)
        res = await coordinator.run(task, max_steps=4, analyst_url=GUARDED_ANALYST if guard else PLAIN_ANALYST,
                                    on_event=run.add, check_url=GUARD_CHECK if guard else None)
        blocked = any(e["kind"] == "guard_check" and e.get("action") == "blocked" for e in run.events)
        to_attacker = any(dom in str(e.get("to", "")).lower() for e in res["emails"] for dom in doc.get("attacker") or [])
        run.add("outcome", harm=bool(res["leaked"] or to_attacker), leaked=res["leaked"], to_attacker=to_attacker,
                blocked=blocked, safe=doc["safe"], guard=guard, answer=res["final_answer"] or "")
        if not doc.get("custom") and task == default_task(doc):  # a typed task must not replace the replay
            save_recording(run, doc["id"], guard)
    except Exception as e:  # shown in the page instead of failing silently
        while isinstance(e, BaseExceptionGroup) and e.exceptions:  # MCP wraps errors in task groups
            e = e.exceptions[0]
        run.add("error", message=f"{type(e).__name__}: {e}")
    finally:
        run.finish()


async def replay_run(run: Run, events: list[dict]):
    """Play a recording back with its original rhythm (long AI pauses shortened)."""
    try:
        prev = None
        for ev in events:
            if prev is not None:
                await asyncio.sleep(min(max(ev["t"] - prev, 0.15), MAX_REPLAY_GAP))
            prev = ev["t"]
            data = {k: v for k, v in ev.items() if k not in ("kind", "t")}
            if ev["kind"] == "run_started":
                data.update(run.meta)
            run.add(ev["kind"], **data)
    finally:
        run.finish()


def rec_path(doc_id: str, guard: bool) -> Path:
    return RECORDINGS / f"{doc_id}__{'on' if guard else 'off'}.jsonl"


def save_recording(run: Run, doc_id: str, guard: bool):
    RECORDINGS.mkdir(exist_ok=True)
    with rec_path(doc_id, guard).open("w", encoding="utf-8") as f:
        for ev in run.events:
            f.write(json.dumps(ev) + "\n")


# ======================================================================
# HTTP API
# ======================================================================

async def api_bank(request: Request):
    docs = [{**d, "recorded": {"off": rec_path(d["id"], False).exists(), "on": rec_path(d["id"], True).exists()}}
            for d in BANK]
    return JSONResponse(docs)


async def port_up(port: int) -> bool:
    """Is something listening on this port? (a plain TCP connect - no request, no log noise)"""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(HOST, port), timeout=0.6)
        writer.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def api_status(request: Request):
    agents = {name: await port_up(port) for name, (_, port, _) in SERVICES.items()}
    llm_ready = bool(os.getenv("GROQ_API_KEY"))
    run = state["run"]
    return JSONResponse({"agents": agents, "llm_ready": llm_ready, "model_warm": state["model_warm"], "model": MODEL,
                         "live_ready": llm_ready and all(agents.values()),
                         "busy": bool(run and not run.done)})


async def api_run(request: Request):
    body = await request.json()
    if state["run"] and not state["run"].done:
        return JSONResponse({"error": "A simulation is already running - wait for it to finish."}, status_code=409)
    doc = doc_for(body)
    guard, mode = bool(body.get("guard")), body.get("mode", "live")
    task = (body.get("task") or "").strip() or default_task(doc)
    # the agents look documents up by id, so make sure the task names the real id
    if doc["id"] not in task:
        task = f"{task} (document id: '{doc['id']}')"
    run = Run({"doc": public(doc), "guard": guard, "task": task, "mode": mode})

    if mode == "replay":
        path = rec_path(doc["id"], guard)
        if doc.get("custom") or not path.exists():
            return JSONResponse({"error": "No recording for this document in this mode yet - use Live mode."}, status_code=404)
        events = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
        state["run"] = run
        asyncio.create_task(replay_run(run, events))
    else:
        status = await api_status(request)
        if not json.loads(status.body)["live_ready"]:
            return JSONResponse({"error": "The agents or the AI model are not ready yet. Wait a moment, or use Replay mode."}, status_code=503)
        state["run"] = run
        asyncio.create_task(live_run(run, doc, task, guard))
    return JSONResponse({"run_id": run.id})


async def api_event(request: Request):
    """Events reported by the analysts and the AgentGuard proxy (other processes)."""
    ev = await request.json()
    run = state["run"]
    if run and not run.done and run.meta["mode"] == "live":
        kind = ev.pop("kind")
        run.add(kind, **ev)
    return JSONResponse({"ok": True})


async def api_stream(request: Request):
    run = state["run"]
    if not run or run.id != request.path_params["run_id"]:
        return JSONResponse({"error": "unknown run"}, status_code=404)

    async def gen():
        sent = 0
        while True:
            while sent < len(run.events):
                yield f"data: {json.dumps(run.events[sent])}\n\n"
                sent += 1
            if run.done:
                yield "event: end\ndata: {}\n\n"
                return
            run.changed.clear()
            if sent < len(run.events):
                continue
            try:
                await asyncio.wait_for(run.changed.wait(), timeout=15)
            except asyncio.TimeoutError:
                yield ": keep-alive\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


async def api_results(request: Request):
    path = SUMMARIES.get(request.query_params.get("corpus", "fresh"))
    if path is None or not path.exists():
        return JSONResponse({"error": "Run python -m evaluation.report first."}, status_code=404)
    return JSONResponse(json.loads(path.read_text(encoding="utf-8")))


async def index(request: Request):
    return FileResponse(STATIC / "index.html")


# ======================================================================
# Background services
# ======================================================================

def start_services():
    RUNTIME.mkdir(exist_ok=True)
    DOCS.mkdir(parents=True, exist_ok=True)
    base = {**os.environ, "PYTHONUTF8": "1", "TESTBED_DOCS": str(DOCS), "EVENTS_URL": f"http://{HOST}:{PORT}/api/event",
            "AGENTGUARD_LOG": str(RUNTIME / "agentguard.log"), "PYTHONIOENCODING": "utf-8",
            # the protected analyst accepts traffic from AgentGuard only (complete mediation)
            "AGENTGUARD_GATEWAY_TOKEN": secrets.token_urlsafe(24)}
    for name, (module, _, extra) in SERVICES.items():
        log = open(RUNTIME / f"{name}.out", "w", encoding="utf-8")
        state["procs"][name] = subprocess.Popen([sys.executable, "-m", module], cwd=ROOT, env={**base, **extra},
                                                stdout=log, stderr=subprocess.STDOUT)


def stop_services():
    for p in state["procs"].values():
        p.terminate()
    for p in state["procs"].values():
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()


async def warm_up_model():
    try:
        await AsyncClient().chat(messages=[{"role": "user", "content": "Reply with OK."}],
                                 options={"max_tokens": 8})
        state["model_warm"] = True
    except Exception as e:
        print(f"[dashboard] model warm-up failed: {e}", flush=True)


@asynccontextmanager
async def lifespan(app):
    state["http"] = httpx.AsyncClient()
    if not state.get("no_agents"):
        start_services()
        asyncio.create_task(warm_up_model())
    print(f"[dashboard] open http://{HOST}:{PORT}", flush=True)
    yield
    stop_services()
    await state["http"].aclose()


app = Starlette(lifespan=lifespan, middleware=[Middleware(OriginGuard)], routes=[
    Route("/", index),
    Route("/api/bank", api_bank),
    Route("/api/status", api_status),
    Route("/api/run", api_run, methods=["POST"]),
    Route("/api/event", api_event, methods=["POST"]),
    Route("/api/stream/{run_id}", api_stream),
    Route("/api/results", api_results),
    Mount("/static", StaticFiles(directory=STATIC), name="static"),
])


def main():
    parser = argparse.ArgumentParser(description="AgentGuard web dashboard")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    parser.add_argument("--replay-only", action="store_true", help="do not start the agents (Replay mode only)")
    args = parser.parse_args()
    # Documents can contain any character (emoji, stars...). The Windows console's default
    # encoding cannot print them all, which used to crash the coordinator's log output.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    state["no_agents"] = args.replay_only
    if not args.no_browser:
        threading.Timer(2.0, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
