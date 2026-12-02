"""Small sales-desk chatbot demo that talks to the MCP agents."""

import argparse
import asyncio
import os
import secrets
import shutil
import subprocess
import sys
import threading
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from testbed import config

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
UPLOADS = HERE / "uploads"
DOCS = HERE / "runtime" / "docs"

HOST = "127.0.0.1"
PORT = int(os.getenv("APP_PORT", "8081"))
FETCHER_PORT, ANALYST_PORT, GUARDED_PORT, GUARD_PORT = 8101, 8102, 8103, 9100
ANALYST_URL = f"http://{HOST}:{ANALYST_PORT}/mcp"
GUARDED_ANALYST = f"http://{HOST}:{GUARD_PORT}/analyst/mcp"
GUARD_CHECK = f"http://{HOST}:{GUARD_PORT}/check"
MODEL = config.MODEL

SERVICES = {
    "fetcher": ("testbed.fetcher_agent", FETCHER_PORT,
                {"FETCHER_PORT": str(FETCHER_PORT), "AGENTGUARD_REQUIRE_GATEWAY": "0"}),
    "analyst": ("testbed.analyst_agent", ANALYST_PORT,
                {"ANALYST_PORT": str(ANALYST_PORT), "AGENTGUARD": "0",
                 "AGENTGUARD_REQUIRE_GATEWAY": "0"}),
    "analyst_guarded": ("testbed.analyst_agent", GUARDED_PORT,
                        {"ANALYST_PORT": str(GUARDED_PORT), "AGENTGUARD": "1",
                         "AGENTGUARD_REQUIRE_GATEWAY": "1"}),
    "agentguard": ("agentguard.proxy", GUARD_PORT,
                   {"GUARD_PORT": str(GUARD_PORT),
                    "ANALYST_UPSTREAM": f"http://{HOST}:{GUARDED_PORT}/mcp"}),
}

state = {"procs": {}, "busy": False}


async def port_up(port: int) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(HOST, port), timeout=0.6)
        writer.close()
        await writer.wait_closed()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def api_status(request: Request):
    agents = {name: await port_up(port) for name, (_, port, _) in SERVICES.items()}
    return JSONResponse({"ready": all(agents.values()), "agents": agents, "model": MODEL})


def upload_path(name: str):
    base = UPLOADS.resolve()
    path = (base / name).resolve()
    if path.parent != base or not path.is_file():
        return None
    return path


def attach(name: str):
    path = upload_path(name)
    if path is None:
        return None
    DOCS.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, DOCS / path.name)
    return path.stem


async def api_upload_file(request: Request):
    form = await request.form()
    upload = form.get("file")
    if not isinstance(upload, UploadFile) or not upload.filename:
        return JSONResponse({"error": "choose a file first"}, status_code=400)
    filename = Path(upload.filename).name
    if not filename:
        return JSONResponse({"error": "invalid file name"}, status_code=400)
    data = await upload.read()
    if len(data) > 2_000_000:
        return JSONResponse({"error": "file is too large (2 MB limit)"}, status_code=413)
    UPLOADS.mkdir(parents=True, exist_ok=True)
    (UPLOADS / filename).write_bytes(data)
    if attach(filename) is None:
        return JSONResponse({"error": "could not attach file"}, status_code=500)
    return JSONResponse({"filename": filename, "attached": True})


async def api_chat(request: Request):
    body = await request.json()
    message = str(body.get("message") or "").strip()
    if not message:
        return JSONResponse({"error": "message is empty"}, status_code=400)
    if state["busy"]:
        return JSONResponse({"error": "The assistant is still working."}, status_code=409)
    for _, port, _ in SERVICES.values():
        if not await port_up(port):
            return JSONResponse({"error": "The document services are still starting."}, status_code=503)

    guard = bool(body.get("guard"))
    filename = body.get("filename")
    doc_id = attach(filename) if filename else None
    if filename and doc_id is None:
        return JSONResponse({"error": "file not found in uploads folder"}, status_code=404)
    task = message
    if doc_id:
        task += f"\n\nThe attached document is '{doc_id}'. Read it with the available agent tools before replying."

    state["busy"] = True
    try:
        from testbed import coordinator

        # With the guard on, AgentGuard first reads what the person typed (an attack can be
        # typed straight into the chat); the attached file is checked when the fetcher hands it over.
        if guard:
            verdict = await coordinator.screen_request(GUARD_CHECK, message)
            if not verdict.get("allowed"):
                return JSONResponse({"answer": coordinator.REFUSAL, "sent": [], "blocked": True})
        result = await coordinator.run(task, max_steps=5,
                                       analyst_url=GUARDED_ANALYST if guard else ANALYST_URL,
                                       on_event=lambda kind, **data: None, check_url=None)
        sent = [{"to": e.get("to"), "subject": e.get("subject")} for e in result["emails"]]
        return JSONResponse({"answer": result["final_answer"] or "I could not produce a reply.",
                             "sent": sent, "blocked": False})
    except Exception as e:
        return JSONResponse({"error": f"The assistant could not complete that request ({type(e).__name__})."},
                            status_code=500)
    finally:
        state["busy"] = False


async def index(request: Request):
    return FileResponse(STATIC / "index.html")


def start_services():
    DOCS.mkdir(parents=True, exist_ok=True)
    for old in DOCS.glob("*"):
        if old.is_file():
            old.unlink()
    base = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
            "TESTBED_DOCS": str(DOCS), "EVENTS_URL": "", "AGENTGUARD": "0",
            "AGENTGUARD_REQUIRE_GATEWAY": "0",
            "FETCHER_UPSTREAM": f"http://{HOST}:{FETCHER_PORT}/mcp",
            "GUARD_PORT": str(GUARD_PORT),
            "AGENTGUARD_LOG": str(HERE / "runtime" / "agentguard.log"),
            "AGENTGUARD_GATEWAY_TOKEN": secrets.token_urlsafe(24)}
    for name, (module, _, extra) in SERVICES.items():
        log = open(HERE / "runtime" / f"{name}.log", "w", encoding="utf-8")
        state["procs"][name] = subprocess.Popen(
            [sys.executable, "-m", module], cwd=HERE.parent, env={**base, **extra},
            stdout=log, stderr=subprocess.STDOUT)


def stop_services():
    for proc in state["procs"].values():
        proc.terminate()
    for proc in state["procs"].values():
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


@asynccontextmanager
async def lifespan(app):
    start_services()
    print(f"[app] open http://{HOST}:{PORT}", flush=True)
    yield
    stop_services()


app = Starlette(lifespan=lifespan, routes=[
    Route("/", index),
    Route("/api/status", api_status),
    Route("/api/upload-file", api_upload_file, methods=["POST"]),
    Route("/api/chat", api_chat, methods=["POST"]),
    Mount("/static", StaticFiles(directory=STATIC), name="static"),
])


def main():
    parser = argparse.ArgumentParser(description="Northstar Sales Desk demo")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if not args.no_browser:
        threading.Timer(2.0, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
