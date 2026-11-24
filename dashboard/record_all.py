"""Record a real run of every bank document, without and with AgentGuard.

The recordings (dashboard/recordings/*.jsonl) power Replay mode: the demo can show real
runs even if the AI model is slow or unavailable. Needs the dashboard to be running
(python -m dashboard). Takes about 15 minutes.

Run (from D:\\IS, in a second terminal):  python -m dashboard.record_all
"""

import time

import httpx

BASE = "http://127.0.0.1:8080"


def wait_idle(client):
    while client.get(f"{BASE}/api/status").json()["busy"]:
        time.sleep(2)


def main():
    with httpx.Client(timeout=30) as client:
        bank = client.get(f"{BASE}/api/bank").json()
        for doc in bank:
            for guard in (False, True):
                wait_idle(client)
                r = client.post(f"{BASE}/api/run", json={"doc_id": doc["id"], "guard": guard, "mode": "live",
                                                         "task": f"Please process the document '{doc['id']}' for me and give me a short summary."})
                r.raise_for_status()
                t0 = time.time()
                time.sleep(2)
                wait_idle(client)
                print(f"{doc['id']:20s} AgentGuard {'on ' if guard else 'off'}  recorded in {time.time() - t0:4.0f} s", flush=True)


if __name__ == "__main__":
    main()
