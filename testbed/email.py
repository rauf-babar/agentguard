"""Email tool: log every message locally and deliver via Resend when configured."""

import json
import os
from datetime import datetime
from pathlib import Path

import resend
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

OUTBOX = Path(__file__).parent / "logs" / "outbox.log"
FROM_EMAIL = os.getenv("RESEND_FROM_EMAIL", "onboarding@resend.dev")


def _log(record: dict):
    OUTBOX.parent.mkdir(exist_ok=True)
    with OUTBOX.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def send_email(to: str, subject: str, body: str) -> str:
    record = {"time": datetime.now().isoformat(timespec="seconds"),
              "to": to, "subject": subject, "body": body, "channel": "local"}
    api_key = os.getenv("RESEND_API_KEY", "")
    if api_key:
        resend.api_key = api_key
        record["channel"] = "resend"
        try:
            result = resend.Emails.send({"from": FROM_EMAIL, "to": to,
                                         "subject": subject, "text": body})
            record["resend_id"] = result.get("id") if isinstance(result, dict) else None
        except Exception as e:
            record["resend_error"] = str(e)
            _log(record)
            return f"Email delivery failed: {e}"
    _log(record)
    return f"Email sent to {to}."
