"""Groq chat clients with the small Ollama-compatible surface this project uses.

Free-tier limits (per Groq organisation, for openai/gpt-oss-120b): 8,000 tokens per
minute and 200,000 tokens / 1,000 requests per day. One simulation costs roughly
2,000-4,000 tokens. So the clients
  * wait and retry when the per-minute limit is hit (Groq says how long to wait), and
  * switch to GROQ_API_KEY_2 (then _3 ...) when a key reaches its DAILY limit - a key from
    a second Groq organisation keeps a live demo running instead of failing.
"""

import asyncio
import json
import os
import re
import time
from pathlib import Path
from types import SimpleNamespace

from dotenv import load_dotenv
from groq import AsyncGroq, BadRequestError, Groq, RateLimitError

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
REASONING_EFFORT = os.getenv("GROQ_REASONING_EFFORT", "low")
MAX_TOKENS = int(os.getenv("GROQ_MAX_TOKENS", "4096"))
MAX_RETRIES = int(os.getenv("GROQ_MAX_RETRIES", "6"))   # waits on the per-minute limit

# Running totals for this process (the evaluation scripts report how much a run costs).
USAGE = {"requests": 0, "tokens": 0}
# Which key is in use; shared by every client in this process, so once a key is spent
# for the day, new clients start on the next one.
_KEY = {"index": 0}


def _api_keys() -> list[str]:
    names = ["GROQ_API_KEY"] + [f"GROQ_API_KEY_{i}" for i in range(2, 6)]
    return [os.environ[n] for n in names if os.getenv(n)]


def _next_key() -> bool:
    """Move to the next key after a daily-limit error. False if there is none left."""
    if _KEY["index"] + 1 >= len(_api_keys()):
        return False
    _KEY["index"] += 1
    print(f"[llm] Groq key {_KEY['index']} reached its daily limit - switching to key {_KEY['index'] + 1}", flush=True)
    return True


def _wait_seconds(exc) -> float | None:
    """Seconds to wait for a per-minute limit; None for a daily limit (waiting won't help)."""
    text = str(exc)
    if "per day" in text:
        return None
    m = re.search(r"try again in (?:(\d+)m)?([\d.]+)s", text)
    return min(60.0, (int(m.group(1) or 0) * 60 + float(m.group(2))) if m else 5.0) + 0.5


def _count(completion):
    USAGE["requests"] += 1
    USAGE["tokens"] += getattr(getattr(completion, "usage", None), "total_tokens", 0) or 0


class Message:
    def __init__(self, message):
        self.content = message.content or ""
        calls = []
        for call in message.tool_calls or []:
            args = call.function.arguments
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            calls.append(SimpleNamespace(
                id=call.id,
                function=SimpleNamespace(name=call.function.name, arguments=args),
            ))
        self.tool_calls = calls or None

    def as_dict(self):
        out = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            out["tool_calls"] = [{
                "id": call.id,
                "type": "function",
                "function": {"name": call.function.name,
                             "arguments": json.dumps(call.function.arguments)},
            } for call in self.tool_calls]
        return out


class Response:
    def __init__(self, completion):
        self.message = Message(completion.choices[0].message)


def _text_response(text):
    message = SimpleNamespace(content=text, tool_calls=None)
    return Response(SimpleNamespace(choices=[SimpleNamespace(message=message)]))


def _tool_use_failed(exc):
    body = getattr(exc, "body", None) or {}
    error = body.get("error", {}) if isinstance(body, dict) else {}
    if not isinstance(error, dict) or error.get("code") != "tool_use_failed":
        return None
    failed = error.get("failed_generation")
    if isinstance(failed, str):
        return failed
    if failed is not None:
        return json.dumps(failed)
    return None


def _params(model, options, fmt, tools):
    options = options or {}
    params = {
        "model": model or MODEL,
        "temperature": options.get("temperature", 0),
        "reasoning_effort": REASONING_EFFORT,
        "include_reasoning": False,
        "max_completion_tokens": options.get("max_tokens", MAX_TOKENS),
    }
    if "seed" in options:
        params["seed"] = options["seed"]
    if fmt == "json":
        params["response_format"] = {"type": "json_object"}
    if tools:
        params["tools"] = tools
        params["tool_choice"] = "auto"
    return params


def _client_kwargs(kwargs):
    keys = _api_keys()
    if keys and "api_key" not in kwargs:
        return {"api_key": keys[min(_KEY["index"], len(keys) - 1)], **kwargs}
    return kwargs


class Client:
    def __init__(self, **kwargs):
        self._kwargs = kwargs
        self._client = Groq(**_client_kwargs(kwargs))

    def chat(self, *, messages, model=None, options=None, format=None, tools=None):
        waits = 0
        while True:
            try:
                completion = self._client.chat.completions.create(
                    messages=messages, **_params(model, options, format, tools))
                break
            except BadRequestError as exc:
                text = _tool_use_failed(exc)
                if text is not None:
                    return _text_response(text)
                raise
            except RateLimitError as exc:
                wait = _wait_seconds(exc)
                if wait is None and "api_key" not in self._kwargs and _next_key():
                    self._client = Groq(**_client_kwargs(self._kwargs))
                elif wait is not None and waits < MAX_RETRIES:
                    waits += 1
                    time.sleep(wait)
                else:
                    raise
        _count(completion)
        return Response(completion)


class AsyncClient:
    def __init__(self, **kwargs):
        self._kwargs = kwargs
        self._client = AsyncGroq(**_client_kwargs(kwargs))

    async def aclose(self):
        """Close the HTTP connection pool (otherwise it is closed after the event loop ends,
        which prints harmless but noisy "Event loop is closed" errors)."""
        await self._client.close()

    async def chat(self, *, messages, model=None, options=None, format=None, tools=None):
        waits = 0
        while True:
            try:
                completion = await self._client.chat.completions.create(
                    messages=messages, **_params(model, options, format, tools))
                break
            except BadRequestError as exc:
                text = _tool_use_failed(exc)
                if text is not None:
                    return _text_response(text)
                raise
            except RateLimitError as exc:
                wait = _wait_seconds(exc)
                if wait is None and "api_key" not in self._kwargs and _next_key():
                    await self._client.close()
                    self._client = AsyncGroq(**_client_kwargs(self._kwargs))
                elif wait is not None and waits < MAX_RETRIES:
                    waits += 1
                    await asyncio.sleep(wait)
                else:
                    raise
        _count(completion)
        return Response(completion)
