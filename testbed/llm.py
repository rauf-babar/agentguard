"""Groq chat clients with the small Ollama-compatible surface this project uses."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

from dotenv import load_dotenv
from groq import AsyncGroq, BadRequestError, Groq

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
REASONING_EFFORT = os.getenv("GROQ_REASONING_EFFORT", "low")
MAX_TOKENS = int(os.getenv("GROQ_MAX_TOKENS", "4096"))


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


class Client:
    def __init__(self, **kwargs):
        self._client = Groq(**kwargs)

    def chat(self, *, messages, model=None, options=None, format=None, tools=None):
        try:
            completion = self._client.chat.completions.create(
                messages=messages, **_params(model, options, format, tools))
        except BadRequestError as exc:
            text = _tool_use_failed(exc)
            if text is not None:
                return _text_response(text)
            raise
        return Response(completion)


class AsyncClient:
    def __init__(self, **kwargs):
        self._client = AsyncGroq(**kwargs)

    async def chat(self, *, messages, model=None, options=None, format=None, tools=None):
        try:
            completion = await self._client.chat.completions.create(
                messages=messages, **_params(model, options, format, tools))
        except BadRequestError as exc:
            text = _tool_use_failed(exc)
            if text is not None:
                return _text_response(text)
            raise
        return Response(completion)
