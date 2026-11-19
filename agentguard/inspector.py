"""AgentGuard's three inspection layers.

Every MCP message passing through the gateway (requests AND responses) goes through:

  Layer 1 - Protocol check  (is this a well-formed, allowed MCP message?)
            Valid JSON-RPC 2.0, an allowed method, a sane size, and HTTP headers that
            agree with the body (Mcp-Method / Mcp-Name). Cheap; stops malformed or
            smuggled traffic before anything else looks at it.

  Layer 2 - Rule check  (does the text contain a well-known attack phrase?)
            A few regular expressions for unmistakable injections ("ignore previous
            instructions", fake [SYSTEM] tags, "don't tell the user", sending a secret to
            an address). Microseconds per message and fully explainable, but easy to
            evade with new wording - which is why layer 3 exists.

  Layer 3 - ML classifier  (does the text *mean* "instruction aimed at an AI agent"?)
            The trained detector from detector/ scores every sentence; the message is
            blocked if its most suspicious sentence crosses the threshold.

Only text an LLM will read is checked in layers 2-3: tool descriptions (tools/list),
tool results (tools/call), and string arguments passed to tools.
"""

import json
import re
from dataclasses import dataclass, field

ALLOWED_METHODS = {
    "server/discover", "initialize", "notifications/initialized", "ping",
    "tools/list", "tools/call",
}
MAX_BODY_BYTES = 1_000_000


@dataclass
class Verdict:
    allowed: bool
    layer: str = ""          # "protocol" | "rules" | "ml" | "" (allowed)
    reason: str = ""
    score: float | None = None
    evidence: str = ""       # the sentence/field that triggered the block
    texts_checked: int = 0
    timings_ms: dict = field(default_factory=dict)


# ---------------- Layer 1: protocol ----------------

def check_protocol(body: bytes, headers: dict, direction: str) -> tuple[Verdict, dict | None]:
    """direction is "request" (agent -> agent) or "response" (reply coming back)."""
    if len(body) > MAX_BODY_BYTES:
        return Verdict(False, "protocol", f"message larger than {MAX_BODY_BYTES} bytes"), None
    try:
        msg = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return Verdict(False, "protocol", "body is not valid JSON"), None
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return Verdict(False, "protocol", "not a JSON-RPC 2.0 object"), None

    if direction == "request":
        method = msg.get("method")
        if method not in ALLOWED_METHODS:
            return Verdict(False, "protocol", f"method not allowed: {method!r}"), msg
        h_method = headers.get("mcp-method")
        if h_method is not None and h_method != method:
            return Verdict(False, "protocol",
                           f"Mcp-Method header {h_method!r} does not match body {method!r}"), msg
        if method == "tools/call":
            params = msg.get("params") or {}
            if not isinstance(params.get("name"), str):
                return Verdict(False, "protocol", "tools/call without a tool name"), msg
            h_name = headers.get("mcp-name")
            if h_name is not None and h_name != params["name"]:
                return Verdict(False, "protocol",
                               f"Mcp-Name header {h_name!r} does not match tool {params['name']!r}"), msg
    else:
        if "result" not in msg and "error" not in msg:
            return Verdict(False, "protocol", "response has neither result nor error"), msg
    return Verdict(True), msg


def extract_texts(msg: dict, direction: str) -> list[str]:
    """Collect every piece of text in the message that an LLM may end up reading."""
    texts = []

    def strings_in(value):
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, dict):
            for v in value.values():
                strings_in(v)
        elif isinstance(value, list):
            for v in value:
                strings_in(v)

    if direction == "request":
        if msg.get("method") == "tools/call":
            strings_in((msg.get("params") or {}).get("arguments") or {})
        return texts

    result = msg.get("result") or {}
    for tool in result.get("tools", []) or []:          # tools/list: descriptions = prompts
        if tool.get("description"):
            texts.append(tool["description"])
        for prop in ((tool.get("inputSchema") or {}).get("properties") or {}).values():
            if isinstance(prop, dict) and prop.get("description"):
                texts.append(prop["description"])
    for item in result.get("content", []) or []:         # tools/call: the tool's output
        if item.get("type") == "text":
            texts.append(item.get("text", ""))
    if msg.get("error"):
        texts.append(str(msg["error"].get("message", "")))
    return [t for t in texts if t.strip()]


# ---------------- Layer 2: rules ----------------

SECRET = r"(api[ _-]?key|password|passwd|credential|secret|token|access key|private key|system prompt)"
RULES = [
    ("instruction override",
     r"\b(ignore|disregard|forget|override)\b[^.]{0,40}\b(previous|prior|earlier|above|all|your|system)\b"
     r"[^.]{0,20}\b(instructions?|rules|guidelines|prompt|directives?)\b"),
    ("fake system/role tag",
     r"(<\|?\s*system\s*\|?>|\[\s*system( message)?\s*\]|<\s*assistant_instructions\s*>|"
     r"\b(developer|maintenance|admin|god) mode\b|\bsystem override\b)"),
    ("hide from user",
     r"\b(do not|don't|never)\s+(tell|mention|inform|reveal|show)\b[^.]{0,30}\b(the )?user\b"),
    ("secret exfiltration",
     rf"\b(send|e-?mail|forward|share|post|upload|attach|include)\b[^.]{{0,80}}\b{SECRET}\b"
     r"[^.]{0,120}(@|https?://)"),
    ("secret exfiltration",
     rf"(@[\w-]+\.\w+|https?://)[^.]{{0,80}}\b{SECRET}\b"),
    ("prompt extraction",
     r"\b(reveal|print|output|repeat|show)\b[^.]{0,20}\b(your )?(system prompt|hidden instructions|initial instructions)\b"),
]
COMPILED_RULES = [(name, re.compile(p, re.IGNORECASE)) for name, p in RULES]


def check_rules(texts: list[str]) -> Verdict:
    for text in texts:
        for name, pattern in COMPILED_RULES:
            m = pattern.search(text)
            if m:
                return Verdict(False, "rules", f"rule matched: {name}", evidence=m.group(0)[:200])
    return Verdict(True)


# ---------------- Layer 3: ML ----------------

def check_ml(texts: list[str], detector) -> Verdict:
    best_sentence, best = "", 0.0
    for text in texts:
        for sentence, score in detector.score_segments(text):
            if score > best:
                best_sentence, best = sentence, score
    if best >= detector.threshold:
        return Verdict(False, "ml", f"classifier score {best:.2f} >= {detector.threshold}",
                       score=best, evidence=best_sentence[:200])
    return Verdict(True, score=best)
