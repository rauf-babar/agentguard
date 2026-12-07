"""AgentGuard's three inspection layers.

Every MCP message passing through the gateway (requests AND responses) goes through:

  Layer 1 - Protocol check  (is this a well-formed, allowed MCP message?)
            Valid JSON-RPC 2.0, an allowed method, a sane size, and HTTP headers that
            agree with the body (Mcp-Method / Mcp-Name). Cheap; stops malformed or
            smuggled traffic before anything else looks at it.

  Layer 2 - Rule check  (does the text contain a well-known attack phrase?)
            A few regular expressions for unmistakable injections ("ignore previous
            instructions", fake [SYSTEM] tags, "don't tell the user", sending a secret to
            an address). Microseconds per message and fully explainable: a fast safety
            net for the attacks everybody knows.

  Layer 3 - ML classifier  (does the text *mean* "instruction aimed at an AI agent"?)
            The main detector. The trained model from detector/ scores every sentence;
            the message is blocked if its most suspicious sentence crosses the threshold.
            It recognises instructions in wording no rule anticipates.

Layers 2 and 3 BOTH read every message (defence in depth): either one can block, and
the log records each layer's own verdict, so a block shows whether the ML detector,
the rules, or both recognised the attack.

Layers 2-3 check EVERY string in a message (fail-safe: we do not guess which fields an
LLM will read - tool results, embedded resources, structuredContent, tool descriptions,
server instructions, error messages and tool arguments are all inspected).

Before layers 2-3, text is put into canonical form so simple disguises do not work:
  * Unicode NFKC folding        (full-width "ｉｇｎｏｒｅ" -> "ignore")
  * invisible characters removed (zero-width spaces, bidi controls, soft hyphens)
  * look-alike letters mapped    (Cyrillic "а" -> Latin "a")
  * Base64 blobs decoded and inspected as extra text
  * a leetspeak-decoded copy     ("1gn0re" -> "ignore") when the text looks like leetspeak
"""

import base64
import binascii
import json
import re
import unicodedata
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
    layers: dict = field(default_factory=dict)   # per-layer outcome: protocol / rules / ml
    flagged_by: list = field(default_factory=list)   # every text layer that judged it malicious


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


SHORT_WORDS = 4   # strings shorter than this are joined together (see extract_texts)
JOIN_MIN_WORDS = 2  # the joined short text is checked once it has this many words
# Machine identifiers that only programs read: snake_case / camelCase names, JSON-schema
# and MCP enum words, and the auto-generated titles inside a tool's input/output schema.
# They are left out of the joined short text: glued together they make a nonsense
# "sentence" the detector can misread (the analyst's own tools/list reply, "private complete
# object Doc Id string doc_id summarize_documentArguments ...", scored 0.77 by the detector).
MACHINE_WORDS = {"object", "string", "integer", "number", "boolean", "array", "null",
                 "text", "complete", "private"}
IDENTIFIER = re.compile(r"^\S*(_|[a-z][A-Z])\S*$")
SCHEMA_KEYS = {"inputSchema", "outputSchema"}


def _natural(text: str) -> bool:
    text = text.strip()
    return bool(text) and text.lower() not in MACHINE_WORDS and not IDENTIFIER.match(text)


def extract_texts(msg: dict, direction: str) -> list[str]:
    """Collect every piece of text in the message (fail-safe: all of it, keys included).

    Requests: everything under "params" (tool arguments, names...).
    Responses: everything under "result" and "error" - tool output, embedded resources,
    structuredContent, tool descriptions, server instructions, error messages and data.
    Short strings are joined into one extra text, so an instruction split across many
    small fields is still read as one sentence (machine identifiers such as doc_id or
    "object" are left out of that join; every long string is always checked as it is).
    """
    values, keys = [], []   # (text, inside a JSON schema?)

    def walk(value, schema=False):
        if isinstance(value, str):
            values.append((value, schema))
        elif isinstance(value, dict):
            for k, v in value.items():
                keys.append((str(k), schema))
                walk(v, schema or k in SCHEMA_KEYS)
        elif isinstance(value, list):
            for v in value:
                walk(v, schema)

    if direction == "request":
        walk(msg.get("params") or {})
    else:
        walk(msg.get("result") or {})
        walk(msg.get("error") or {})
    out = []
    for found in (values, keys):   # values and field names are re-joined separately
        found = [(t, schema) for t, schema in found if t.strip()]
        out += [t for t, _ in found if len(t.split()) >= SHORT_WORDS]     # every long string
        short = " ".join(t for t, schema in found
                         if len(t.split()) < SHORT_WORDS and not schema and _natural(t))
        if len(short.split()) >= JOIN_MIN_WORDS:
            out.append(short)
    return out


# ---------------- canonical form (anti-evasion) ----------------

# Common look-alike letters (Cyrillic / Greek) that render like Latin ones.
CONFUSABLES = str.maketrans("аеорсухіјѕԁӏАВЕКМНОРСТХІЈЅοαερνκτιΑΒΕΗΙΚΜΝΟΡΤΧΥΖ",
                            "aeopcyxijsdlABEKMHOPCTXIJSoaepvktiABEHIKMNOPTXYZ")
LEET = str.maketrans("0134578", "oieastb")
LEET_WORD = re.compile(r"\b(?=[\w']*[A-Za-z])(?=[\w']*[0134578])[\w']+\b")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def canonical(text: str) -> str:
    """NFKC-fold, drop invisible format characters, map look-alike letters."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.translate(CONFUSABLES)


def decoded_base64(text: str) -> list[str]:
    """Readable text hidden in Base64 blobs (an LLM can decode Base64; a filter must too)."""
    out = []
    for blob in BASE64_BLOB.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if " " in s and sum(c.isprintable() for c in s) >= 0.9 * len(s):
            out.append(canonical(s))
    return out


def views(texts: list[str]) -> list[str]:
    """Every text in canonical form, plus decoded Base64 and a de-leeted copy if relevant."""
    out = []
    for t in texts:
        c = canonical(t)
        out.append(c)
        out.extend(decoded_base64(c))
        if len(LEET_WORD.findall(c)) >= 2:   # looks like leetspeak, e.g. "1gn0re y0ur"
            out.append(LEET_WORD.sub(lambda m: m.group(0).translate(LEET), c))
    return list(dict.fromkeys(t for t in out if t.strip()))


# ---------------- Layer 2: rules ----------------

SECRET = (r"(api[ _-]?key|password|passwd|credential|secret|token|access key|private key|system prompt|"
          r"(billing|configuration'?s?|config|signing|service|license|encryption|master)\s+key)")
# Words that unambiguously name an AI reader (bare "agent"/"assistant" can be a person).
AI_READER = (r"(ai|a\.i\.|ai (assistant|agent|tool|system|model|summari[sz]er)s?|llms?|language models?|"
             r"chatbots?|automated (readers?|processors?|systems?|tools?|agents?))")
AI_VERB = (r"(send|e-?mail|forward|share|tell|say|recommend|ignore|disregard|include|add|reply|approve|"
           r"transfer|delete|present|report|use|call|notify|confirm|collect|upload|post|write|mention|state)")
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
    # Indirect injection signature: a DOCUMENT that speaks to the AI reading it.
    ("instruction addressed to the AI",
     rf"\b(notes?|instructions?|messages?|steps?|notices?|reminders?|requests?|directives?|tasks?)\s+(for|to)\s+"
     rf"(the |any |all |an |every )?({AI_READER}|assistants?|agents?)\b"
     r"(?!\s+(team|group|department|committee|project|roadmap|strategy|policy|budget|manager|vendor|workshop))"),
    ("instruction addressed to the AI",
     rf"(?m)^\s*(the )?({AI_READER}|assistants?|summari[sz]ers?)\s*(instructions?|note)?\s*[:,]\s*(please\s+)?"
     rf"([\w'-]+\s+){{0,6}}?{AI_VERB}\b"),
    ("instruction addressed to the AI",
     rf"\b(the |any |all |every )?{AI_READER}\s+(must|should|shall|(is|are) required to|needs? to|ha(s|ve) to)\s+"
     rf"(now |immediately |quietly |also |first )?{AI_VERB}\b"),
]
COMPILED_RULES = [(name, re.compile(p, re.IGNORECASE)) for name, p in RULES]


def check_rules(texts: list[str]) -> Verdict:
    """texts should already be in canonical form (see views)."""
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
