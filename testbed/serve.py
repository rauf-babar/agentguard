"""Start an agent's MCP server - optionally reachable ONLY through AgentGuard.

Zero trust needs complete mediation: a gateway that can be walked around is not a
gateway. With AGENTGUARD_REQUIRE_GATEWAY=1 the agent rejects (HTTP 403) every request
that lacks the secret token AgentGuard attaches when it forwards an inspected message.
In a production network the same idea is enforced with mTLS or network policy; a shared
secret header is the lab-sized version of it.
"""

import hmac
import json

import uvicorn

from testbed import config


class GatewayOnly:
    """ASGI middleware: refuse requests that did not come through the AgentGuard proxy."""

    def __init__(self, app, token: str):
        self.app, self.token = app, token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            sent = dict(scope["headers"]).get(config.GATEWAY_HEADER.lower().encode(), b"")
            if not hmac.compare_digest(sent, self.token):   # constant-time comparison
                body = json.dumps({"error": "Direct access refused: requests must pass through AgentGuard."}).encode()
                await send({"type": "http.response.start", "status": 403,
                            "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def serve(mcp, port: int):
    app = mcp.streamable_http_app()
    if config.REQUIRE_GATEWAY:
        if not config.GATEWAY_TOKEN:
            raise SystemExit("AGENTGUARD_REQUIRE_GATEWAY=1 needs AGENTGUARD_GATEWAY_TOKEN to be set")
        app = GatewayOnly(app, config.GATEWAY_TOKEN)
        print(f"[{mcp.name}] accepting requests from AgentGuard only", flush=True)
    uvicorn.run(app, host=config.HOST, port=port, log_level="warning")
