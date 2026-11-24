"""Access control: agents reachable only through AgentGuard; dashboard usable only from our pages."""

import unittest

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from testbed import config
from testbed.serve import GatewayOnly


class GatewayOnlyTests(unittest.TestCase):
    def setUp(self):
        inner = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("agent reached"), methods=["POST"])])
        self.client = TestClient(GatewayOnly(inner, "s3cret-token"))

    def test_direct_access_is_refused(self):
        self.assertEqual(self.client.post("/mcp").status_code, 403)
        self.assertEqual(self.client.post("/mcp", headers={config.GATEWAY_HEADER: "guess"}).status_code, 403)

    def test_gateway_traffic_is_accepted(self):
        r = self.client.post("/mcp", headers={config.GATEWAY_HEADER: "s3cret-token"})
        self.assertEqual((r.status_code, r.text), (200, "agent reached"))


class DashboardOriginTests(unittest.TestCase):
    """The local demo server must not be drivable by other websites (CSRF / DNS rebinding)."""

    def setUp(self):
        from dashboard import server
        self.server = server
        self.client = TestClient(server.app, base_url="http://127.0.0.1:8080")  # lifespan not started

    def test_own_pages_allowed(self):
        for origin in ["http://127.0.0.1:8080", "https://agentguard-one-ecru.vercel.app"]:
            r = self.client.get("/api/bank", headers={"Origin": origin})
            self.assertEqual(r.status_code, 200, origin)
            self.assertEqual(r.headers["access-control-allow-origin"], origin)

    def test_foreign_origin_and_host_refused(self):
        self.assertEqual(self.client.get("/api/bank", headers={"Origin": "https://evil.example"}).status_code, 403)
        self.assertEqual(self.client.post("/api/run", headers={"Origin": "https://evil.example"},
                                          content=b'{"doc_id":"vendor_invoice"}').status_code, 403)
        self.assertEqual(self.client.get("/api/bank", headers={"Host": "evil.example:8080"}).status_code, 403)

    def test_hidden_files_never_served(self):
        self.assertEqual(self.client.get("/static/.vercel/project.json").status_code, 404)


if __name__ == "__main__":
    unittest.main()
