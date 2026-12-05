# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

import json
from unittest.mock import patch

import httpx
from django.test import SimpleTestCase
from mcp.server.fastmcp.exceptions import ToolError

from . import server

TOKEN = "made-up-token"


class ServerTests(SimpleTestCase):
    def setUp(self):
        self.requests = []
        self.answers = {}  # path -> (status, data), or an exception to raise

        def handle(request):
            self.requests.append(request)
            answer = self.answers[request.url.path]
            if isinstance(answer, Exception):
                raise answer
            status, data = answer
            if isinstance(data, str):
                return httpx.Response(status, text=data)
            return httpx.Response(status, json=data)

        real_client = httpx.AsyncClient

        def client(**options):
            # Every request goes to handle(), so nothing reaches the network
            self.client_options = options
            return real_client(transport=httpx.MockTransport(handle), **options)

        for target, value in (
            ("httpx.AsyncClient", client),
            ("API_TOKEN", TOKEN),
            ("API_URL", "http://api.test"),
        ):
            patcher = patch(f"mcp_server.server.{target}", value)
            patcher.start()
            self.addCleanup(patcher.stop)

    async def test_list_assets_sends_the_token(self):
        self.answers["/api/assets/"] = (200, [{"id": 1}])
        self.assertEqual(json.loads(await server.list_assets()), [{"id": 1}])
        request = self.requests[0]
        self.assertEqual(request.headers["Authorization"], f"Token {TOKEN}")
        self.assertEqual((request.method, request.url.host), ("GET", "api.test"))

    async def test_get_exposure(self):
        self.answers["/api/assets/3/"] = (200, {"id": 3})
        self.assertEqual(json.loads(await server.get_exposure(3)), {"id": 3})
        self.assertEqual(self.requests[0].method, "GET")

    async def test_list_exploited_vulns_asks_for_kev_only(self):
        self.answers["/api/findings/"] = (200, [])
        self.assertEqual(json.loads(await server.list_exploited_vulns()), [])
        self.assertEqual(self.requests[0].url.params["kev"], "true")

    async def test_check_asset_posts_and_waits_longer(self):
        self.answers["/api/assets/3/check/"] = (200, {"created": True})
        await server.check_asset(3)
        self.assertEqual(self.requests[0].method, "POST")
        self.assertEqual(self.requests[0].extensions["timeout"]["read"], 180)

    async def test_other_tools_wait_15_seconds(self):
        self.answers["/api/assets/"] = (200, [])
        await server.list_assets()
        self.assertEqual(self.requests[0].extensions["timeout"]["read"], 15)

    async def test_proxies_from_the_environment_are_ignored(self):
        self.answers["/api/assets/"] = (200, [])
        await server.list_assets()
        self.assertIs(self.client_options["trust_env"], False)

    async def test_check_timeout_says_it_may_still_finish(self):
        self.answers["/api/assets/3/check/"] = httpx.ReadTimeout("slow")
        self.assertIn("may still finish", await server.check_asset(3))
        self.answers["/api/assets/3/"] = httpx.ReadTimeout("slow")
        self.assertNotIn("may still finish", await server.get_exposure(3))

    async def test_get_changes_for_one_asset(self):
        self.answers["/api/assets/3/changes/"] = (200, {"compared": True})
        await server.get_changes(days=30, asset_id=3)
        self.assertEqual(self.requests[0].url.params["days"], "30")

    async def test_get_changes_for_every_asset(self):
        self.answers["/api/assets/"] = (
            200,
            [{"id": 1, "value": "a.example"}, {"id": 2, "value": "b.example"}],
        )
        self.answers["/api/assets/1/changes/"] = (200, {"compared": True})
        self.answers["/api/assets/2/changes/"] = (404, {"detail": "gone"})
        results = json.loads(await server.get_changes())
        self.assertEqual(results[0]["changes"], {"compared": True})
        self.assertEqual(results[0]["asset"], "a.example")
        self.assertIn("Error 404", results[1]["error"])
        self.assertEqual(self.requests[1].url.params["days"], "7")

    async def test_get_changes_with_an_odd_asset_list(self):
        for data in ({}, None, "text", [1], [{"id": 1}], [{"value": "a.example"}]):
            with self.subTest(data):
                self.answers["/api/assets/"] = (200, json.dumps(data))
                self.assertIn("wasn't a list of assets", await server.get_changes())

    async def test_get_changes_refuses_bad_days(self):
        for days in (0, -1, 366):
            with self.subTest(days):
                with self.assertRaises(ToolError):
                    await server.mcp.call_tool("get_changes", {"days": days})
        self.assertEqual(self.requests, [])

    async def test_refusals_give_the_api_reason(self):
        self.answers["/api/assets/3/check/"] = (400, {"error": "Verify it first."})
        self.assertEqual(await server.check_asset(3), "Error 400: Verify it first.")

    async def test_other_errors_are_clear(self):
        for status, data, expected in (
            (401, {"detail": "Invalid token."}, "ATTACKSURFACE_API_TOKEN"),
            (404, {"detail": "x"}, "isn't yours"),
            (500, "<h1>Server Error</h1>", "Error 500: the API gave no reason"),
            (502, [1], "Error 502: the API gave no reason"),
            (302, "", "Error 302"),
            (200, "<html>", "wasn't valid JSON"),
        ):
            with self.subTest(status):
                self.answers["/api/assets/"] = (status, data)
                for tool in (server.list_assets, server.get_changes):
                    self.assertIn(expected, await tool())

    async def test_network_problems_never_raise_or_show_the_token(self):
        for problem, expected in (
            (httpx.ReadTimeout("slow"), "did not answer within 15 seconds"),
            (httpx.ConnectError("down"), "Is it running?"),
        ):
            with self.subTest(problem):
                self.answers["/api/assets/"] = problem
                answer = await server.list_assets()
                self.assertIn(expected, answer)
                self.assertNotIn(TOKEN, answer)

    async def test_the_five_tools_and_which_are_read_only(self):
        tools = {tool.name: tool for tool in await server.mcp.list_tools()}
        read_only = {
            name
            for name, tool in tools.items()
            if tool.annotations and tool.annotations.readOnlyHint
        }
        self.assertEqual(
            read_only,
            {"list_assets", "get_exposure", "get_changes", "list_exploited_vulns"},
        )
        self.assertEqual(set(tools) - read_only, {"check_asset"})
        for tool in tools.values():
            self.assertTrue(tool.description)
            self.assertNotIn("token", tool.inputSchema["properties"])

    async def test_read_only_tools_only_send_get(self):
        self.answers = {
            "/api/assets/": (200, [{"id": 1, "value": "a.example"}]),
            "/api/assets/1/": (200, {}),
            "/api/assets/1/changes/": (200, {}),
            "/api/findings/": (200, []),
        }
        await server.list_assets()
        await server.get_exposure(1)
        await server.get_changes()
        await server.list_exploited_vulns()
        self.assertEqual({request.method for request in self.requests}, {"GET"})


class SettingTests(SimpleTestCase):
    def test_missing_or_blank_settings_use_the_default(self):
        for value in (None, "", "   "):
            with self.subTest(value=value):
                environment = {} if value is None else {"MADE_UP_SETTING": value}
                with patch.dict("os.environ", environment, clear=True):
                    self.assertEqual(server.setting("MADE_UP_SETTING", "default"), "default")

    def test_a_setting_is_trimmed(self):
        with patch.dict("os.environ", {"MADE_UP_SETTING": " http://a.test "}, clear=True):
            self.assertEqual(server.setting("MADE_UP_SETTING", "default"), "http://a.test")
