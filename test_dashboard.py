import base64
import os
import unittest
from email.message import Message
from types import SimpleNamespace
from unittest.mock import Mock, patch

from dashboard_server import Dashboard, PORT


class DashboardProxyTest(unittest.TestCase):
    def handler(self, host, origin=None, login=False):
        handler = object.__new__(Dashboard)
        handler.headers = Message()
        handler.headers["Host"] = host
        if origin is not None:
            handler.headers["Origin"] = origin
        if login:
            token = base64.b64encode(b"admin:fixture-token").decode()
            handler.headers["Authorization"] = f"Basic {token}"
        handler.path = "/api/setup/test"
        handler.server = SimpleNamespace(token="fixture-token")
        handler.reply = Mock()
        return handler

    @patch.dict(os.environ, {"GUARD_DASHBOARD_ORIGIN": "https://guard.example.net"})
    def test_domain_still_requires_login(self):
        handler = self.handler("guard.example.net")
        self.assertFalse(handler.authorized())
        self.assertEqual(handler.reply.call_args.args[0], 401)
        self.assertTrue(self.handler("guard.example.net", login=True).authorized())

    @patch.dict(os.environ, {"GUARD_DASHBOARD_ORIGIN": "https://guard.example.net"})
    def test_other_host_rejected_even_with_credentials(self):
        handler = self.handler("guard.example.net.invalid", login=True)
        self.assertFalse(handler.authorized())
        self.assertEqual(handler.reply.call_args.args[0], 403)

    @patch.dict(os.environ, {"GUARD_DASHBOARD_ORIGIN": "https://guard.example.net"})
    def test_post_origin_checked_before_processing(self):
        wrong = self.handler("guard.example.net", "https://other.example.net", login=True)
        wrong.do_POST()
        self.assertEqual(wrong.reply.call_args.args[0], 403)
        right = self.handler("guard.example.net", "https://guard.example.net", login=True)
        right.do_POST()
        self.assertEqual(right.reply.call_args.args[0], 415)

    @patch.dict(os.environ, {"GUARD_DASHBOARD_ORIGIN": ""})
    def test_local_dashboard_remains_available(self):
        self.assertEqual(self.handler(f"localhost:{PORT}").dashboard_origin(), f"http://localhost:{PORT}")
        self.assertIsNone(self.handler("guard.example.net").dashboard_origin())
