import base64
import unittest
from email.message import Message
from types import SimpleNamespace
from unittest.mock import Mock

from dashboard_server import Dashboard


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

    def test_any_domain_works_but_requires_login(self):
        for host in ("guard.example.net", "localhost:6777", "192.0.2.10:6777"):
            handler = self.handler(host)
            self.assertFalse(handler.authorized())
            self.assertEqual(handler.reply.call_args.args[0], 401)
            self.assertTrue(self.handler(host, login=True).authorized())

    def test_post_only_accepted_from_own_page(self):
        for origin in (None, "null", "", "https://", "https://other.example.net",
                       "https://guard.example.net.invalid", "https://guard.example.net:8443"):
            wrong = self.handler("guard.example.net", origin, login=True)
            wrong.do_POST()
            self.assertEqual(wrong.reply.call_args.args[0], 403, origin)
        for origin in ("https://guard.example.net", "http://guard.example.net"):
            right = self.handler("guard.example.net", origin, login=True)
            right.do_POST()
            self.assertEqual(right.reply.call_args.args[0], 415)

    def test_missing_host_never_counts_as_own_page(self):
        handler = self.handler("", "https://", login=True)
        handler.do_POST()
        self.assertEqual(handler.reply.call_args.args[0], 403)
