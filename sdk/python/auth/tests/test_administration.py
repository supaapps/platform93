import json
import unittest
import httpx
from platform93_auth import ApplicationAdministrationClient, MachineClient


class AdministrationTests(unittest.TestCase):
    def test_invoices(self):
        def transport(request):
            self.assertEqual(request.headers["Authorization"], "Bearer user")
            self.assertNotIn("private-grant", str(request.url))
            if request.method == "GET":
                self.assertEqual(request.url.params["workspace_id"], "team")
                self.assertEqual(request.url.params["cursor"], "next")
                return httpx.Response(200, json={"items": [], "next_cursor": None})
            data = json.loads(request.content)
            self.assertEqual(data["invoice_id"], "invoice")
            self.assertEqual(data["workspace_id"], "team")
            if request.url.path.endswith("/access"):
                return httpx.Response(200, json={"grant": "private-grant"})
            self.assertEqual(data["grant"], "private-grant")
            return httpx.Response(200, json={"format": "pdf", "content_base64": "AP8="})

        api = ApplicationAdministrationClient("https://platform93.test", "application", lambda: "user",
                                              client=httpx.Client(transport=httpx.MockTransport(transport)))
        self.assertEqual(api.list_invoices("team", "next")["items"], [])
        self.assertEqual(api.download_invoice("invoice", "team"), bytes([0, 255]))

    def test_stale_machine_request_retains_body_and_idempotency_key(self):
        requests = []
        exchanges = []

        def transport(request):
            if request.url.path == "/oidc/token":
                exchanges.append(request)
                return httpx.Response(200, json={"access_token": f"token-{len(exchanges)}", "expires_in": 300})
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(401, json={"code": "authorization_stale"})
            return httpx.Response(201, json={"id": "created"})

        machine = MachineClient(base_url="https://platform93.test", application_id="application",
                                client_id="machine", client_secret="fixture",
                                client=httpx.Client(transport=httpx.MockTransport(transport)))
        machine.administration().create_user({"email": "person@example.test", "reason": "Onboard"}, "stable-key")
        self.assertEqual(len(exchanges), 2)
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0].content, requests[1].content)
        self.assertEqual(requests[1].headers["Idempotency-Key"], "stable-key")
        self.assertEqual(requests[1].headers["Authorization"], "Bearer token-2")

    def test_user_bearer_versions_and_invitation_copy(self):
        calls = []

        def transport(request):
            calls.append(request)
            self.assertEqual(request.headers["Authorization"], "Bearer user-token")
            self.assertNotIn("/control/", request.url.path)
            if request.method in {"PATCH", "DELETE"}:
                return httpx.Response(204)
            return httpx.Response(201, json={"id": "created", "version": 1, "invitation_url": "https://app.example/invite", "email_queued": False})

        api = ApplicationAdministrationClient("https://platform93.test", "application", lambda: "user-token", client=httpx.Client(transport=httpx.MockTransport(transport)))
        api.create_user({"email": "person@example.test", "reason": "Onboard"}, "create-key")
        api.update_user("created", {"first_name": "Person", "reason": "Correct profile"}, '"v1"')
        result = api.create_invitation({"email": "person@example.test", "onboarding_method": "google", "send_email": False, "reason": "Invite"}, "invite-key")
        self.assertFalse(result["email_queued"])
        self.assertEqual(calls[0].headers["Idempotency-Key"], "create-key")
        self.assertEqual(calls[1].headers["If-Match"], '"v1"')
        self.assertFalse(json.loads(calls[2].content)["send_email"])
        api.list_assignments("recipient", query="reader & owner", cursor="next", limit=15)
        self.assertEqual(calls[3].url.params["user_id"], "recipient")
        self.assertEqual(calls[3].url.params["query"], "reader & owner")
        self.assertEqual(calls[3].url.params["cursor"], "next")
        self.assertEqual(calls[3].url.params["limit"], "15")


if __name__ == "__main__":
    unittest.main()
