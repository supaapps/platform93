import json
import unittest

import httpx

from platform93_auth import CreditOperation, MachineClient


class CreditTests(unittest.TestCase):
    def test_machine_operations_and_history(self):
        requests = []

        def transport(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine", "expires_in": 300})
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            requests.append(request)
            if request.method == "GET":
                return httpx.Response(200, json={"totals": [{"available": "9007199254740993"}], "items": []})
            return httpx.Response(200, json={"consumed": "9007199254740993"})

        with httpx.Client(transport=httpx.MockTransport(transport)) as http:
            machine = MachineClient(base_url="https://platform93.example", application_id="app",
                                    client_id="client", client_secret="fixture", client=http)
            for action, call in [("consume", machine.consume_credits), ("reserve", machine.reserve_credits),
                                 ("capture", machine.capture_credits), ("release", machine.release_credits)]:
                operation: CreditOperation = {
                    "reason": "Usage", "external_reference": "job",
                    "service": {"merchant_id": "seller", "subject_type": "workspace", "subject_id": "team",
                                "unit": "CPU", "precision": 2},
                }
                if action != "release":
                    operation["amount"] = "90071992547409.93"
                if action == "reserve":
                    operation["ttl_seconds"] = 60
                if action in ("capture", "release"):
                    operation["hold_id"] = "hold"
                receipt = call(operation, "credit-" + action)
                self.assertEqual(receipt["consumed"], "9007199254740993")
                req = requests[-1]
                self.assertEqual(req.method, "POST")
                self.assertEqual(req.url.path, "/v1/applications/app/billing/credits/" + action)
                self.assertEqual(req.headers["Idempotency-Key"], "credit-" + action)
                self.assertEqual(json.loads(req.content), operation)
            page = machine.get_credit_history("workspace", "team", "next+page")
            self.assertEqual(page["totals"][0]["available"], "9007199254740993")
            self.assertEqual(requests[-1].url.raw_path,
                             b"/v1/applications/app/subjects/workspace/team/billing/credits?cursor=next%2Bpage")
