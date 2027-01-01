import hashlib
import json
import time
import unittest
from types import SimpleNamespace
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from platform93_auth import MachineClient, Verifier, capability_scope, protected_resource_metadata, resource_challenge

APP = "01900000-0000-7000-8000-000000000093"
ID = "01900000-0000-7000-8000-000000000094"
RESOURCE = "https://resource.example/api"
ISSUER = "https://issuer.example"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SCOPE = capability_scope(APP, "documents:read")
RESOURCE_FIXTURE = json.loads((Path(__file__).parents[4] / "conformance" / "resource-jwt.json").read_text())


class MachineContractTests(unittest.TestCase):
    def setUp(self):
        self.requests = []

        def transport(request):
            if request.url.path == "/oidc/token":
                self.assertNotIn("Step-Up-User", request.headers)
                return httpx.Response(200, json={"access_token": "machine"})
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            self.requests.append(request)
            return self.response

        client = httpx.Client(transport=httpx.MockTransport(transport), follow_redirects=True)
        self.addCleanup(client.close)
        self.machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine",
                                     client_secret="fixture", client=client)
        self.base = f"{ISSUER}/v1/applications/{APP}"

    def test_orders(self):
        path = self.base + "/billing/orders"
        order = {"subject_type": "workspace", "subject_id": ID, "merchant_id": ID, "currency": "EUR",
                 "total_minor": 250, "lines": [
                     {"product_id": ID, "price_id": ID, "unit": "seat", "quantity": 1},
                     {"description": "Setup", "quantity": 1, "unit": "item", "unit_amount_minor": 0,
                      "currency_exponent": 2, "tax_behavior": "exclusive"}]}
        result = {**order, "id": ID, "attempts": [{"id": ID, "status": "pending", "payment_ids": [ID]}]}
        self.response = httpx.Response(201, json=result)
        self.assertEqual(self.machine.create_billing_order(order, "order-key"), result)
        request = self.requests[-1]
        self.assertEqual((request.method, str(request.url)), ("POST", path))
        self.assertEqual(json.loads(request.content), order)
        self.assertEqual(request.headers["Idempotency-Key"], "order-key")
        self.response = httpx.Response(200, json=result)
        self.assertEqual(self.machine.get_billing_order("a/b")["attempts"][0]["payment_ids"], [ID])
        page = {"items": [result], "next_cursor": ID}
        self.response = httpx.Response(200, json=page)
        self.assertEqual(self.machine.list_billing_orders(), page)
        self.machine.list_billing_orders(cursor="a&b", limit=2)
        for req, suffix in zip(self.requests[1:], ["/a%2Fb", "", "?cursor=a%26b&limit=2"], strict=True):
            self.assertEqual((req.method, str(req.url), req.content), ("GET", path + suffix, b""))
            self.assertNotIn("Idempotency-Key", req.headers)
        with self.assertRaises(ValueError):
            self.machine.create_billing_order(order, "")

    def test_step_up(self):
        action = {"operation_id": ID, "action": "approve", "workspace_id": ID, "target": "order",
                  "requirement": {"strength": "mfa", "max_age_seconds": 60}}
        payload = b"\x00\xff"
        operation = {**action, "payload_sha256": hashlib.sha256(payload).hexdigest()}
        challenge = {"challenge_id": ID, "nonce": "nonce", "expires_at": "2099-01-01T00:00:00Z",
                     "methods": ["passkey_uv"], "requirement": {"strength": "passkey", "max_age_seconds": 30}}
        self.response = httpx.Response(201, json=challenge)
        self.assertEqual(self.machine.start_step_up("user", action, payload), challenge)
        now = int(time.time())
        receipt = {"operation": operation, "application_id": APP, "user_id": ID, "session_id": ID,
                   "auth_time": now, "factor": "passkey_uv"}
        self.response = httpx.Response(200, json=receipt)
        self.assertEqual(self.machine.consume_step_up("user", "p93_step_test", action, payload), receipt)
        for request, path, body in [
            (self.requests[0], "challenges", operation),
            (self.requests[1], "consume", {"operation": operation, "assertion": "p93_step_test"}),
        ]:
            self.assertEqual((request.method, str(request.url)), ("POST", self.base + "/service/step-up/" + path))
            self.assertEqual(request.headers["Step-Up-User"], "user")
            self.assertEqual(json.loads(request.content), body)
        for change in [{"application_id": ID}, {"session_id": ""}, {"auth_time": now - 60},
                       {"auth_time": now + 60}, {"factor": "password"}, {"operation": {**operation, "target": "other"}}]:
            self.response = httpx.Response(200, json={**receipt, **change})
            with self.assertRaises(ValueError):
                self.machine.consume_step_up("user", "p93_step_test", action, payload)
        self.response = httpx.Response(200, json=receipt)
        with self.assertRaises(ValueError):
            self.machine.consume_step_up("user", "p93_step_test", action, b"changed")
        action["requirement"]["strength"] = "passkey"
        self.response = httpx.Response(200, json={**receipt, "factor": "totp"})
        with self.assertRaises(ValueError):
            self.machine.consume_step_up("user", "p93_step_test", action, payload)
        self.response = httpx.Response(307, headers={"Location": "https://other.example/"})
        with self.assertRaises(httpx.HTTPStatusError):
            self.machine.start_step_up("user", action, payload)


class ResourceTests(unittest.TestCase):
    def test_payment_authorizations(self):
        calls = []

        def transport(request):
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine", "expires_in": 300})
            base = f"/v1/applications/{APP}/billing/payments"
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            if request.url.path == base:
                self.assertEqual(request.url.params["external_reference"], "A&B")
                return httpx.Response(200, json={"items": [], "next_cursor": None})
            if request.url.path == base + "/hold":
                return httpx.Response(200, json={"id": "hold", "price_id": None})
            calls.append((request.method, request.url.path.removeprefix(base), json.loads(request.content), request.headers["Idempotency-Key"]))
            return httpx.Response(200, json={"status": "succeeded"})

        machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine", client_secret="fixture", client=httpx.Client(transport=httpx.MockTransport(transport)))
        self.assertEqual(machine.list_payments({"external_reference": "A&B"})["items"], [])
        self.assertIsNone(machine.get_payment("hold")["price_id"])
        capture = {"reason": "Delivered", "amount_minor": 7500, "fulfillEntitlement": True}
        machine.capture_payment("hold", capture, "capture-key")
        machine.release_payment("other", {"reason": "Canceled"}, "release-key")
        self.assertEqual(calls, [
            ("POST", "/hold/capture", capture, "capture-key"),
            ("POST", "/other/release", {"reason": "Canceled"}, "release-key"),
        ])

    def test_custom_checkout(self):
        order = {"merchant_id": ID, "subject_type": "user", "subject_id": ID, "currency": "EUR",
                 "total_minor": 250, "reason": "Approved quote", "external_reference": "purchase",
                 "address_id": ID, "address_version": 1, "payment_method": "card",
                 "success_uri": "https://example.test/ok", "cancel_uri": "https://example.test/back",
                 "lines": [{"description": "Setup", "quantity": 2, "unit_amount_minor": 125,
                            "currency": "EUR", "tax_code": "txcd_10000000", "tax_behavior": "inclusive", "tax_minor": 0}]}

        def transport(request):
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine"})
            self.assertEqual(request.method, "POST")
            if request.url.path == f"/v1/applications/{APP}/billing/custom-charges":
                self.assertEqual(request.headers["Idempotency-Key"], "saved-order")
                self.assertEqual(json.loads(request.content), {"payment_method_id": ID, "order": order})
                return httpx.Response(200, json={"status": "pending"})
            self.assertEqual(request.url.path, f"/v1/applications/{APP}/billing/custom-checkouts")
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            self.assertEqual(request.headers["Idempotency-Key"], "custom-order")
            self.assertEqual(json.loads(request.content), order)
            return httpx.Response(201, json={"order_id": ID})

        with httpx.Client(transport=httpx.MockTransport(transport)) as http:
            machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine", client_secret="fixture", client=http)
            self.assertEqual(machine.create_custom_checkout(order, "custom-order")["order_id"], ID)
            self.assertEqual(machine.charge_custom({"payment_method_id": ID, "order": order}, "saved-order")["status"], "pending")
            order.update(capture_method="manual", allow_partial_capture=True, agree_to_expiry_capture=False)
            self.assertEqual(machine.create_custom_checkout(order, "custom-order")["order_id"], ID)

    def test_catalog_charge(self):
        def transport(request):
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine"})
            self.assertEqual(request.url.path, f"/v1/applications/{APP}/billing/catalog-charges")
            if request.method == "GET":
                return httpx.Response(200, json={"items": []})
            self.assertEqual(request.headers["Idempotency-Key"], "charge-once")
            return httpx.Response(200, json={"status": "pending"})

        with httpx.Client(transport=httpx.MockTransport(transport)) as http:
            machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine", client_secret="fixture", client=http)
            result = machine.charge_catalog(dict(subject_type="user", subject_id=ID, merchant_id=ID, payment_method_id=ID,
                                                 price_id=ID, external_reference="sale", reason="Approved"), "charge-once")
            self.assertEqual(result["status"], "pending")
            self.assertEqual(machine.list_catalog_charges()["items"], [])

    def test_machine_postpaid_order(self):
        operation = {"action": "reserve", "attempt_id": ID, "previous_id": APP}
        receipt = {"attempt_id": ID, "status": "reserved", "amount_minor": 5000, "expires_at": "2026-10-01T00:15:00Z"}

        def transport(request):
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine", "expires_in": 300})
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url.raw_path, f"/v1/applications/{APP}/billing/orders/order%2Fid/postpaid".encode())
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            self.assertEqual(json.loads(request.content), operation)
            return httpx.Response(200, json=receipt)

        with httpx.Client(transport=httpx.MockTransport(transport)) as client:
            machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine", client_secret="fixture", client=client)
            self.assertEqual(machine.postpaid_order("order/id", operation), receipt)

    def test_machine_billing_cancellation(self):
        def transport(request):
            if request.url.path == "/oidc/token":
                return httpx.Response(200, json={"access_token": "machine", "expires_in": 300})
            self.assertEqual(request.url.path, f"/v1/applications/{APP}/subjects/workspace/{ID}/billing/cancel")
            self.assertEqual(request.headers["Idempotency-Key"], "cancel-key")
            self.assertEqual(json.loads(request.content), {"at_period_end": False})
            return httpx.Response(204)
        machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="machine", client_secret="fixture", client=httpx.Client(transport=httpx.MockTransport(transport)))
        self.assertIsNone(machine.cancel_workspace_billing(ID, "cancel-key", at_period_end=False))

    def setUp(self):
        self.verifier = Verifier(ISSUER, RESOURCE, APP)
        self.verifier.jwks = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=KEY.public_key()))
        self.checks = 0
        self.exchanges = 0
        self.decision = {"allowed": True, "reason": "allowed", "user_id": ID, "connection_id": ID}
        self.status = 200
        self.offline = False

        def transport(request):
            if request.url.path == "/oidc/token":
                self.exchanges += 1
                self.assertTrue(request.headers["Authorization"].startswith("Basic "))
                return httpx.Response(200, json={"access_token": "machine", "expires_in": 300})
            self.assertEqual(request.url.path, f"/v1/applications/{APP}/service/resource-access/check")
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.headers["Authorization"], "Bearer machine")
            self.checks += 1
            self.body = json.loads(request.content)
            if self.offline:
                raise httpx.ConnectError("offline")
            return httpx.Response(self.status, content=json.dumps(self.decision), headers={"Content-Type": "application/json"})

        self.http = httpx.Client(transport=httpx.MockTransport(transport))
        self.addCleanup(self.http.close)
        self.machine = MachineClient(base_url=ISSUER, application_id=APP, client_id="backend", client_secret="test", client=self.http)

    def token(self, changes=None, omit=()):
        now = int(time.time())
        claims = {"iss": ISSUER, "exp": now + 300, "iat": now, "nbf": now - 1}
        claims.update(RESOURCE_FIXTURE["claims"])
        claims.update(changes or {})
        for key in omit:
            del claims[key]
        return jwt.encode(claims, KEY, algorithm="RS256", headers={"typ": "JWT", "kid": "primary"})

    def authorize(self, token, workspace_id=None):
        return self.verifier.authorize_resource(token, resource=RESOURCE, capability="documents:read", machine_client=self.machine, workspace_id=workspace_id)

    def test_fresh_machine_check_and_workspace(self):
        token = self.token()
        self.assertEqual(self.authorize(token).values["connection_id"], ID)
        self.authorize(token)
        self.assertEqual((self.checks, self.exchanges), (2, 1))
        self.assertEqual(self.body, {"token": token, "resource": RESOURCE, "capability": "documents:read"})
        self.decision["workspace_id"] = ID
        self.authorize(token, ID)
        self.assertEqual(self.body["workspace_id"], ID)
        self.decision = {"allowed": False, "reason": "revoked"}
        with self.assertRaises(jwt.InvalidTokenError):
            self.authorize(token)

    def test_shared_resource_jwt_conformance(self):
        for case in RESOURCE_FIXTURE["cases"]:
            with self.subTest(name=case["name"]):
                before = self.checks
                accepted = True
                try:
                    self.authorize(self.token(case.get("changes"), case.get("omit", [])))
                except (jwt.InvalidTokenError, ValueError, TypeError):
                    accepted = False
                self.assertEqual(accepted, case["accept"])
                self.assertEqual(self.checks - before, 1 if case["accept"] else 0)

    def test_ordinary_verifier_rejects_resource(self):
        with self.assertRaises(jwt.InvalidTokenError):
            self.verifier.verify(self.token())

    def test_local_rejections_before_live_check(self):
        changes = [
            {"application_id": ID}, {"iss": RESOURCE}, {"aud": RESOURCE + "/other"}, {"aud": [RESOURCE, ISSUER]}, {"aud": [RESOURCE, RESOURCE]},
            {"actor_type": "client"}, {"token_kind": "access"}, {"sid": "bad"}, {"connection_id": "bad"}, {"client_id": ""},
            {"exp": 1}, {"iat": int(time.time()) + 1000}, {"nbf": int(time.time()) + 1000}, {"exp": str(int(time.time()) + 300)},
            {"roles": {"application": ["member"], "workspaces": {}}}, {"roles": {"application": [], "workspaces": {ID: []}}},
            {"workspace_ids": [ID]}, {"workspace_id": ID}, {"act": None}, {"scope": ""}, {"scope": f"{SCOPE} {SCOPE}"},
            {"scope": f"{SCOPE}\t{SCOPE}"}, {"scope": f"/applications/{APP}/*"}, {"scope": f"{SCOPE} admin"}, {"scope": "openid offline_access"},
            {"scope": f"{SCOPE} /applications/{APP}/roles/member"},
            {"scope": f"/applications/{ID}/documents/read"}, {"scope": f"{SCOPE} /applications/{APP}/workspaces/{ID}/read"},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises((jwt.InvalidTokenError, ValueError, TypeError)):
                self.authorize(self.token(change))
        for key in ("sub", "sid", "client_id", "connection_id", "scope", "roles", "exp", "iat", "nbf"):
            with self.subTest(missing=key), self.assertRaises((jwt.InvalidTokenError, ValueError)):
                self.authorize(self.token(omit=[key]))
        self.assertEqual(self.checks, 0)

    def test_oversized_token_before_verification(self):
        self.verifier.jwks = None
        with self.assertRaisesRegex(jwt.InvalidTokenError, "16 KiB"):
            self.authorize(self.token({"padding": "a" * (16 * 1024)}))
        self.assertEqual(self.checks, 0)

    def test_malformed_decisions_and_failures_never_authorize(self):
        token = self.token()
        for response in [None, {}, {"allowed": "true", "reason": "ok"}, {"allowed": True}, {"allowed": True, "reason": None},
                         {"allowed": True, "reason": "ok", "user_id": APP}, {"allowed": True, "reason": "ok", "connection_id": None},
                         {"allowed": True, "reason": "ok", "workspace_id": ID}]:
            self.decision = response
            with self.subTest(response=response), self.assertRaises(jwt.InvalidTokenError):
                self.authorize(token)
        self.status = 503
        with self.assertRaises(httpx.HTTPStatusError):
            self.authorize(token)
        self.offline = True
        with self.assertRaises(httpx.ConnectError):
            self.authorize(token)

    def test_signature_and_header_rejected(self):
        wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = jwt.decode(self.token(), options={"verify_signature": False})
        for headers, key in [({"kid": "primary", "typ": "JWT"}, wrong), ({"kid": "primary", "typ": "other"}, KEY), ({"typ": "JWT"}, KEY)]:
            with self.assertRaises(jwt.InvalidTokenError):
                self.authorize(jwt.encode(claims, key, algorithm="RS256", headers=headers))
        self.assertEqual(self.checks, 0)

    def test_metadata_and_challenge(self):
        self.assertEqual(protected_resource_metadata(RESOURCE, ISSUER, APP, ["documents:read", "documents:read"]),
                         {"resource": RESOURCE, "authorization_servers": [ISSUER], "scopes_supported": [SCOPE]})
        self.assertIn('error_description="a\\"b\\\\c"', resource_challenge(RESOURCE, "invalid_token", 'a"b\\c'))
        for uri in ("http://resource.example", "https://user@resource.example", "https://resource.example/#fragment", "https://resource.example/?query=1", "https://resource.example/\n"):
            with self.assertRaises(ValueError):
                protected_resource_metadata(uri, ISSUER, APP, [])
        with self.assertRaises(ValueError):
            resource_challenge(RESOURCE, description="bad\r\nheader")
        for capability in ("*", "a:*", "a::b", "../read", "a%20b", "a b", "roles:member", "workspaces:read"):
            with self.assertRaises(ValueError):
                capability_scope(APP, capability)


if __name__ == "__main__":
    unittest.main()
