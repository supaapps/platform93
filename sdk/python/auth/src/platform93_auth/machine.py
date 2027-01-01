from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime
from typing import Literal, NotRequired, TypedDict, cast
from urllib.parse import quote, urlencode

import httpx
from .resource_models import ResourceAccessCheckRequest, ResourceAccessCheckResponse


JsonValue = str | int | float | bool | None | list["JsonValue"] | dict[str, "JsonValue"]


class PaymentSearch(TypedDict, total=False):
    q: str
    subject_type: Literal["user", "workspace"]
    subject_id: str
    external_reference: str
    status: str
    before: str
    limit: int


class PaymentAuthorization(TypedDict):
    id: str
    subject_type: Literal["user", "workspace"]
    subject_id: str
    status: str
    authorization_status: str
    currency: str
    authorized_minor: int
    capturable_minor: int
    captured_minor: int
    released_minor: int
    created_at: str
    capture_before: str | None
    expiry_action: Literal["capture", "release", "review"]
    external_reference: str | None
    price_id: str | None
    product_name: str | None
    fulfillment_mode: str
    fulfillment_eligible: bool
    allow_partial_capture: bool
    operation_id: str | None
    action: str | None
    fulfillEntitlement: bool | None
    completed_at: str | None


class PaymentPage(TypedDict):
    items: list[PaymentAuthorization]
    next_cursor: str | None


class ReleasePaymentRequest(TypedDict):
    reason: str


class CapturePaymentRequest(ReleasePaymentRequest):
    amount_minor: NotRequired[int]
    currency: NotRequired[str]
    fulfillEntitlement: NotRequired[bool]


class PaymentDecisionResult(TypedDict):
    payment_id: str
    operation_id: str
    action: Literal["capture", "release"]
    status: str
    currency: str
    captured_minor: int
    released_minor: int
    fulfillEntitlement: bool


class NotificationInput(TypedDict):
    template_key: str
    user_id: NotRequired[str]
    recipient: NotRequired[str]
    locale: NotRequired[str]
    variables: NotRequired[dict[str, JsonValue]]


class QueuedNotification(TypedDict):
    id: str
    status: str
    requested_locale: str
    resolved_locale: str
    fallback_used: bool


class InvitationInput(TypedDict):
    send_email: NotRequired[bool]
    onboarding_method: NotRequired[str]
    reason: NotRequired[str]
    email: str
    workspace_id: NotRequired[str]
    application_role_keys: NotRequired[list[str]]
    workspace_role_keys: NotRequired[list[str]]
    expires_in: NotRequired[int]
    hosted_client_id: NotRequired[str]
    hosted_redirect_uri: NotRequired[str]


class Invitation(TypedDict):
    hosted_client_id: NotRequired[str | None]
    hosted_redirect_uri: NotRequired[str | None]
    id: str
    email: str
    workspace_id: str | None
    application_role_keys: list[str]
    workspace_role_keys: list[str]
    status: str
    expires_at: str


class InvitationPage(TypedDict):
    items: list[Invitation]
    next_cursor: str | None


class InvitationResent(TypedDict):
    id: str
    last_sent_at: str
    resend_available_at: str
    expires_at: str


class User(TypedDict):
    id: str
    application_id: str
    email: str
    first_name: str
    last_name: str
    username: str | None
    locale: str
    email_verified: bool
    is_org_verified: bool
    status: str
    custom_attributes: dict[str, JsonValue]
    version: int


class UserPage(TypedDict):
    items: list[User]
    next_cursor: str | None


class Workspace(TypedDict):
    id: str
    application_id: str
    owner_user_id: str
    key: str
    name: str
    metadata: dict[str, JsonValue]
    status: str
    version: int
    created_at: str
    updated_at: str


class WorkspacePage(TypedDict):
    items: list[Workspace]
    next_cursor: str | None


class WorkspaceAccess(TypedDict):
    type: str
    workspace_id: str
    user_id: str | None
    email: str | None
    role_keys: list[str]
    invitation_id: str | None
    status: str
    expires_at: str | None


class WorkspaceAccessPage(TypedDict):
    items: list[WorkspaceAccess]
    next_cursor: str | None


class EntitlementGrant(TypedDict):
    id: str
    subject_type: str
    subject_id: str
    source_type: str
    feature_values: dict[str, JsonValue]
    configuration: dict[str, JsonValue]
    starts_at: str
    expires_at: str | None
    external_reference: str | None


class EntitlementPage(TypedDict):
    items: list[EntitlementGrant]
    next_cursor: str | None


class EffectivePaymentOptions(TypedDict):
    default_strategy: str
    choices: list[str]
    checkout_available: bool


class BillingProfile(TypedDict):
    default_address_id: NotRequired[str | None]
    default_address_version: NotRequired[int | None]
    merchant_id: NotRequired[str | None]
    payment_options: NotRequired[EffectivePaymentOptions]
    id: str
    subject_type: str
    subject_id: str
    name: str | None
    email: str | None
    tax_id: str | None
    version: int


class Subscription(TypedDict):
    id: str
    subject_type: str
    subject_id: str
    price_id: str
    provider_id: str
    provider_subscription_id: str
    status: str
    current_period_start: str | None
    current_period_end: str | None
    past_due_since: str | None
    cancel_at: str | None
    canceled_at: str | None
    trial_end: str | None
    cancel_at_period_end: bool
    external_reference: str | None


class CatalogPurchase(TypedDict):
    subject_type: Literal["user", "workspace"]
    subject_id: str
    payment_method_id: str
    price_id: str
    external_reference: str


class CatalogChargeRequest(CatalogPurchase):
    merchant_id: str
    reason: str


class CatalogCharge(CatalogPurchase):
    attempt_id: str
    order_id: str
    payment_id: str | None
    status: Literal["pending", "declined", "action_required", "succeeded"]
    amount_minor: int
    currency: str
    created_at: str


class CatalogChargePage(TypedDict):
    items: list[CatalogCharge]


class CustomCheckoutLine(TypedDict):
    description: str
    quantity: int
    unit_amount_minor: int
    currency: Literal["EUR", "USD", "GBP", "CHF"]
    tax_code: str
    tax_behavior: Literal["inclusive", "exclusive"]
    tax_minor: int
    reference: NotRequired[str]


class CustomCheckoutCreate(TypedDict):
    capture_method: NotRequired[Literal["automatic", "manual"]]
    allow_partial_capture: NotRequired[bool]
    agree_to_expiry_capture: NotRequired[bool]
    merchant_id: str
    subject_type: Literal["user", "workspace"]
    subject_id: str
    address_id: str
    address_version: int
    currency: Literal["EUR", "USD", "GBP", "CHF"]
    total_minor: int
    lines: list[CustomCheckoutLine]
    external_reference: str
    reason: str
    payment_method: Literal["card", "sepa_debit"]
    success_uri: str
    cancel_uri: str


class CustomChargeRequest(TypedDict):
    payment_method_id: str
    order: CustomCheckoutCreate


class CustomCharge(TypedDict):
    order_id: str
    attempt_id: str
    status: Literal["pending", "action_required", "succeeded", "declined"]
    amount_minor: int
    currency: str


class CustomCheckout(TypedDict):
    order_id: str
    attempt_id: str
    provider_session_id: str
    url: str


class PostpaidOperation(TypedDict):
    action: Literal["purchase", "reserve", "capture", "release"]
    attempt_id: str
    previous_id: NotRequired[str]
    amount_minor: NotRequired[int]


class PostpaidReceipt(TypedDict):
    attempt_id: str
    status: Literal["reserved", "charged", "released"]
    amount_minor: int
    expires_at: NotRequired[str]
    charge_id: NotRequired[str]


class BillingSummary(TypedDict):
    subject_type: str
    subject_id: str
    billing_profile: BillingProfile | None
    subscriptions: list[Subscription]


class _OrderItem(TypedDict):
    unit: str
    quantity: int
    product_id: NotRequired[str]
    price_id: NotRequired[str]
    reference: NotRequired[str]
    invoice_line_reference: NotRequired[str]
    service_start: NotRequired[str]
    service_end: NotRequired[str]


TaxBehavior = Literal["inclusive", "exclusive", "unspecified"]


class BillingOrderItem(_OrderItem, total=False):
    description: str
    unit_amount_minor: int
    currency_exponent: int
    tax_behavior: TaxBehavior


class CreditBalance(TypedDict):
    denomination: Literal["currency", "service"]
    unit: str
    precision: int
    amount: str


class BillingOrderLine(_OrderItem):
    fulfillment_mode: NotRequired[Literal["entitlement", "payment_only", "credit_balance"]]
    credit_balance: NotRequired[CreditBalance]
    tax_code: NotRequired[str]
    tax_minor: NotRequired[int]
    id: str
    description: str
    currency: str
    unit_amount_minor: int
    currency_exponent: int
    tax_behavior: TaxBehavior
    product_name: NotRequired[str]
    product_key: NotRequired[str]
    price_key: NotRequired[str]
    mode: NotRequired[str]
    interval_unit: NotRequired[str]
    interval_count: NotRequired[int]
    validity_seconds: NotRequired[int]
    grace_seconds: NotRequired[int]


class BillingOrderAttempt(TypedDict):
    strategy: NotRequired[Literal["direct", "prepaid", "postpaid"]]
    previous_id: NotRequired[str]
    denial_code: NotRequired[str]
    id: str
    status: str
    payment_ids: list[str]


class _OrderTerms(TypedDict):
    subject_type: Literal["user", "workspace"]
    subject_id: str
    currency: str
    total_minor: int
    external_reference: NotRequired[str]


class BillingOrderCreate(_OrderTerms):
    strategy: NotRequired[Literal["direct", "prepaid", "postpaid"]]
    merchant_id: str
    lines: list[BillingOrderItem]


class BillingOrder(_OrderTerms):
    tax_recording: NotRequired[Literal["pending", "recorded", "review_required"]]
    captured_minor: NotRequired[int]
    purpose: NotRequired[Literal["purchase", "recharge"]]
    id: str
    snapshot_id: str
    merchant_id: NotRequired[str]
    created_at: str
    strategy: Literal["direct", "prepaid", "postpaid"]
    status: Literal["open", "completed"]
    settlement_status: Literal["pending", "settled"]
    fulfillment_status: Literal["pending", "fulfilled", "not_required"]
    settled_attempt_id: NotRequired[str]
    fulfillment_source_id: NotRequired[str]
    lines: list[BillingOrderLine]
    attempts: list[BillingOrderAttempt]


class BillingOrderPage(TypedDict):
    items: list[BillingOrder]
    next_cursor: str | None


class StepRule(TypedDict):
    strength: Literal["mfa", "passkey"]
    max_age_seconds: int


class StepAction(TypedDict):
    operation_id: str
    action: str
    target: str
    workspace_id: NotRequired[str]
    requirement: StepRule


class StepOperation(StepAction):
    payload_sha256: str


StepFactor = Literal["passkey_uv", "totp"]


class StepChallenge(TypedDict):
    challenge_id: str
    nonce: str
    expires_at: str
    methods: list[StepFactor]
    requirement: StepRule


class StepReceipt(TypedDict):
    application_id: str
    user_id: str
    session_id: str
    operation: StepOperation
    auth_time: int
    factor: StepFactor

class CreditService(TypedDict):
    merchant_id: str
    subject_type: Literal["user", "workspace"]
    subject_id: str
    unit: str
    precision: int


class CreditOperation(TypedDict):
    reason: str
    external_reference: str
    order_id: NotRequired[str]
    service: NotRequired[CreditService]
    amount: NotRequired[str]
    hold_id: NotRequired[str]
    ttl_seconds: NotRequired[int]


class CreditReceipt(TypedDict):
    status: Literal["held", "released", "captured", "consumed"]
    unit: str
    precision: int
    reserved: str
    consumed: str
    released: str
    hold_id: NotRequired[str]
    charge_id: NotRequired[str]
    expires_at: NotRequired[str]


class CreditTotals(TypedDict):
    merchant_id: str
    unit: str
    precision: int
    available: str
    reserved: str
    consumed: str


class CreditEntry(TypedDict):
    id: str
    created_at: str
    unit: str
    kind: str
    amount: str
    hold_status: NotRequired[str]
    expires_at: NotRequired[str]


class CreditHistory(TypedDict):
    totals: list[CreditTotals]
    items: list[CreditEntry]
    next_cursor: NotRequired[str]


class CustomEventInput(TypedDict):
    type: str
    subject: str
    data: dict[str, JsonValue]
    correlation_id: NotRequired[str]
    causation_id: NotRequired[str]


class PublishedEvent(TypedDict):
    id: str
    specversion: str
    source: str
    type: str
    subject: str
    schema_version: str
    data: dict[str, JsonValue]


def _step_operation(action: StepAction, payload: bytes) -> StepOperation:
    rule = action["requirement"].copy()
    age = rule["max_age_seconds"]
    if type(age) is not int or not 1 <= age <= 300 or rule["strength"] not in ("mfa", "passkey"):
        raise ValueError("Invalid step-up requirement")
    return {**action, "requirement": rule, "payload_sha256": hashlib.sha256(payload).hexdigest()}


def _stale_response(response: httpx.Response) -> bool:
    if response.status_code != 401:
        return False
    try:
        return response.json().get("code") == "authorization_stale"
    except (ValueError, AttributeError):
        return False


class MachineClient:
    """Server-only Platform93 client with cached OAuth client credentials."""

    def administration(self):
        from .administration import ApplicationAdministrationClient
        return ApplicationAdministrationClient(self.base_url, self.application_id, self._access_token, client=self.client,
                                               renew_stale_token=self._access_token)

    def __init__(
        self,
        *,
        base_url: str,
        application_id: str,
        client_id: str,
        client_secret: str,
        scopes: list[str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        if not all((base_url, application_id, client_id, client_secret)):
            raise ValueError("Platform93 machine client requires base_url, application_id, client_id, and client_secret")
        self.base_url = base_url.rstrip("/")
        self.application_id = application_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.scopes = scopes or []
        self.client = client or httpx.Client(timeout=30.0)
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def update_secret(self, secret: str) -> None:
        if not secret:
            raise ValueError("Platform93 machine client secret is required")
        with self._lock:
            self.client_secret = secret
            self._token = None
            self._expires_at = 0.0

    def send_notification(self, notification: NotificationInput, idempotency_key: str) -> QueuedNotification:
        return cast(QueuedNotification, self._request("POST", "/notifications", notification, idempotency_key))

    def create_invitation(self, invitation: InvitationInput, idempotency_key: str):
        return self.administration().create_invitation(invitation, idempotency_key)

    def list_invitations(self) -> InvitationPage:
        return cast(InvitationPage, self._request("GET", "/invitations"))

    def get_invitation(self, invitation_id: str) -> Invitation:
        return cast(Invitation, self._request("GET", f"/invitations/{quote(invitation_id, safe='')}"))

    def resend_invitation(self, invitation_id: str, reason: str, etag: str, idempotency_key: str):
        return self.administration().rotate_invitation(invitation_id, True, reason, etag, idempotency_key)

    def revoke_invitation(self, invitation_id: str, reason: str, etag: str) -> None:
        self.administration().revoke_invitation(invitation_id, reason, etag)

    def list_users(self) -> UserPage:
        return cast(UserPage, self._request("GET", "/users"))

    def check_resource_access(self, request: ResourceAccessCheckRequest) -> ResourceAccessCheckResponse:
        return cast(ResourceAccessCheckResponse, self._request("POST", "/service/resource-access/check", dict(request)))

    def _step_post(self, path: str, user_token: str, body: object, status: int) -> dict:
        if not user_token.strip() or "\r" in user_token or "\n" in user_token:
            raise ValueError("Invalid step-up user token")
        url = f"{self.base_url}/v1/applications/{quote(self.application_id, safe='')}/service/step-up/{path}"
        response = self.client.post(url, json=body, follow_redirects=False, headers={
            "Authorization": f"Bearer {self._access_token()}", "Step-Up-User": user_token,
            "Accept": "application/json",
        })
        response.raise_for_status()
        if response.status_code != status or not isinstance(result := response.json(), dict):
            raise ValueError("Invalid step-up response")
        return result

    def start_step_up(self, user_token: str, action: StepAction, payload: bytes) -> StepChallenge:
        operation = _step_operation(action, payload)
        result = self._step_post("challenges", user_token, operation, 201)
        methods = result.get("methods")
        rule = result.get("requirement")
        requested = operation["requirement"]
        if (not all(isinstance(result.get(k), str) and result[k] for k in ("challenge_id", "nonce", "expires_at"))
                or not isinstance(rule, dict) or rule.get("strength") not in (requested["strength"], "passkey")
                or type(rule.get("max_age_seconds")) is not int
                or not 1 <= rule["max_age_seconds"] <= requested["max_age_seconds"]
                or not isinstance(methods, list) or not methods
                or any(m != "passkey_uv" and not (m == "totp" and rule["strength"] == "mfa") for m in methods)):
            raise ValueError("Invalid step-up challenge")
        expires = datetime.fromisoformat(result["expires_at"])
        if expires.tzinfo is None or expires.timestamp() <= time.time():
            raise ValueError("Invalid step-up expiry")
        return cast(StepChallenge, result)

    def consume_step_up(self, user_token: str, assertion: str, action: StepAction, payload: bytes) -> StepReceipt:
        """Never cache receipts. Persist the operation ID with the application's side effect."""
        if not assertion.startswith("p93_step_"):
            raise ValueError("Invalid step-up assertion")
        operation = _step_operation(action, payload)
        receipt = self._step_post("consume", user_token, {"operation": operation, "assertion": assertion}, 200)
        rule = operation["requirement"]
        auth_time = receipt.get("auth_time")
        factor = receipt.get("factor")
        if (receipt.get("application_id") != self.application_id or receipt.get("operation") != operation
                or type(receipt["operation"]["requirement"]["max_age_seconds"]) is not int
                or not all(isinstance(receipt.get(k), str) and receipt[k] for k in ("user_id", "session_id"))
                or type(auth_time) is not int or not 0 <= int(time.time()) - auth_time < rule["max_age_seconds"]
                or not (factor == "passkey_uv" or (factor == "totp" and rule["strength"] == "mfa"))):
            raise ValueError("Invalid step-up receipt")
        return cast(StepReceipt, receipt)

    def get_user(self, user_id: str) -> User:
        return cast(User, self._request("GET", f"/users/{quote(user_id, safe='')}"))

    def list_workspaces(self) -> WorkspacePage:
        return cast(WorkspacePage, self._request("GET", "/workspaces"))

    def get_workspace(self, workspace_id: str) -> Workspace:
        return cast(Workspace, self._request("GET", f"/service/workspaces/{quote(workspace_id, safe='')}"))

    def get_workspace_access(self, workspace_id: str) -> WorkspaceAccessPage:
        return cast(WorkspaceAccessPage, self._request("GET", f"/service/workspaces/{quote(workspace_id, safe='')}/access"))

    def get_entitlements(self, subject_type: str, subject_id: str) -> EntitlementPage:
        return cast(EntitlementPage, self._request("GET", f"/subjects/{self._subject(subject_type, subject_id)}/entitlements"))

    def charge_custom(self, request: CustomChargeRequest, idempotency_key: str) -> CustomCharge:
        return cast(CustomCharge, self._request("POST", "/billing/custom-charges", dict(request), idempotency_key))

    def charge_catalog(self, request: CatalogChargeRequest, idempotency_key: str) -> CatalogCharge:
        return cast(CatalogCharge, self._request("POST", "/billing/catalog-charges", dict(request), idempotency_key))

    def list_catalog_charges(self, cursor: str | None = None) -> CatalogChargePage:
        query = "?" + urlencode({"cursor": cursor}) if cursor else ""
        return cast(CatalogChargePage, self._request("GET", "/billing/catalog-charges" + query))

    def create_custom_checkout(self, request: CustomCheckoutCreate, idempotency_key: str) -> CustomCheckout:
        return cast(CustomCheckout, self._request("POST", "/billing/custom-checkouts", dict(request), idempotency_key))

    def list_payments(self, filters: PaymentSearch | None = None) -> PaymentPage:
        query = "?" + urlencode(filters) if filters else ""
        return cast(PaymentPage, self._request("GET", "/billing/payments" + query))

    def get_payment(self, payment_id: str) -> PaymentAuthorization:
        return cast(PaymentAuthorization, self._request("GET", f"/billing/payments/{quote(payment_id, safe='')}"))

    def capture_payment(self, payment_id: str, request: CapturePaymentRequest, idempotency_key: str) -> PaymentDecisionResult:
        return cast(PaymentDecisionResult, self._request("POST", f"/billing/payments/{quote(payment_id, safe='')}/capture", dict(request), idempotency_key))

    def release_payment(self, payment_id: str, request: ReleasePaymentRequest, idempotency_key: str) -> PaymentDecisionResult:
        return cast(PaymentDecisionResult, self._request("POST", f"/billing/payments/{quote(payment_id, safe='')}/release", dict(request), idempotency_key))

    def get_billing(self, subject_type: str, subject_id: str) -> BillingSummary:
        return cast(BillingSummary, self._request("GET", f"/subjects/{self._subject(subject_type, subject_id)}/billing"))

    def list_billing_orders(self, cursor: str | None = None, limit: int | None = None) -> BillingOrderPage:
        query = urlencode({k: v for k, v in (("cursor", cursor), ("limit", limit)) if v is not None})
        path = "/billing/orders" + ("?" + query if query else "")
        return cast(BillingOrderPage, self._request("GET", path))

    def get_billing_order(self, order_id: str) -> BillingOrder:
        return cast(BillingOrder, self._request("GET", f"/billing/orders/{quote(order_id, safe='')}"))

    def create_billing_order(self, order: BillingOrderCreate, idempotency_key: str) -> BillingOrder:
        if not 8 <= len(idempotency_key.strip()) <= 255 or "\r" in idempotency_key or "\n" in idempotency_key:
            raise ValueError("Invalid billing order idempotency key")
        return cast(BillingOrder, self._request("POST", "/billing/orders", dict(order), idempotency_key))

    def postpaid_order(self, order_id: str, operation: PostpaidOperation) -> PostpaidReceipt:
        """Reuse the same attempt_id for retries and to close a reservation."""
        path = f"/billing/orders/{quote(order_id, safe='')}/postpaid"
        return cast(PostpaidReceipt, self._request("POST", path, dict(operation)))

    def consume_credits(self, operation: CreditOperation, idempotency_key: str) -> CreditReceipt:
        return cast(CreditReceipt, self._request("POST", "/billing/credits/consume", dict(operation), idempotency_key))

    def reserve_credits(self, operation: CreditOperation, idempotency_key: str) -> CreditReceipt:
        return cast(CreditReceipt, self._request("POST", "/billing/credits/reserve", dict(operation), idempotency_key))

    def capture_credits(self, operation: CreditOperation, idempotency_key: str) -> CreditReceipt:
        return cast(CreditReceipt, self._request("POST", "/billing/credits/capture", dict(operation), idempotency_key))

    def release_credits(self, operation: CreditOperation, idempotency_key: str) -> CreditReceipt:
        return cast(CreditReceipt, self._request("POST", "/billing/credits/release", dict(operation), idempotency_key))

    def get_credit_history(self, subject_type: Literal["user", "workspace"], subject_id: str, cursor: str | None = None) -> CreditHistory:
        path = f"/subjects/{self._subject(subject_type, subject_id)}/billing/credits"
        if cursor:
            path += "?cursor=" + quote(cursor, safe="")
        return cast(CreditHistory, self._request("GET", path))

    def cancel_workspace_billing(self, workspace_id: str, idempotency_key: str, *, at_period_end: bool = True) -> None:
        self._request("POST", f"/subjects/{self._subject('workspace', workspace_id)}/billing/cancel", {"at_period_end": at_period_end}, idempotency_key)

    def publish_event(self, event: CustomEventInput, idempotency_key: str) -> PublishedEvent:
        return cast(PublishedEvent, self._request("POST", "/events", event, idempotency_key))

    def _subject(self, subject_type: str, subject_id: str) -> str:
        if subject_type not in {"user", "workspace"}:
            raise ValueError("Platform93 subject type must be user or workspace")
        return f"{subject_type}/{quote(subject_id, safe='')}"

    def access_token(self) -> str:
        """Supply a current machine credential to a live verifier."""
        return self._access_token()

    def _access_token(self, rejected: str | None = None) -> str:
        with self._lock:
            if self._token and self._token != rejected and time.time() < self._expires_at - 30:
                return self._token
            data = {"grant_type": "client_credentials"}
            if self.scopes:
                data["scope"] = " ".join(self.scopes)
            response = self.client.post(
                f"{self.base_url}/oidc/token",
                data=data,
                auth=(self.client_id, self.client_secret),
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
            token = payload.get("access_token")
            if not isinstance(token, str) or not token:
                raise RuntimeError("Platform93 token response did not contain an access token")
            self._token = token
            self._expires_at = time.time() + max(1, int(payload.get("expires_in", 300)))
            return token

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, object] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, object]:
        token = self._access_token()
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        content = None if body is None else json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        if content is not None:
            headers["Content-Type"] = "application/json"
        url = f"{self.base_url}/v1/applications/{quote(self.application_id, safe='')}{path}"
        response = self.client.request(method, url, content=content, headers=headers)
        if _stale_response(response):
            headers["Authorization"] = f"Bearer {self._access_token(rejected=token)}"
            response = self.client.request(method, url, content=content, headers=headers)
        response.raise_for_status()
        return response.json() if response.content else {}
