<?php

declare(strict_types=1);

namespace Supaapps\Platform93;

use RuntimeException;

/**
 * @phpstan-type PaymentSearch array{q?:string,subject_type?:'user'|'workspace',subject_id?:string,external_reference?:string,status?:string,before?:string,limit?:int}
 * @phpstan-type PaymentAuthorization array{id:string,subject_type:'user'|'workspace',subject_id:string,status:string,authorization_status:string,currency:string,authorized_minor:int,capturable_minor:int,captured_minor:int,released_minor:int,created_at:string,capture_before:?string,expiry_action:'capture'|'release'|'review',external_reference:?string,price_id:?string,product_name:?string,fulfillment_mode:string,fulfillment_eligible:bool,allow_partial_capture:bool,operation_id:?string,action:?string,fulfillEntitlement:?bool,completed_at:?string}
 * @phpstan-type PaymentDecisionResult array{payment_id:string,operation_id:string,action:'capture'|'release',status:string,currency:string,captured_minor:int,released_minor:int,fulfillEntitlement:bool}
 * @phpstan-type NotificationInput array{template_key:string,user_id?:string,recipient?:string,locale?:string,variables?:array<string,mixed>,attachments?:list<array{filename:string,content_type:string,content_base64:string}>}
 * @phpstan-type QueuedNotification array{id:string,status:'queued'|'suppressed',requested_locale:string,resolved_locale:string,fallback_used:bool}
 * @phpstan-type InvitationInput array{email:string,workspace_id?:string,application_role_keys?:list<string>,workspace_role_keys?:list<string>,expires_in?:int,hosted_client_id?:string,hosted_redirect_uri?:string,onboarding_method?:string,send_email?:bool,reason?:string}
 * @phpstan-type Invitation array{id:string,email:string,workspace_id:?string,application_role_keys:list<string>,workspace_role_keys:list<string>,status:string,expires_at:string,hosted_client_id?:?string,hosted_redirect_uri?:?string}
 * @phpstan-type InvitationResent array{id:string,last_sent_at:string,resend_available_at:string,expires_at:string}
 * @phpstan-type User array{id:string,application_id:string,email:string,first_name:string,last_name:string,username:?string,locale:string,email_verified:bool,is_org_verified:bool,status:string,custom_attributes:array<string,mixed>,version:int}
 * @phpstan-type Workspace array{id:string,application_id:string,owner_user_id:string,key:string,name:string,metadata:array<string,mixed>,status:string,version:int,created_at:string,updated_at:string}
 * @phpstan-type WorkspaceAccess array{type:string,workspace_id:string,user_id:?string,email:?string,role_keys:list<string>,invitation_id:?string,status:string,expires_at:?string}
 * @phpstan-type EntitlementGrant array{id:string,subject_type:'user'|'workspace',subject_id:string,source_type:string,feature_values:array<string,mixed>,configuration:array<string,mixed>,starts_at:string,expires_at:?string,external_reference:?string}
 * @phpstan-type Subscription array{id:string,subject_type:'user'|'workspace',subject_id:string,price_id:string,provider_id:string,provider_subscription_id:string,status:string,current_period_start:?string,current_period_end:?string,past_due_since:?string,cancel_at:?string,canceled_at:?string,trial_end:?string,cancel_at_period_end:bool,external_reference:?string}
 * @phpstan-type BillingOrderItem array{unit:string,quantity:int,product_id?:string,price_id?:string,description?:string,unit_amount_minor?:int,currency_exponent?:int,tax_behavior?:'inclusive'|'exclusive'|'unspecified',reference?:string,invoice_line_reference?:string,service_start?:string,service_end?:string}
 * @phpstan-type BillingOrderCreate array{strategy?:'direct'|'prepaid'|'postpaid',merchant_id:string,subject_type:'user'|'workspace',subject_id:string,currency:string,total_minor:int,external_reference?:string,lines:list<BillingOrderItem>}
 * @phpstan-type BillingOrderLine array{fulfillment_mode?:'entitlement'|'payment_only'|'credit_balance',credit_balance?:array{denomination:'currency'|'service',unit:string,precision:int,amount:string},tax_code?:string,tax_minor?:int,id:string,unit:string,quantity:int,description:string,unit_amount_minor:int,currency:string,currency_exponent:int,tax_behavior:'inclusive'|'exclusive'|'unspecified',product_id?:string,price_id?:string,reference?:string,invoice_line_reference?:string,service_start?:string,service_end?:string,product_name?:string,product_key?:string,price_key?:string,mode?:string,interval_unit?:string,interval_count?:int,validity_seconds?:int,grace_seconds?:int}
 * @phpstan-type BillingOrderAttempt array{strategy?:'direct'|'prepaid'|'postpaid',previous_id?:string,denial_code?:string,id:string,status:string,payment_ids:list<string>}
 * @phpstan-type BillingOrder array{purpose?:'purchase'|'recharge',id:string,snapshot_id:string,created_at:string,merchant_id?:string,subject_type:'user'|'workspace',subject_id:string,currency:string,total_minor:int,captured_minor?:int,tax_recording?:'pending'|'recorded'|'review_required',external_reference?:string,strategy:'direct'|'prepaid'|'postpaid',status:'open'|'completed',settlement_status:'pending'|'settled',fulfillment_status:'pending'|'fulfilled'|'not_required',settled_attempt_id?:string,fulfillment_source_id?:string,lines:list<BillingOrderLine>,attempts:list<BillingOrderAttempt>}
 * @phpstan-type BillingOrderPage array{items:list<BillingOrder>,next_cursor:?string}
 * @phpstan-type StepRule array{strength:'mfa'|'passkey',max_age_seconds:int}
 * @phpstan-type StepAction array{operation_id:string,action:string,target:string,requirement:StepRule,workspace_id?:string}
 * @phpstan-type StepOperation array{operation_id:string,action:string,target:string,requirement:StepRule,workspace_id?:string,payload_sha256:string}
 * @phpstan-type StepChallenge array{challenge_id:string,nonce:string,expires_at:string,methods:list<'passkey_uv'|'totp'>,requirement:StepRule}
 * @phpstan-type StepReceipt array{application_id:string,user_id:string,session_id:string,operation:StepOperation,auth_time:int,factor:'passkey_uv'|'totp'}
 * @phpstan-type BillingSummary array{subject_type:'user'|'workspace',subject_id:string,billing_profile:?array{id:string,subject_type:'user'|'workspace',subject_id:string,name:?string,email:?string,tax_id:?string,version:int,merchant_id?:?string,default_address_id?:?string,default_address_version?:?int,payment_options?:array{default_strategy:string,choices:list<string>,checkout_available:bool}},subscriptions:list<Subscription>}
 * @phpstan-type CustomCheckoutLine array{description:string,quantity:int,unit_amount_minor:int,currency:'EUR'|'USD'|'GBP'|'CHF',tax_code:string,tax_behavior:'inclusive'|'exclusive',tax_minor:int,reference?:string}
 * @phpstan-type CustomCheckoutCreate array{merchant_id:string,subject_type:'user'|'workspace',subject_id:string,address_id:string,address_version:int,currency:'EUR'|'USD'|'GBP'|'CHF',total_minor:int,lines:list<CustomCheckoutLine>,external_reference:string,reason:string,capture_method?:'automatic'|'manual',allow_partial_capture?:bool,agree_to_expiry_capture?:bool,payment_method:'card'|'sepa_debit',success_uri:string,cancel_uri:string}
 * @phpstan-type CustomCheckout array{order_id:string,attempt_id:string,provider_session_id:string,url:string}
 * @phpstan-type CustomEventInput array{type:string,subject:string,data:array<string,mixed>,correlation_id?:string,causation_id?:string}
 * @phpstan-type PublishedEvent array{id:string,specversion:string,source:string,type:string,subject:string,schema_version:string,data:array<string,mixed>}
 * @phpstan-type ResourceCapability array{key:string,name:string,context:'personal'|'workspace',permissions:list<string>}
 * @phpstan-type OAuthResource array{id:string,application_id:string,uri:string,name:string,enabled:bool,allow_client_metadata:bool,client_ids:list<string>,capabilities:list<ResourceCapability>,version:int,created_at:string,updated_at:string}
 * @phpstan-type OAuthConnection array{id:string,application_id:string,resource_id:string,resource_version:int,user_id:string,client_id:string,session_id:string,capabilities:list<string>,personal_access:bool,workspace_ids:list<string>,expires_at:string,revoked_at:?string,version:int,created_at:string,updated_at:string}
 * @phpstan-type ResourceAccessCheckRequest array{token:string,resource:string,capability:string,workspace_id?:string}
 * @phpstan-type CreditService array{merchant_id:string,subject_type:'user'|'workspace',subject_id:string,unit:string,precision:int}
 * @phpstan-type CreditOperation array{reason:string,external_reference:string,order_id?:string,service?:CreditService,amount?:string,hold_id?:string,ttl_seconds?:int}
 * @phpstan-type CreditReceipt array{status:'held'|'released'|'captured'|'consumed',unit:string,precision:int,reserved:string,consumed:string,released:string,hold_id?:string,charge_id?:string,expires_at?:string}
 * @phpstan-type CreditTotals array{merchant_id:string,unit:string,precision:int,available:string,reserved:string,consumed:string}
 * @phpstan-type CreditEntry array{id:string,created_at:string,unit:string,kind:string,amount:string,hold_status?:string,expires_at?:string}
 * @phpstan-type CreditHistory array{totals:list<CreditTotals>,items:list<CreditEntry>,next_cursor?:string}
 * @phpstan-type ResourceAccessCheckResponse array{allowed:bool,reason:string,user_id?:string,connection_id?:string,workspace_id?:string}
 */
final class MachineClient
{
    /**
     * @param PaymentSearch $filters
     * @return array{items:list<PaymentAuthorization>,next_cursor:?string}
     */
    public function listPayments(array $filters = []): array
    {
        $query = http_build_query($filters, '', '&', PHP_QUERY_RFC3986);
        return $this->request('GET', '/billing/payments' . ($query === '' ? '' : '?' . $query));
    }

    /** @return PaymentAuthorization */
    public function getPayment(string $id): array
    {
        return $this->request('GET', '/billing/payments/' . rawurlencode($id));
    }

    /**
     * @param array{reason:string,amount_minor?:int,currency?:string,fulfillEntitlement?:bool} $input
     * @return PaymentDecisionResult
     */
    public function capturePayment(string $id, array $input, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/payments/' . rawurlencode($id) . '/capture', $input, $idempotencyKey);
    }

    /**
     * @param array{reason:string} $input
     * @return PaymentDecisionResult
     */
    public function releasePayment(string $id, array $input, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/payments/' . rawurlencode($id) . '/release', $input, $idempotencyKey);
    }

    public function administration(): ApplicationAdministrationClient { return new ApplicationAdministrationClient($this->baseUrl, $this->applicationId, fn(): string => $this->token(), $this->transport, $this->renewStaleToken(...)); }
    private ?string $accessToken = null;
    private int $expiresAt = 0;
    private readonly ?\Closure $transport;

    /**
     * @param list<string> $scopes
     * @param callable(string,string,list<string>,?string):array<string,mixed>|null $transport Optional HTTP transport; failures must throw.
     */
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $applicationId,
        private readonly string $clientId,
        private string $clientSecret,
        private readonly array $scopes = [],
        ?callable $transport = null,
    ) {
        $this->transport = $transport === null ? null : \Closure::fromCallable($transport);
        if ($baseUrl === '' || $applicationId === '' || $clientId === '' || $clientSecret === '') {
            throw new RuntimeException('Platform93 machine client requires base URL, application ID, client ID, and client secret.');
        }
    }

    public function updateSecret(string $secret): void
    {
        if ($secret === '') {
            throw new RuntimeException('Platform93 machine client secret is required.');
        }
        $this->clientSecret = $secret;
        $this->accessToken = null;
        $this->expiresAt = 0;
    }

    /** @param NotificationInput $notification @return QueuedNotification */
    public function sendNotification(array $notification, string $idempotencyKey): array
    {
        return $this->request('POST', '/notifications', $notification, $idempotencyKey);
    }

    /** @param InvitationInput $invitation @return Invitation */
    public function createInvitation(array $invitation, string $idempotencyKey): array
    {
        return $this->administration()->createInvitation($invitation, $idempotencyKey);
    }

    /** @return array{items:list<Invitation>,next_cursor:?string} */
    public function listInvitations(): array
    {
        return $this->request('GET', '/invitations');
    }

    /** @return Invitation */
    public function getInvitation(string $id): array
    {
        return $this->request('GET', '/invitations/' . rawurlencode($id));
    }

    /** @return InvitationResent */
    public function resendInvitation(string $id, string $reason, string $etag, string $idempotencyKey): array
    {
        return $this->administration()->rotateInvitation($id, true, $reason, $etag, $idempotencyKey);
    }

    public function revokeInvitation(string $id, string $reason, string $etag): void
    {
        $this->administration()->revokeInvitation($id, $reason, $etag);
    }

    /** @return array{items:list<User>,next_cursor:?string} */
    public function listUsers(): array
    {
        return $this->request('GET', '/users');
    }

    /** @param ResourceAccessCheckRequest $input @return ResourceAccessCheckResponse */
    public function checkResourceAccess(array $input): array
    {
        return $this->request('POST', '/service/resource-access/check', $input);
    }

    /**
     * @param StepAction $action
     * @return StepOperation
     */
    private function stepOperation(array $action, string $payload): array
    {
        $rule = $action['requirement'] ?? [];
        $age = $rule['max_age_seconds'] ?? null;
        if (!is_int($age) || $age < 1 || $age > 300 || !in_array($rule['strength'] ?? null, ['mfa', 'passkey'], true)) {
            throw new RuntimeException('Invalid step-up requirement.');
        }
        $action['payload_sha256'] = hash('sha256', $payload);
        return $action;
    }

    private function stepPost(string $path, string $userToken, array $body, int $status): array
    {
        if (trim($userToken) === '' || strpbrk($userToken, "\r\n") !== false || ($machine = $this->token()) === '') {
            throw new RuntimeException('Invalid step-up credentials.');
        }
        return $this->http('POST', '/v1/applications/' . rawurlencode($this->applicationId) . '/service/step-up/' . $path,
            ['Accept: application/json', 'Content-Type: application/json', 'Authorization: Bearer ' . $machine,
             'Step-Up-User: ' . $userToken], json_encode($body, JSON_THROW_ON_ERROR), $status);
    }

    /**
     * @param StepAction $action
     * @return StepChallenge
     */
    public function startStepUp(string $userToken, array $action, string $payload): array
    {
        $operation = $this->stepOperation($action, $payload);
        $result = $this->stepPost('challenges', $userToken, $operation, 201);
        $rule = $result['requirement'] ?? [];
        $age = $rule['max_age_seconds'] ?? null;
        $methods = $result['methods'] ?? [];
        $expires = $result['expires_at'] ?? '';
        if (!is_string($result['challenge_id'] ?? null) || $result['challenge_id'] === ''
            || !is_string($result['nonce'] ?? null) || $result['nonce'] === ''
            || !is_string($expires) || !preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/D', $expires)
            || strtotime($expires) <= time() || !is_array($methods) || !array_is_list($methods) || !$methods
            || !is_int($age) || $age < 1 || $age > $operation['requirement']['max_age_seconds']
            || !in_array($rule['strength'] ?? null, [$operation['requirement']['strength'], 'passkey'], true)) {
            throw new RuntimeException('Invalid step-up challenge.');
        }
        foreach ($methods as $method) {
            if ($method !== 'passkey_uv' && !($method === 'totp' && $rule['strength'] === 'mfa')) {
                throw new RuntimeException('Invalid step-up method.');
            }
        }
        return $result;
    }

    /**
     * Never cache receipts. Persist the operation ID with the application's side effect.
     * @param StepAction $action
     * @return StepReceipt
     */
    public function consumeStepUp(string $userToken, string $assertion, array $action, string $payload): array
    {
        if (!str_starts_with($assertion, 'p93_step_')) {
            throw new RuntimeException('Invalid step-up assertion.');
        }
        $operation = $this->stepOperation($action, $payload);
        $receipt = $this->stepPost('consume', $userToken, ['operation' => $operation, 'assertion' => $assertion], 200);
        $bound = $receipt['operation'] ?? null;
        if (!is_array($bound) || !is_array($bound['requirement'] ?? null)) {
            throw new RuntimeException('Missing step-up operation.');
        }
        // JSON object order is insignificant, but scalar types must match exactly.
        ksort($bound);
        ksort($bound['requirement']);
        ksort($operation);
        ksort($operation['requirement']);
        $rule = $operation['requirement'];
        $factor = $receipt['factor'] ?? null;
        $now = time();
        if ($bound !== $operation || ($receipt['application_id'] ?? null) !== $this->applicationId
            || !is_string($receipt['user_id'] ?? null) || $receipt['user_id'] === ''
            || !is_string($receipt['session_id'] ?? null) || $receipt['session_id'] === ''
            || !is_int($receipt['auth_time'] ?? null) || $receipt['auth_time'] > $now
            || $now - $receipt['auth_time'] >= $rule['max_age_seconds']
            || !($factor === 'passkey_uv' || ($factor === 'totp' && $rule['strength'] === 'mfa'))) {
            throw new RuntimeException('Invalid step-up receipt.');
        }
        return $receipt;
    }

    /** @return User */
    public function getUser(string $id): array
    {
        return $this->request('GET', '/users/' . rawurlencode($id));
    }

    /** @return array{items:list<Workspace>,next_cursor:?string} */
    public function listWorkspaces(): array
    {
        return $this->request('GET', '/workspaces');
    }

    /** @return Workspace */
    public function getWorkspace(string $id): array
    {
        return $this->request('GET', '/service/workspaces/' . rawurlencode($id));
    }

    /** @return array{items:list<WorkspaceAccess>,next_cursor:?string} */
    public function getWorkspaceAccess(string $id): array
    {
        return $this->request('GET', '/service/workspaces/' . rawurlencode($id) . '/access');
    }

    /** @return array{items:list<EntitlementGrant>,next_cursor:?string} */
    public function getEntitlements(string $subjectType, string $subjectId): array
    {
        return $this->request('GET', '/subjects/' . $this->subject($subjectType, $subjectId) . '/entitlements');
    }

    /**
     * @param CustomCheckoutCreate $input
     * @return CustomCheckout
     */
    public function createCustomCheckout(array $input, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/custom-checkouts', $input, $idempotencyKey);
    }

    /**
     * @param array{payment_method_id:string,order:CustomCheckoutCreate} $input
     * @return array{order_id:string,attempt_id:string,status:'pending'|'action_required'|'succeeded'|'declined',amount_minor:int,currency:string}
     */
    public function chargeCustom(array $input, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/custom-charges', $input, $idempotencyKey);
    }

    /** @param array<string,string> $input @return array<string,mixed> */
    public function chargeCatalog(array $input, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/catalog-charges', $input, $idempotencyKey);
    }

    /** @return array{items:list<array<string,mixed>>} */
    public function listCatalogCharges(?string $cursor = null): array
    {
        return $this->request('GET', '/billing/catalog-charges'.($cursor ? '?cursor='.rawurlencode($cursor) : ''));
    }

    /** @return BillingSummary */
    public function getBilling(string $subjectType, string $subjectId): array
    {
        return $this->request('GET', '/subjects/' . $this->subject($subjectType, $subjectId) . '/billing');
    }

    /** @return BillingOrderPage */
    public function listBillingOrders(?string $cursor = null, ?int $limit = null): array
    {
        $query = http_build_query(['cursor' => $cursor, 'limit' => $limit], '', '&', PHP_QUERY_RFC3986);
        return $this->request('GET', '/billing/orders' . ($query === '' ? '' : '?' . $query));
    }

    /** @return BillingOrder */
    public function getBillingOrder(string $orderId): array
    {
        return $this->request('GET', '/billing/orders/' . rawurlencode($orderId));
    }

    /**
     * @param BillingOrderCreate $order
     * @return BillingOrder
     */
    public function createBillingOrder(array $order, string $idempotencyKey): array
    {
        $length = strlen(trim($idempotencyKey));
        if ($length < 8 || $length > 255 || strpbrk($idempotencyKey, "\r\n") !== false) {
            throw new RuntimeException('Invalid billing order idempotency key.');
        }
        return $this->request('POST', '/billing/orders', $order, $idempotencyKey);
    }

    /**
     * Reuse the same attempt_id for retries and to close a reservation.
     * @param array{action:'purchase'|'reserve'|'capture'|'release',attempt_id:string,previous_id?:string,amount_minor?:int} $operation
     * @return array{attempt_id:string,status:'reserved'|'charged'|'released',amount_minor:int,expires_at?:string,charge_id?:string}
     */
    public function postpaidOrder(string $orderId, array $operation): array
    {
        return $this->request('POST', '/billing/orders/' . rawurlencode($orderId) . '/postpaid', $operation);
    }

    /**
     * @param CreditOperation $operation
     * @return CreditReceipt
     */
    public function consumeCredits(array $operation, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/credits/consume', $operation, $idempotencyKey);
    }

    /**
     * @param CreditOperation $operation
     * @return CreditReceipt
     */
    public function reserveCredits(array $operation, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/credits/reserve', $operation, $idempotencyKey);
    }

    /**
     * @param CreditOperation $operation
     * @return CreditReceipt
     */
    public function captureCredits(array $operation, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/credits/capture', $operation, $idempotencyKey);
    }

    /**
     * @param CreditOperation $operation
     * @return CreditReceipt
     */
    public function releaseCredits(array $operation, string $idempotencyKey): array
    {
        return $this->request('POST', '/billing/credits/release', $operation, $idempotencyKey);
    }

    /** @return CreditHistory */
    public function getCreditHistory(string $subjectType, string $subjectId, ?string $cursor = null): array
    {
        $path = '/subjects/' . $this->subject($subjectType, $subjectId) . '/billing/credits';
        if ($cursor !== null && $cursor !== '') {
            $path .= '?cursor=' . rawurlencode($cursor);
        }
        return $this->request('GET', $path);
    }

    public function cancelWorkspaceBilling(string $workspaceId, string $idempotencyKey, bool $atPeriodEnd = true): void
    {
        $this->request('POST', '/subjects/' . $this->subject('workspace', $workspaceId) . '/billing/cancel', ['at_period_end' => $atPeriodEnd], $idempotencyKey);
    }

    /** @param CustomEventInput $event @return PublishedEvent */
    public function publishEvent(array $event, string $idempotencyKey): array
    {
        return $this->request('POST', '/events', $event, $idempotencyKey);
    }

    private function subject(string $type, string $id): string
    {
        if (!in_array($type, ['user', 'workspace'], true)) {
            throw new RuntimeException('Platform93 subject type must be user or workspace.');
        }
        return $type . '/' . rawurlencode($id);
    }

    /** @param array<string,mixed>|null $body @return array<string,mixed> */
    private function request(string $method, string $path, ?array $body = null, ?string $idempotencyKey = null): array
    {
        $token = $this->token();
        $headers = ['Accept: application/json', 'Authorization: Bearer ' . $token];
        $content = null;
        if ($body !== null) {
            $content = json_encode($body, JSON_THROW_ON_ERROR);
            $headers[] = 'Content-Type: application/json';
        }
        if ($idempotencyKey !== null) {
            $headers[] = 'Idempotency-Key: ' . $idempotencyKey;
        }
        $url = '/v1/applications/' . rawurlencode($this->applicationId) . $path;
        try {
            return $this->http($method, $url, $headers, $content);
        } catch (Platform93HttpException $error) {
            if ($error->status !== 401 || $error->problemCode !== 'authorization_stale') {
                throw $error;
            }
        }
        $headers[1] = 'Authorization: Bearer ' . $this->renewStaleToken($token);
        return $this->http($method, $url, $headers, $content);
    }

    private function renewStaleToken(string $rejected): string
    {
        if ($this->accessToken === $rejected) {
            $this->expiresAt = 0;
        }
        return $this->token();
    }

    /** Supply a current machine credential to a live verifier. */
    public function machineAccessToken(): string
    {
        return $this->token();
    }

    private function token(): string
    {
        if ($this->accessToken !== null && time() < $this->expiresAt - 30) {
            return $this->accessToken;
        }
        $form = ['grant_type' => 'client_credentials'];
        if ($this->scopes !== []) {
            $form['scope'] = implode(' ', $this->scopes);
        }
        $payload = $this->http('POST', '/oidc/token', [
            'Accept: application/json',
            'Content-Type: application/x-www-form-urlencoded',
            'Authorization: Basic ' . base64_encode($this->clientId . ':' . $this->clientSecret),
        ], http_build_query($form));
        if (!isset($payload['access_token']) || !is_string($payload['access_token'])) {
            throw new RuntimeException('Platform93 token response did not contain an access token.');
        }
        $this->accessToken = $payload['access_token'];
        $this->expiresAt = time() + max(1, (int) ($payload['expires_in'] ?? 300));
        return $this->accessToken;
    }

    /** @param list<string> $headers @return array<string,mixed> */
    private function http(string $method, string $path, array $headers, ?string $content, ?int $expectedStatus = null): array
    {
        if ($this->transport !== null) {
            return ($this->transport)($method, rtrim($this->baseUrl, '/') . $path, $headers, $content);
        }
        $context = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $content ?? '',
            'ignore_errors' => true,
            'follow_location' => 0,
            'timeout' => 30,
        ]]);
        $response = @file_get_contents(rtrim($this->baseUrl, '/') . $path, false, $context);
        $statusLine = $http_response_header[0] ?? 'HTTP/1.1 500';
        preg_match('/\s(\d{3})\s/', $statusLine, $matches);
        $status = (int) ($matches[1] ?? 500);
        if ($response === false || $status < 200 || $status >= 300 || ($expectedStatus !== null && $status !== $expectedStatus)) {
            $problem = json_decode(substr((string) $response, 0, 4096), true);
            $code = $problem['code'] ?? null;
            throw new Platform93HttpException($status, is_string($code) ? $code : null);
        }
        if ($response === '') {
            return [];
        }
        $decoded = json_decode($response, true, 512, JSON_THROW_ON_ERROR);
        return is_array($decoded) ? $decoded : [];
    }
}
