<?php
declare(strict_types=1);

require __DIR__.'/../src/MachineClient.php';
require __DIR__.'/../src/Platform93HttpException.php';

use Supaapps\Platform93\MachineClient;

$input = ['merchant_id' => 'seller', 'subject_type' => 'user', 'subject_id' => 'user', 'currency' => 'EUR',
    'total_minor' => 250, 'address_id' => 'address', 'address_version' => 1, 'reason' => 'Approved quote',
    'payment_method' => 'card', 'external_reference' => 'purchase', 'success_uri' => 'https://example.test/ok',
    'cancel_uri' => 'https://example.test/back', 'lines' => [['description' => 'Setup', 'quantity' => 2,
    'unit_amount_minor' => 125, 'currency' => 'EUR', 'tax_code' => 'txcd_10000000', 'tax_behavior' => 'inclusive', 'tax_minor' => 0]]];
$client = new MachineClient('https://platform93.example', 'app', 'machine', 'fixture', [],
    static function (string $method, string $url, array $headers, ?string $body) use (&$input): array {
        if (str_ends_with($url, '/oidc/token')) return ['access_token' => 'machine', 'expires_in' => 300];
        if (str_ends_with($url, '/v1/applications/app/billing/catalog-charges')) {
            if ($method === 'GET') return ['items' => []];
            if (!in_array('Idempotency-Key: charge-once', $headers, true)) throw new RuntimeException('Missing key');
            return ['status' => 'pending'];
        }
        if (str_ends_with($url, '/v1/applications/app/billing/custom-charges')) {
            if ($method !== 'POST' || !in_array('Idempotency-Key: saved-order', $headers, true)
                || json_decode((string) $body, true, 32, JSON_THROW_ON_ERROR) !== ['payment_method_id' => 'method', 'order' => $input]) {
                throw new RuntimeException('Invalid custom charge request.');
            }
            return ['status' => 'pending'];
        }
        if (str_ends_with($url, '/v1/applications/app/billing/custom-checkouts')) {
            if ($method !== 'POST' || !in_array('Idempotency-Key: custom-order', $headers, true)
                || !in_array('Authorization: Bearer machine', $headers, true)
                || json_decode((string) $body, true, 32, JSON_THROW_ON_ERROR) !== $input) {
                throw new RuntimeException('Invalid custom checkout request.');
            }
            return ['order_id' => 'order'];
        }
        if (str_ends_with($url, '/v1/applications/app/billing/orders/order%2Fid/postpaid')) {
            if ($method !== 'POST' || !in_array('Authorization: Bearer machine', $headers, true)
                || json_decode((string) $body, true, 32, JSON_THROW_ON_ERROR) !== ['action' => 'capture', 'attempt_id' => 'attempt', 'amount_minor' => 750]) {
                throw new RuntimeException('Unexpected postpaid capture request.');
            }
            return ['attempt_id' => 'attempt', 'status' => 'charged', 'amount_minor' => 750, 'charge_id' => 'charge'];
        }
        if (str_ends_with($url, '/billing/cancel')) {
            if ($method !== 'POST' || !in_array('Idempotency-Key: cancel-key', $headers, true)
                || json_decode((string) $body, true, 32, JSON_THROW_ON_ERROR) !== ['at_period_end' => false]) {
                throw new RuntimeException('Cancellation request did not preserve its body/key.');
            }
            return [];
        }
        return ['subscriptions' => [['provider_subscription_id' => 'sub_fixture', 'past_due_since' => '2026-10-01T00:00:00Z']]];
    });
$summary = $client->getBilling('workspace', 'workspace');
if ($summary['subscriptions'][0]['provider_subscription_id'] !== 'sub_fixture') {
    throw new RuntimeException('Billing summary lost its provider identifier.');
}
$client->cancelWorkspaceBilling('workspace', 'cancel-key', false);
if ($client->chargeCatalog(['price_id' => 'price'], 'charge-once')['status'] !== 'pending'
    || $client->listCatalogCharges()['items'] !== []) throw new RuntimeException('Catalog collection failed.');
if ($client->chargeCustom(['payment_method_id' => 'method', 'order' => $input], 'saved-order')['status'] !== 'pending') {
    throw new RuntimeException('Unexpected custom charge result.');
}
if ($client->createCustomCheckout($input, 'custom-order')['order_id'] !== 'order') {
    throw new RuntimeException('Missing order.');
}
$input += ['capture_method' => 'manual', 'allow_partial_capture' => true, 'agree_to_expiry_capture' => false];
if ($client->createCustomCheckout($input, 'custom-order')['order_id'] !== 'order') {
    throw new RuntimeException('Missing manual order.');
}

$requests = [];
$credits = new MachineClient('https://platform93.example', 'app', 'machine', 'fixture', [],
    static function (string $method, string $url, array $headers, ?string $body) use (&$requests): array {
        if (str_ends_with($url, '/oidc/token')) return ['access_token' => 'machine', 'expires_in' => 300];
        if (!in_array('Authorization: Bearer machine', $headers, true)) throw new RuntimeException('Missing token.');
        $requests[] = [$method, $url, $headers, $body];
        if ($method === 'GET') return ['totals' => [['available' => '9007199254740993']], 'items' => []];
        return ['consumed' => '9007199254740993'];
    });
foreach (['consume', 'reserve', 'capture', 'release'] as $action) {
    $operation = ['reason' => 'Usage', 'external_reference' => 'job', 'service' => [
        'merchant_id' => 'seller', 'subject_type' => 'workspace', 'subject_id' => 'team', 'unit' => 'CPU', 'precision' => 2,
    ]];
    if ($action !== 'release') $operation['amount'] = '90071992547409.93';
    if ($action === 'reserve') $operation['ttl_seconds'] = 60;
    if ($action === 'capture' || $action === 'release') $operation['hold_id'] = 'hold';
    $receipt = $credits->{$action.'Credits'}($operation, 'credit-'.$action);
    [$method, $url, $headers, $body] = array_pop($requests);
    if ($receipt['consumed'] !== '9007199254740993' || $method !== 'POST'
        || !str_ends_with($url, '/v1/applications/app/billing/credits/'.$action)
        || !in_array('Idempotency-Key: credit-'.$action, $headers, true)
        || json_decode($body, true, 32, JSON_THROW_ON_ERROR) !== $operation) {
        throw new RuntimeException('Invalid credit request: '.$action);
    }
}
$page = $credits->getCreditHistory('workspace', 'team', 'next+page');
if ($page['totals'][0]['available'] !== '9007199254740993'
    || !str_ends_with($requests[0][1], '/v1/applications/app/subjects/workspace/team/billing/credits?cursor=next%2Bpage')) {
    throw new RuntimeException('Invalid credit history.');
}
$receipt = $client->postpaidOrder('order/id', ['action' => 'capture', 'attempt_id' => 'attempt', 'amount_minor' => 750]);
if ($receipt['charge_id'] !== 'charge' || $receipt['amount_minor'] !== 750) {
    throw new RuntimeException('Postpaid receipt lost its charge or captured amount.');
}

function checkContract(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}

$base = 'https://platform93.example/v1/applications/app';
$calls = [];
$client = new MachineClient('https://platform93.example', 'app', 'machine', 'fixture', [],
    static function (string $method, string $url, array $headers, ?string $body) use (&$calls, &$response): array {
        if (str_ends_with($url, '/oidc/token')) {
            checkContract(!in_array('Step-Up-User: user', $headers, true), 'User token sent to token endpoint.');
            return ['access_token' => 'machine'];
        }
        checkContract(in_array('Authorization: Bearer machine', $headers, true), 'Expected machine authorization.');
        $calls[] = [$method, $url, $headers, $body === null ? null : json_decode($body, true, 32, JSON_THROW_ON_ERROR)];
        return $response;
    });

$order = ['subject_type' => 'workspace', 'subject_id' => 'workspace', 'merchant_id' => 'seller',
    'currency' => 'EUR', 'total_minor' => 250, 'lines' => [
        ['product_id' => 'product', 'price_id' => 'price', 'unit' => 'seat', 'quantity' => 1],
        ['description' => 'Setup', 'quantity' => 1, 'unit' => 'item', 'unit_amount_minor' => 0,
         'currency_exponent' => 2, 'tax_behavior' => 'exclusive'],
    ]];
$response = $order + ['id' => 'order', 'attempts' => [['id' => 'attempt', 'status' => 'pending', 'payment_ids' => ['payment']]]];
checkContract($client->createBillingOrder($order, 'order-key') === $response, 'Order response changed.');
[$method, $url, $headers, $body] = $calls[0];
checkContract($method === 'POST' && $url === $base.'/billing/orders' && $body === $order
    && in_array('Idempotency-Key: order-key', $headers, true), 'Incorrect order request.');
checkContract($client->getBillingOrder('a/b')['attempts'][0]['payment_ids'] === ['payment'], 'Missing payments.');
$response = ['items' => [$response], 'next_cursor' => 'next'];
checkContract($client->listBillingOrders() === $response, 'Order page changed.');
$client->listBillingOrders('a&b', 2);
foreach (['/a%2Fb', '', '?cursor=a%26b&limit=2'] as $index => $suffix) {
    [$method, $url, $headers, $body] = $calls[$index + 1];
    checkContract($method === 'GET' && $url === $base.'/billing/orders'.$suffix && $body === null
        && !preg_grep('/^Idempotency-Key:/', $headers), 'Incorrect order read.');
}

try {
    $client->createBillingOrder($order, '');
    throw new LogicException('Empty order key accepted.');
} catch (RuntimeException $error) {
    checkContract($error->getMessage() === 'Invalid billing order idempotency key.', 'Unexpected order failure.');
}

$action = ['operation_id' => 'operation', 'action' => 'approve', 'target' => 'order', 'workspace_id' => 'workspace',
    'requirement' => ['strength' => 'mfa', 'max_age_seconds' => 60]];
$payload = "\x00\xff";
$operation = $action + ['payload_sha256' => hash('sha256', $payload)];
$response = ['challenge_id' => 'challenge', 'nonce' => 'nonce', 'expires_at' => '2099-01-01T00:00:00Z',
    'methods' => ['passkey_uv'], 'requirement' => ['strength' => 'passkey', 'max_age_seconds' => 30]];
checkContract($client->startStepUp('user', $action, $payload) === $response, 'Challenge changed.');
$receipt = ['application_id' => 'app', 'user_id' => 'user', 'session_id' => 'session', 'auth_time' => time(),
    'factor' => 'passkey_uv', 'operation' => array_reverse($operation)];
$response = $receipt;
checkContract($client->consumeStepUp('user', 'p93_step_test', $action, $payload) === $receipt, 'Receipt changed.');
foreach (['challenges' => $operation, 'consume' => ['operation' => $operation, 'assertion' => 'p93_step_test']] as $path => $input) {
    [$method, $url, $headers, $body] = $calls[$path === 'challenges' ? 4 : 5];
    checkContract($method === 'POST' && $url === $base.'/service/step-up/'.$path && $body === $input
        && in_array('Step-Up-User: user', $headers, true), 'Incorrect step-up request.');
}
foreach ([['application_id' => 'other'], ['session_id' => ''], ['auth_time' => time() - 60],
          ['auth_time' => time() + 60], ['factor' => 'password'], ['operation' => ['target' => 'other'] + $operation],
          ['operation' => ['payload_sha256' => hash('sha256', 'changed')] + $operation]] as $change) {
    $response = $change + $receipt;
    try {
        $client->consumeStepUp('user', 'p93_step_test', $action, $payload);
    } catch (RuntimeException $error) {
        checkContract($error->getMessage() === 'Invalid step-up receipt.', 'Unexpected verification failure.');
        continue;
    }
    throw new RuntimeException('Invalid step-up receipt accepted.');
}
$action['requirement']['strength'] = 'passkey';
$response = ['factor' => 'totp', 'operation' => $action + ['payload_sha256' => hash('sha256', $payload)]] + $receipt;
try {
    $client->consumeStepUp('user', 'p93_step_test', $action, $payload);
    throw new LogicException('TOTP accepted for a passkey requirement.');
} catch (RuntimeException $error) {
    checkContract($error->getMessage() === 'Invalid step-up receipt.', 'Unexpected factor failure.');
}
echo "Machine billing and step-up contracts pass\n";
