<?php
declare(strict_types=1);

require_once __DIR__.'/../src/MachineClient.php';

use Supaapps\Platform93\MachineClient;

$calls = [];
$client = new MachineClient('https://platform93.example', 'app', 'machine', 'fixture', [],
    static function (string $method, string $url, array $headers, ?string $body) use (&$calls): array {
        if (str_ends_with($url, '/oidc/token')) return ['access_token' => 'machine', 'expires_in' => 300];
        $base = 'https://platform93.example/v1/applications/app/billing/payments';
        if ($url === $base.'?external_reference=A%26B') return ['items' => [], 'next_cursor' => null];
        if ($url === $base.'/hold') return ['id' => 'hold', 'price_id' => null];
        $key = array_values(array_filter($headers, static fn(string $h): bool => str_starts_with($h, 'Idempotency-Key: ')));
        $calls[] = [$method, str_replace($base, '', $url), json_decode((string) $body, true, 32, JSON_THROW_ON_ERROR), $key];
        return ['status' => 'succeeded'];
    });
if ($client->listPayments(['external_reference' => 'A&B'])['items'] !== [] || $client->getPayment('hold')['id'] !== 'hold') {
    throw new RuntimeException('Unexpected payment read');
}
$capture = ['reason' => 'Delivered', 'amount_minor' => 7500, 'fulfillEntitlement' => true];
$client->capturePayment('hold', $capture, 'capture-key');
$client->releasePayment('other', ['reason' => 'Canceled'], 'release-key');
if ($calls !== [
    ['POST', '/hold/capture', $capture, ['Idempotency-Key: capture-key']],
    ['POST', '/other/release', ['reason' => 'Canceled'], ['Idempotency-Key: release-key']],
]) {
    throw new RuntimeException('Payment operation lost its body or key');
}
