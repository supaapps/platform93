<?php
use Supaapps\Platform93\MachineClient;
use Supaapps\Platform93\Webhook;

require 'vendor/autoload.php';
$f = json_decode(getenv('FIXTURE'), true, flags: JSON_THROW_ON_ERROR);
$c = new MachineClient($f['URL'], $f['App'], $f['Client'], 'fixture-secret', explode(' ', getenv('SCOPES')));
$b = $c->getBilling('user', $f['User']);
if ($b['billing_profile']['subject_id'] !== $f['User'] || count($b['subscriptions']) !== 1 ||
    $b['subscriptions'][0]['status'] !== 'trialing' || strtotime($b['subscriptions'][0]['trial_end']) <= time()) {
    throw new Exception('billing');
}
if (count($c->getEntitlements('user', $f['User'])['items']) !== 2) {
    throw new Exception('grants');
}
$event = Webhook::verify($f['Event'], getenv('SIGNATURE'), 'fixture');
Webhook::assertSupportedPlatformEvent($event);
if ($event['type'] !== 'entitlement.granted') {
    throw new Exception('event');
}
try {
    Webhook::verify($f['Event'].' ', getenv('SIGNATURE'), 'fixture');
    throw new Exception('tampered event');
} catch (UnexpectedValueException) {
    echo 'PASS '.getenv('LABEL')." PHP machine billing, grants and signed event\n";
}
