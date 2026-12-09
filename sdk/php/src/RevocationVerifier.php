<?php
declare(strict_types=1);
namespace Supaapps\Platform93;

final class RevocationVerifier {
    /** @var array<string, array{ids: array<string, bool>, etag: string, next: int}> */
    private static array $snapshots = [];
    private string $root;
    private string $key;
    private \Closure $request;
    private ?\Closure $machineToken;
    private bool $useApcu;

    /**
     * The transport must use verified TLS, a bounded timeout, and no redirects.
     * @param callable(string,string,array<string,string>,?string):array{status:int,headers:array<string,string>,body:string} $request
     * @param (callable():string)|null $machineToken Omit for cached mode; supply for live mode.
     */
    public function __construct(private Verifier $verifier, string $issuer, string $app, callable $request, ?callable $machineToken = null) {
        $url = parse_url($issuer);
        if (($url['scheme'] ?? null) !== 'https' || empty($url['host']) || isset($url['user']) || !ResourceAuthorization::uuid($app)) {
            throw new \InvalidArgumentException('Invalid Platform93 verification context');
        }
        $origin = 'https://'.$url['host'].(isset($url['port']) ? ':'.$url['port'] : '');
        $this->root = $origin.'/v1/applications/'.$app.'/authorization';
        $this->key = rtrim($issuer, '/').'/'.$app;
        $this->request = \Closure::fromCallable($request);
        $this->machineToken = $machineToken === null ? null : \Closure::fromCallable($machineToken);
        $this->useApcu = function_exists('apcu_enabled') && apcu_enabled();
        if ($machineToken === null && in_array(PHP_SAPI, ['fpm-fcgi', 'cgi-fcgi'], true) && !$this->useApcu) {
            throw new \InvalidArgumentException('Cached Platform93 verification requires APCu on PHP-FPM, or use live verification.');
        }
    }

    public function verify(string $token): Claims {
        $claims = $this->verifier->verify($token);
        if (!empty($claims->values['act'])) {
            if ($this->machineToken !== null) throw new \UnexpectedValueException('invalid_access_token');
            return $claims;
        }
        $jti = $claims->values['jti'] ?? null;
        $app = $claims->values['application_id'];
        if (!ResourceAuthorization::uuid($jti) || $this->key !== rtrim($claims->values['iss'], '/').'/'.$app ||
            (array)$claims->values['aud'] !== ['platform93:application:'.$app] || ($claims->values['exp'] ?? 0) <= time() - 30) {
            throw new \UnexpectedValueException('invalid_access_token');
        }
        if ($this->machineToken !== null) {
            $this->verifyLive($token);
        } else {
            $this->verifyCached($jti);
        }
        return $claims;
    }

    private function verifyLive(string $token): void {
        try {
            $reply = ($this->request)('POST', $this->root.'/verify-token', [
                'Authorization' => 'Bearer '.($this->machineToken)(),
                'Content-Type' => 'application/json',
            ], json_encode(['access_token' => $token], JSON_THROW_ON_ERROR));
            if ($reply['status'] === 204) return;
            $headers = array_change_key_case($reply['headers'], CASE_LOWER);
            $code = $reply['status'] === 401 && ($headers['x-platform93-verification-target'] ?? '') === 'true'
                ? (json_decode($reply['body'], true)['code'] ?? null) : null;
        } catch (\Exception) {
            throw new \RuntimeException('authorization_unavailable');
        }
        if ($code === 'authorization_stale') throw new \UnexpectedValueException($code);
        if (in_array($code, ['invalid_access_token', 'inactive_user_session', 'inactive_machine_client', 'oauth_consent_inactive'], true)) {
            throw new \UnexpectedValueException('invalid_access_token');
        }
        throw new \RuntimeException('authorization_unavailable');
    }

    private function verifyCached(string $jti): void {
        $key = 'platform93-revocations:'.hash('sha256', $this->key);
        $stored = $this->useApcu ? apcu_fetch($key) : (self::$snapshots[$key] ?? null);
        $snapshot = is_array($stored) ? $stored : ['ids' => [], 'etag' => '', 'next' => 0];
        $now = hrtime(true);
        if ($now >= $snapshot['next'] && (!$this->useApcu || apcu_add($key.':poll', true, 30))) {
            $snapshot['next'] = $now + 30_000_000_000;
            try {
                $reply = ($this->request)('GET', $this->root.'/revocations',
                    $snapshot['etag'] !== '' ? ['If-None-Match' => $snapshot['etag']] : [], null);
                if ($reply['status'] === 200) {
                    $ids = json_decode($reply['body'], false, 8, JSON_THROW_ON_ERROR);
                    if (is_array($ids) && count(array_filter($ids, [ResourceAuthorization::class, 'uuid'])) === count($ids)) {
                        $snapshot['ids'] = array_fill_keys($ids, true);
                        $snapshot['etag'] = array_change_key_case($reply['headers'], CASE_LOWER)['etag'] ?? '';
                    }
                }
            } catch (\Exception) {
                // Keep the last complete snapshot when the feed is unavailable.
            }
            if ($this->useApcu) {
                apcu_store($key, $snapshot);
            } else {
                self::$snapshots[$key] = $snapshot;
            }
        }
        if (isset($snapshot['ids'][$jti])) throw new \UnexpectedValueException('authorization_stale');
    }
}
