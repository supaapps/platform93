<?php
declare(strict_types=1);

namespace Supaapps\Platform93;

use Closure;
use RuntimeException;

/**
 * @phpstan-type InvoiceSummary array{id:string,kind:string,source:string,external_id:string,number:string,issued_on:string,due_on:string,currency:string,net_minor:string,tax_minor:string,gross_minor:string,open_minor:?string,paid_minor:?string,credited_minor:?string,waived_minor:?string,status:string,format:string,downloadable:bool}
 * @phpstan-import-type User from MachineClient
 * @phpstan-import-type InvitationInput from MachineClient
 * @phpstan-import-type Invitation from MachineClient
 * @phpstan-type ManagedUserCreate array{email:string,reason:string,first_name?:string,last_name?:string,username?:string,locale?:string,email_verified?:bool,is_org_verified?:bool,custom_attributes?:array<string,mixed>}
 * @phpstan-type ManagedUserUpdate array{reason:string,first_name?:string,last_name?:string,username?:string,locale?:string}
 * @phpstan-type RoleAssignment array{id:string,user_id:?string,role_id:string,workspace_id:?string,role_key?:string,role_scope?:string}
 * @phpstan-type Role array{id:string,key:string,name:string,scope:string,permissions:list<string>}
 * @phpstan-type Session array{id:string,user_agent:?string,authenticated_at:string,expires_at:string,revoked_at:?string,amr:list<string>}
 * @phpstan-type InvitationDelivery array{id:string,invitation_url:string,email_queued:bool,version:int,expires_at:string}
 */
final class ApplicationAdministrationClient
{
    private readonly Closure $token;
    private readonly ?Closure $transport;
    private readonly ?Closure $renewStaleToken;

    /** @param callable():string $accessToken @param callable(string,string,list<string>,?string):array<string,mixed>|null $transport @param (callable(string):string)|null $renewStaleToken */
    public function __construct(private readonly string $baseUrl, private readonly string $applicationId, callable $accessToken, ?callable $transport = null, ?callable $renewStaleToken = null)
    {
        $this->token = Closure::fromCallable($accessToken);
        $this->transport = $transport === null ? null : Closure::fromCallable($transport);
        $this->renewStaleToken = $renewStaleToken === null ? null : Closure::fromCallable($renewStaleToken);
    }

    /** @return array{items:list<InvoiceSummary>,next_cursor:?string} */
    public function listInvoices(?string $workspaceId = null, ?string $cursor = null): array
    {
        $query = http_build_query(['workspace_id'=>$workspaceId, 'cursor'=>$cursor]);
        return $this->request('GET', '/billing/invoice-history' . ($query === '' ? '' : '?' . $query));
    }

    public function downloadInvoice(string $invoiceId, ?string $workspaceId = null): string
    {
        $body = ['invoice_id'=>$invoiceId];
        if ($workspaceId !== null) { $body['workspace_id'] = $workspaceId; }
        $access = $this->request('POST', '/billing/invoice-history/access', $body);
        $body['grant'] = $access['grant'];
        $file = $this->request('POST', '/billing/invoice-history/download', $body);
        $bytes = base64_decode($file['content_base64'], true);
        if ($bytes === false) { throw new RuntimeException('Invalid invoice response.'); }
        return $bytes;
    }

    /** @return array{items:list<User>,next_cursor:?string} */
    public function listUsers(string $query = '', ?string $cursor = null, int $limit = 20): array { return $this->request('GET', '/users?' . http_build_query(['query'=>$query,'cursor'=>$cursor,'limit'=>$limit])); }
    /** @return User */
    public function getUser(string $id): array { return $this->request('GET', '/users/' . rawurlencode($id)); }
    /** @param ManagedUserCreate $input @return User */
    public function createUser(array $input, string $idempotencyKey): array { return $this->request('POST', '/users', $input, $idempotencyKey); }
    /** @param ManagedUserUpdate $input */
    public function updateUser(string $id, array $input, string $etag): void { $this->request('PATCH', '/users/' . rawurlencode($id), $input, null, $etag); }
    /** @param array<string,mixed> $attributes */
    public function updateAttributes(string $id, array $attributes, string $reason, string $etag): void { $this->request('PATCH', '/users/' . rawurlencode($id) . '/attributes', ['custom_attributes'=>(object)$attributes,'reason'=>$reason], null, $etag); }
    public function changeUserState(string $id, string $action, string $reason, string $etag, string $idempotencyKey): void
    {
        if (!in_array($action, ['suspend','restore','verify-email','unverify-email','verify-organization','unverify-organization','sessions/revoke'], true)) { throw new RuntimeException('Invalid administration action.'); }
        $this->request('POST', '/users/' . rawurlencode($id) . '/' . $action, ['reason'=>$reason], $idempotencyKey, $etag);
    }
    /** @return array{items:list<Session>,next_cursor:?string} */
    public function listSessions(string $id, string $query = '', ?string $cursor = null, int $limit = 20): array { return $this->request('GET', '/users/' . rawurlencode($id) . '/sessions?' . http_build_query(['query'=>$query,'cursor'=>$cursor,'limit'=>$limit])); }
    /** @return array{items:list<Role>,next_cursor:?string} */
    public function listRoles(string $query = '', ?string $cursor = null, int $limit = 20): array { return $this->request('GET', '/roles?' . http_build_query(['query'=>$query,'cursor'=>$cursor,'limit'=>$limit])); }
    /** @return array{items:list<RoleAssignment>,next_cursor:?string,user_version:int} */
    public function listAssignments(string $userId, string $query = '', ?string $cursor = null, int $limit = 20): array { return $this->request('GET', '/role-assignments?' . http_build_query(['user_id'=>$userId,'query'=>$query,'cursor'=>$cursor,'limit'=>$limit])); }
    /** @return RoleAssignment */
    public function assignRole(string $userId, string $roleId, ?string $workspaceId, string $reason, string $etag, string $idempotencyKey): array
    {
        $input = ['user_id'=>$userId,'role_id'=>$roleId,'reason'=>$reason];
        if ($workspaceId !== null) { $input['workspace_id']=$workspaceId; }
        return $this->request('POST', '/role-assignments', $input, $idempotencyKey, $etag);
    }
    public function removeRole(string $id, string $reason, string $etag): void { $this->request('DELETE', '/role-assignments/' . rawurlencode($id), ['reason'=>$reason], null, $etag); }
    /** @param InvitationInput $input @return InvitationDelivery */
    public function createInvitation(array $input, string $idempotencyKey): array { return $this->request('POST', '/invitations', $input, $idempotencyKey); }
    /** @return array{items:list<Invitation>,next_cursor:?string} */
    public function listInvitations(string $query = '', ?string $cursor = null, int $limit = 20): array { return $this->request('GET', '/invitations?' . http_build_query(['query'=>$query,'cursor'=>$cursor,'limit'=>$limit])); }
    /** @return Invitation */
    public function getInvitation(string $id): array { return $this->request('GET', '/invitations/' . rawurlencode($id)); }
    /** @return InvitationDelivery */
    public function rotateInvitation(string $id, bool $sendEmail, string $reason, string $etag, string $idempotencyKey): array { return $this->request('POST', '/invitations/' . rawurlencode($id) . '/rotate', ['send_email'=>$sendEmail,'reason'=>$reason], $idempotencyKey, $etag); }
    public function revokeInvitation(string $id, string $reason, string $etag): void { $this->request('DELETE', '/invitations/' . rawurlencode($id), ['reason'=>$reason], null, $etag); }

    /** @param array<string,mixed>|null $body @return array<string,mixed> */
    private function request(string $method, string $path, ?array $body=null, ?string $key=null, ?string $etag=null): array
    {
        $token=($this->token)();
        $headers=['Accept: application/json','Authorization: Bearer ' . $token];
        if ($key!==null) { $headers[]='Idempotency-Key: ' . $key; }
        if ($etag!==null) { $headers[]='If-Match: ' . $etag; }
        $content=$body===null?null:json_encode($body, JSON_THROW_ON_ERROR);
        if ($content!==null) { $headers[]='Content-Type: application/json'; }
        $url=rtrim($this->baseUrl,'/') . '/v1/applications/' . rawurlencode($this->applicationId) . $path;
        try {
            return $this->send($method,$url,$headers,$content);
        } catch (Platform93HttpException $error) {
            if ($this->renewStaleToken === null || $error->status !== 401 || $error->problemCode !== 'authorization_stale') {
                throw $error;
            }
        }
        $headers[1]='Authorization: Bearer ' . ($this->renewStaleToken)($token);
        return $this->send($method,$url,$headers,$content);
    }

    /** @param list<string> $headers @return array<string,mixed> */
    private function send(string $method, string $url, array $headers, ?string $content): array
    {
        if ($this->transport!==null) { return ($this->transport)($method,$url,$headers,$content); }
        $result=file_get_contents($url,false,stream_context_create(['http'=>['method'=>$method,'header'=>implode("\r\n",$headers),'content'=>$content??'','ignore_errors'=>true,'timeout'=>30,'follow_location'=>0]]));
        $status=0;
        foreach ($http_response_header??[] as $header) { if (preg_match('/^HTTP\/\S+\s+(\d+)/',$header,$match)) { $status=(int)$match[1]; } }
        if ($result===false||$status<200||$status>=300) {
            $problem=json_decode(substr((string)$result,0,4096),true);
            $code=$problem['code']??null;
            throw new Platform93HttpException($status,is_string($code)?$code:null);
        }
        return $result===''?[]:json_decode($result,true,512,JSON_THROW_ON_ERROR);
    }
}
