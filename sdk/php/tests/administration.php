<?php
declare(strict_types=1);
require __DIR__.'/../src/ApplicationAdministrationClient.php';
require __DIR__.'/../src/Platform93HttpException.php';

use Supaapps\Platform93\ApplicationAdministrationClient;
use Supaapps\Platform93\Platform93HttpException;

$invoices = new ApplicationAdministrationClient('https://platform93.test', 'app', fn(): string => 'user',
    function (string $method, string $url, array $headers, ?string $body): array {
        if (!in_array('Authorization: Bearer user', $headers, true) || str_contains($url, 'private-grant')) {
            throw new RuntimeException('Invalid invoice authorization');
        }
        if ($method === 'GET' && str_ends_with($url, '/invoice-history?workspace_id=team&cursor=next')) {
            return ['items'=>[], 'next_cursor'=>null];
        }
        $data = json_decode((string)$body, true, 512, JSON_THROW_ON_ERROR);
        if ($data['invoice_id'] !== 'invoice' || $data['workspace_id'] !== 'team') { throw new RuntimeException('Wrong scope'); }
        if (str_ends_with($url, '/access')) { return ['grant'=>'private-grant']; }
        if ($data['grant'] !== 'private-grant') { throw new RuntimeException('Missing invoice grant'); }
        return ['format'=>'pdf', 'content_base64'=>'AP8='];
    });
if ($invoices->listInvoices('team', 'next')['items'] !== [] || $invoices->downloadInvoice('invoice', 'team') !== "\x00\xff") {
    throw new RuntimeException('Incorrect invoice response');
}

$calls=[];
$api=new ApplicationAdministrationClient('https://platform93.test','application',fn():string=>'user-token',function(string $method,string $url,array $headers,?string $body)use(&$calls):array{
    if (!in_array('Authorization: Bearer user-token',$headers,true)||str_contains($url,'/control/')) { throw new RuntimeException('Wrong authority'); }
    $calls[]=[$method,$url,$headers,$body];
    return ['id'=>'created','version'=>1,'invitation_url'=>'https://app.example/invite','email_queued'=>false];
});
$api->createUser(['email'=>'person@example.test','reason'=>'Onboard'],'create-key');
$api->updateUser('created',['first_name'=>'Person','reason'=>'Correct profile'],'"v1"');
$result=$api->createInvitation(['email'=>'person@example.test','onboarding_method'=>'google','send_email'=>false,'reason'=>'Invite'],'invite-key');
if (!in_array('Idempotency-Key: create-key',$calls[0][2],true)||!in_array('If-Match: "v1"',$calls[1][2],true)||$result['email_queued']!==false) { throw new RuntimeException('Missing administrative request constraints'); }
$api->listAssignments('recipient','reader & owner','next',15);
parse_str(parse_url($calls[3][1],PHP_URL_QUERY),$query);
if ($query!==['user_id'=>'recipient','query'=>'reader & owner','cursor'=>'next','limit'=>'15']) { throw new RuntimeException('Pagination lost recipient or query'); }
$attempts=[];
$machine=new ApplicationAdministrationClient('https://platform93.test','application',fn():string=>'first',function(string $method,string $url,array $headers,?string $body)use(&$attempts):array{
    $attempts[]=[$method,$url,$headers,$body];
    if (count($attempts)===1) { throw new Platform93HttpException(401,'authorization_stale'); }
    return ['id'=>'created'];
},function(string $rejected):string{
    if ($rejected!=='first') { throw new RuntimeException('Wrong rejected token'); }
    return 'renewed';
});
$machine->createUser(['email'=>'person@example.test','reason'=>'Onboard'],'stable-key');
if (count($attempts)!==2 || $attempts[0][3]!==$attempts[1][3] || !in_array('Idempotency-Key: stable-key',$attempts[1][2],true) || !in_array('Authorization: Bearer renewed',$attempts[1][2],true)) {
    throw new RuntimeException('Stale retry did not preserve the request');
}
echo "Application administration SDK checks passed\n";
