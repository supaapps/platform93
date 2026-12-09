<?php

declare(strict_types=1);

namespace Supaapps\Platform93;

final class Platform93HttpException extends \RuntimeException
{
    public function __construct(public readonly int $status, public readonly ?string $problemCode)
    {
        parent::__construct(sprintf('Platform93 request returned HTTP %d', $status));
    }
}
