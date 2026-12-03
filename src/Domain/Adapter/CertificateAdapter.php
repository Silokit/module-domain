<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

/** TLS certificate issuance (ACME or a provider). */
interface CertificateAdapter
{
    /** @return string contracts tls_status: issued, pending or failed */
    public function issue(string $hostname): string;
}
