<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

/** Test certificate issuer: issues unless told a hostname fails. */
final class TestCertificates implements CertificateAdapter
{
    /** @var array<string, string> hostname => status to answer instead of issued */
    public array $answer = [];

    public function issue(string $hostname): string
    {
        return $this->answer[$hostname] ?? 'issued';
    }
}
