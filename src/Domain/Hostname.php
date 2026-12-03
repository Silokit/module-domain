<?php

declare(strict_types=1);

namespace SiloKit\Domain;

use SiloKit\Contracts\Error\ContractViolation;

/** A DNS hostname as contracts domain/domain accepts it: lower case, no trailing dot, no IP address, at most 253 characters. */
final class Hostname
{
    public const PATTERN = '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$';

    public static function normalize(string $input): string
    {
        $host = rtrim(strtolower(trim($input)), '.');
        if ($host === '' || \strlen($host) > 253 || preg_match('/' . self::PATTERN . '/D', $host) !== 1 || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            throw ContractViolation::validation('Not a valid hostname (letters, digits and hyphens, dot-separated, ending in a top-level domain).');
        }

        return $host;
    }
}
