<?php

declare(strict_types=1);

namespace SiloKit\Domain\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Domain\Hostname;

final class HostnameTest extends TestCase
{
    public function testNormalizesAndRefuses(): void
    {
        self::assertSame('shop.example.co.za', Hostname::normalize(' Shop.Example.CO.ZA. '));
        self::assertSame('xn--bcher-kva.example', Hostname::normalize('xn--bcher-kva.example'));
        foreach (['', 'localhost', '192.168.1.1', 'shop', 'a_b.example.com', '-a.example.com', 'a-.example.com', 'a..b.com', 'shop.example.c0m', str_repeat('a.', 127) . 'com'] as $bad) {
            try {
                Hostname::normalize($bad);
                self::fail("accepted {$bad}");
            } catch (ContractViolation) {
                self::addToAssertionCount(1);
            }
        }
    }
}
