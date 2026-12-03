# Using module-domain

1. `Domains::add($ctx, ['hostname' => 'shop.example.com'])`, then publish the returned TXT record.
2. `Domains::verify($ctx, $domainId)`. If it comes back `failed`, use `retry` and verify again.
3. Propose a DNS change for the records you want and get it approved. Then call
   `Domains::activate($ctx, ['domain_id' => …, 'records' => […], 'change_id' => …])`. Approve the
   digest `Domains::dnsDigest($domainId, $records)`.
4. Connect, repoint (including rollback) and disconnect go through `DomainConnections`, each under
   its own approved change (`DomainConnector::connectDigest`, `repointDigest`, `disconnectDigest`).
   `module-deploy` makes these calls.
