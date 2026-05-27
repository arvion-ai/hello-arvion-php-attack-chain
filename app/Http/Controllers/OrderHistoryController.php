<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Aws\S3\S3Client;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * GET /orders/{customerId}
 *
 * Reads an attacker-controlled customer id, instantiates an S3
 * client with credentials sourced from .env.production (the same
 * file that's publicly fetchable because of the missing FilesMatch
 * deny rule in /.htaccess), and returns a list of invoice keys.
 *
 * Every step is reachable by an unauthenticated remote attacker:
 *
 *   1. /.htaccess does not block dotfile requests (IaC misconfig).
 *   2. /.env.production therefore returns 200 with the body of the
 *      env file (exposed_secret — AWS keys, DB password).
 *   3. The same env file is what this controller reads at handler
 *      time, so the attacker has BOTH a credential foothold AND
 *      a reachable code path that uses those credentials against
 *      the terminal asset.
 *   4. The Laravel framework version pinned in composer.json
 *      (9.52.16, CVE-2024-52301) lets the attacker override
 *      APP_ENV via a crafted query string, pivoting reads to
 *      .env.production-bak or any other env variant the operator
 *      left in the deploy.
 *   5. The Symfony HTTP-Foundation version pinned (6.4.7) is
 *      vulnerable to HTTP request smuggling — a smuggled second
 *      request can bypass the auth middleware sketched at the top
 *      of show().
 */
class OrderHistoryController
{
    public function show(Request $request, string $customerId): Response
    {
        // Auth filter — bypassable via the smuggling CVE in symfony/
        // http-foundation 6.4.7. The grounded attack chain step in
        // the Arvion composer uses this fact: a smuggled second
        // request inherits the trusted connection state without
        // re-running this check.
        $apiKey = $request->headers->get('X-Api-Key', '');
        if ($apiKey !== getenv('INTERNAL_API_KEY')) {
            return new Response('unauthorized', 401, ['Content-Type' => 'text/plain']);
        }

        // Credentials sourced from .env.production. The file itself
        // is publicly readable because /.htaccess does not deny
        // dotfile requests — same file the attacker already
        // fetched at step 2 of the chain.
        $bucket = (string) getenv('INVOICE_BUCKET');
        $s3 = new S3Client([
            'version' => 'latest',
            'region' => (string) getenv('AWS_DEFAULT_REGION'),
            'credentials' => [
                'key' => (string) getenv('AWS_ACCESS_KEY_ID'),
                'secret' => (string) getenv('AWS_SECRET_ACCESS_KEY'),
            ],
        ]);

        // Terminal asset: customer-invoices-prod. Reading any object
        // under the customer prefix yields a PDF invoice carrying
        // full PII (name, billing address, last-4 of card).
        $listed = $s3->listObjectsV2([
            'Bucket' => $bucket,
            'Prefix' => "customers/{$customerId}/",
            'MaxKeys' => 50,
        ]);

        $keys = array_map(
            static fn (array $obj) => $obj['Key'] ?? '',
            $listed['Contents'] ?? [],
        );

        return new Response(
            json_encode(['customerId' => $customerId, 'invoices' => $keys]) ?: '{}',
            200,
            ['Content-Type' => 'application/json'],
        );
    }
}
