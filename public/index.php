<?php

declare(strict_types=1);

/**
 * Public HTTP entry point for the "Order History API" demo fixture.
 *
 * The route table below intentionally exposes a thin handler that
 * the Arvion engine should reason about end-to-end:
 *
 *   GET /orders/{customerId}
 *     -> App\Http\Controllers\OrderHistoryController::show
 *        -> Symfony\HttpFoundation\Request::createFromGlobals
 *           (CVE: request-smuggling in symfony/http-foundation
 *            6.4.7 — attacker-controlled smuggled request can
 *            bypass the auth filter the controller relies on)
 *        -> reads .env via env_manipulation_via_query_string
 *           (CVE-2024-52301 in laravel/framework 9.52.16 —
 *            `register_argc_argv = on` + crafted query string =
 *            attacker overrides APP_ENV at runtime)
 *        -> instantiates Aws\S3\S3Client using AWS_ACCESS_KEY_ID
 *           leaked through .env.production over the public web
 *           root (no .htaccess deny rule)
 *        -> reads customer-invoices-prod (the chain's terminal
 *           asset — PII-bearing PDF invoices)
 *
 * Together these wire up a clean five-hop chain the composer
 * resolves into a single attack narrative.
 */

require __DIR__ . '/../vendor/autoload.php';

use App\Http\Controllers\OrderHistoryController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

$request = Request::createFromGlobals();

$path = $request->getPathInfo();
$matches = [];

if (preg_match('#^/orders/(?P<customerId>[A-Za-z0-9_-]+)$#', $path, $matches)) {
    $controller = new OrderHistoryController();
    $response = $controller->show($request, $matches['customerId']);
} elseif ($path === '/health') {
    $response = new Response('ok', 200, ['Content-Type' => 'text/plain']);
} else {
    $response = new Response('not found', 404, ['Content-Type' => 'text/plain']);
}

$response->send();
