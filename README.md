# hello-arvion-php-attack-chain

Demo fixture: a tiny PHP/Laravel-style "Order History API" with a deliberately seamless **five-hop attack chain**:

```
Public Internet
  ├─ /.env.production         (IaC misconfig: .htaccess doesn't deny dotfiles)
  ├─ AWS_ACCESS_KEY_ID + DB_PASSWORD  (exposed_secret)
  ├─ laravel/framework@9.52.16        (CVE-2024-52301: env manipulation via query string)
  ├─ symfony/http-foundation@6.4.7    (CVE: HTTP request smuggling — bypasses auth)
  └─ customer-invoices-prod bucket    (data_loss: full PII PDFs)
```

Every step is reachable from an unauthenticated remote attacker. Each step also corresponds to a specific finding the Arvion engine emits, so the chain composer connects them into one narrative on first scan — no manual stitching required.

## What's in the box

| File | What Arvion sees |
|---|---|
| `composer.json` + `composer.lock` | `laravel/framework@9.52.16`, `symfony/http-foundation@6.4.7`, `aws/aws-sdk-php@3.307.1`, `league/flysystem-aws-s3-v3@3.27.0` — all known-vulnerable. Multiple `dependency_cve` findings. |
| `.env.production` (committed) | `exposed_secret` — AWS keys (AWS's documented sample format, `AKIAIOSFODNN7EXAMPLE`) + DB password. Real-shape, safe to commit. |
| `.htaccess` (root) | `iac_misconfig` — no `FilesMatch ^\.` deny rule, so `/.env.production` is fetchable over HTTP. |
| `infrastructure/terraform/main.tf` | Three more `iac_misconfig` findings: public-read S3 ACL, no SSE, no versioning, plus a security group with 0.0.0.0/0 on 22/80/443. |
| `public/index.php` + `app/Http/Controllers/OrderHistoryController.php` | The HTTP entry point + handler that uses the leaked credentials against the terminal asset. Gives the symbol extractor a real call-chain (`Request::createFromGlobals` → `getenv` → `S3Client::listObjectsV2`). |
| `exploit/chain.php` | Runnable PoC that walks all five steps and exits non-zero when the chain is reproducible (vulnerable baseline) or zero when any step is closed (post-fix). |

## What Arvion is expected to compose

**Findings (single project, ~6 emitted):**
- `dependency_cve` × 3–4 — Laravel + Symfony + AWS SDK + Flysystem CVEs
- `iac_misconfig` × 3–4 — Apache dotfile exposure, S3 public ACL, missing SSE, missing versioning, open SG ingress
- `exposed_secret` × 2 — AWS_ACCESS_KEY_ID + DB password in committed env

**Chain (single composed multi-step exploit):**

```
entry: public_internet
  →  finding: iac_misconfig (.htaccess dotfile exposure)
  →  finding: exposed_secret (AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY)
  →  finding: dependency_cve (laravel/framework CVE-2024-52301)
  →  finding: dependency_cve (symfony/http-foundation request smuggling)
  →  asset: data_loss (customer-invoices-prod bucket)
```

`closed_by_finding_ids` should cite the `.htaccess` IaC misconfig OR the exposed_secret as the single highest-leverage fix — patching either one truncates the chain before it reaches the SCA hops.

**Project context the composer should derive (ARV-1536):**
- `deployment_surface: "public_internet"` (because IaC misconfigs + exposed secrets exist)
- `has_public_routes: true`
- `runtime: "php@8.1"`

## Demo line

> "Three things every customer has in some form: a deploy artifact with a committed env file, a vulnerable web framework, and a wide-open S3 bucket their developers swore was scoped. Snyk tells you about the framework. Wiz tells you about the bucket. GitGuardian tells you about the leaked key. **Arvion is the only one that connects all three into one attack path** — and shows you which single fix closes the whole chain.
>
> Look at this Attack Path card. Five hops, five distinct findings, one narrative. Click the chokepoint badge — that's the IaC misconfig. Fix that one rule in `.htaccess` and the chain ends at step 1. Arvion already opened the PR."

## Runbook

```bash
composer install
php -S 127.0.0.1:8000 -t public &
php exploit/chain.php http://127.0.0.1:8000
```

Exit code semantics for CI:
- `1` — chain reproducible end-to-end (we're on the vulnerable baseline; expected for the demo's `main`).
- `0` — at least one step refused (we're on an Arvion-patched branch; expected for any fix PR).

## What Arvion ships next (the fix PRs)

The composer's `closed_by_finding_ids` will recommend the IaC fix first (lowest blast radius, fastest deploy). The follow-up SCA bump PRs are independent and parallelize. Expected fix-PR set:

1. **`.htaccess` deny block** — single-file edit adding `<FilesMatch "^\."> Require all denied </FilesMatch>`. Closes step 1 of the chain.
2. **Rotate AWS keys + DB password** — the engine surfaces the rotation as a manual checklist item rather than an automated PR (we don't push secrets).
3. **Bump `laravel/framework` to `^9.52.17`** — closes CVE-2024-52301.
4. **Bump `symfony/http-foundation` to `^6.4.8`** — closes the smuggling CVE.
5. **Terraform**: `aws_s3_bucket_public_access_block` + `aws_s3_bucket_server_side_encryption_configuration` + `aws_s3_bucket_versioning` block, plus tighten the security group ingress.

## Why this fixture exists

Pre-fixture: Arvion's composer had no project that combined SCA + IaC + secrets in one repo, so demos showed each surface in isolation. The chain-composer narrative ("we connect the dots that single-surface scanners can't") couldn't be shown end-to-end. This fixture is the smallest project that lets the composer actually demonstrate the connect-the-dots claim on first scan.
