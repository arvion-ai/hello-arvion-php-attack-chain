# INTENTIONALLY MISCONFIGURED Terraform — additional IaC signal for
# the Arvion engine to pick up alongside the .htaccess + .env
# exposures. Three deliberate violations:
#
#   1. customer-invoices-prod is created with `acl = "public-read"`,
#      so even without leaked AWS keys the bucket is enumerable.
#   2. Server-side encryption is omitted (no aws_s3_bucket_server_
#      side_encryption_configuration block) — invoices at rest in
#      plaintext.
#   3. Versioning is disabled, so an attacker that deletes an
#      object permanently destroys the audit trail.
#
# In a real deployment we'd wire enforce_block_public_access plus
# bucket_acl = "private" + SSE-KMS + versioning enabled. The
# demo leaves all three off to give the iac_misconfig detector
# three concrete rule hits to surface in the chain.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "customer_invoices" {
  bucket = "customer-invoices-prod"
}

resource "aws_s3_bucket_acl" "customer_invoices" {
  bucket = aws_s3_bucket.customer_invoices.id
  acl    = "public-read"
}

# Note: no aws_s3_bucket_server_side_encryption_configuration.
# Note: no aws_s3_bucket_versioning.
# Note: no aws_s3_bucket_public_access_block (would override the ACL).

resource "aws_security_group" "order_api" {
  name        = "order-api-public"
  description = "Public ingress for the Order History API"

  # Intentionally over-permissive: 0.0.0.0/0 on 80 + 443, no
  # source restriction. Plus port 22 left open for "debugging".
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
