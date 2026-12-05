terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

provider "aws" {
  region                      = "eu-west-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true

  endpoints {
    iam = "http://127.0.0.1:1"
    sts = "http://127.0.0.1:1"
  }
}

resource "aws_iam_policy" "archive" {
  name = "billing-archive"
  path = "/billing/"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example-billing-ledger/archived-invoices/*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "billing_archive" {
  role       = "billing-exporter"
  policy_arn = aws_iam_policy.archive.arn
}
