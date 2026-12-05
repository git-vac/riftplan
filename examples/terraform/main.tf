terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

# This fixture only plans against synthetic local state.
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

variable "include_archive" {
  type    = bool
  default = true
}

resource "aws_iam_role_policy" "billing_exporter" {
  name = "billing-exporter-read"
  role = "billing-exporter"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "DailyReports"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::example-billing-ledger/daily-reports/*"
      }
      ], var.include_archive ? [
      {
        Sid      = "ArchivedInvoices"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::example-billing-ledger/archived-invoices/*"
      }
    ] : [])
  })
}
