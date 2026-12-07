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

variable "scenario" {
  type    = string
  default = "broader"

  validation {
    condition     = contains(["broader", "approved", "unknown"], var.scenario)
    error_message = "Use broader, approved, or unknown."
  }
}

locals {
  branch_subject = "repo:example-org/billing-exporter:ref:refs/heads/"
  subjects = (
    var.scenario == "unknown" ? [terraform_data.subject[0].output] :
    var.scenario == "approved" ? ["${local.branch_subject}main", "${local.branch_subject}release"] :
    ["${local.branch_subject}*"]
  )
}

resource "terraform_data" "subject" {
  count = var.scenario == "unknown" ? 1 : 0
  input = "${local.branch_subject}main"
}

resource "aws_iam_role" "billing_exporter" {
  name = "billing-exporter"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Principal = {
        Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      }
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = local.subjects }
      }
    }]
  })
}

resource "aws_iam_role_policy" "billing_exporter" {
  name = "billing-exporter-read"
  role = aws_iam_role.billing_exporter.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example-billing-ledger/daily-reports/*"
    }]
  })
}
