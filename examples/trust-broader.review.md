# Riftplan review

**Review status** complete · **New scope outside approved intent** confirmed

Trust reviews compare supported GitHub Actions branch subjects in the role trust policy. Per managed aws_iam_role_policy and role, for supported S3 Allow statements. Effective AWS access depends on additional policies and controls.

## GitHub Actions trust for `billing-exporter`

Newly trusted GitHub identity outside approved intent `repo:example-org/billing-exporter:ref:refs/heads/riftplan-review-branch`.

- **Trust change** `widened` · **Inventory intent** `outside_approved` · **Coverage** `trust_delta_and_intent`
- IAM role `aws_iam_role.billing_exporter` at `plan#/resource_changes/0/change` (`update`)
- Before trust policy `plan#/resource_changes/0/change/before/assume_role_policy` (known). Role name `plan#/resource_changes/0/change/before/name` (known).
  - `#/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub` matches `repo:example-org/billing-exporter:ref:refs/heads/main` with issuer `https://token.actions.githubusercontent.com` and audience `sts.amazonaws.com` (audience at `#/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud`).
- After trust policy `plan#/resource_changes/0/change/after/assume_role_policy` (known). Role name `plan#/resource_changes/0/change/after/name` (known).
  - `#/Statement/0/Condition/StringLike/token.actions.githubusercontent.com:sub` matches `repo:example-org/billing-exporter:ref:refs/heads/*` with issuer `https://token.actions.githubusercontent.com` and audience `sts.amazonaws.com` (audience at `#/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud`).
- Newly admitted `repo:example-org/billing-exporter:ref:refs/heads/*` except `repo:example-org/billing-exporter:ref:refs/heads/main`
- Approved deployment identities for billing exporter at `inventory#/workloads/0/approved_deployment_subjects`
  - `/0` `repo:example-org/billing-exporter:ref:refs/heads/main`
  - `/1` `repo:example-org/billing-exporter:ref:refs/heads/release`
- Existing S3 scope in verified unchanged policy sources
  - `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
  - Before `aws_iam_role_policy.billing_exporter` at `plan#/resource_changes/1/change/before/policy` · `#/Statement/0` · role `plan#/resource_changes/1/change/before/role`
  - After `aws_iam_role_policy.billing_exporter` at `plan#/resource_changes/1/change/after/policy` · `#/Statement/0` · role `plan#/resource_changes/1/change/after/role`

## `aws_iam_role_policy.billing_exporter`

No semantic change within supported coverage.

- **Policy change** `unchanged` · **Inventory intent** `not_applicable` · **Coverage** `policy_delta_and_intent`
- Terraform change `plan#/resource_changes/1/change` (`no-op`) for role `billing-exporter`
- Before policy `plan#/resource_changes/1/change/before/policy` (known). Role `plan#/resource_changes/1/change/before/role` (known, `billing-exporter`)
  - `#/Statement/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
- After policy `plan#/resource_changes/1/change/after/policy` (known). Role `plan#/resource_changes/1/change/after/role` (known, `billing-exporter`)
  - `#/Statement/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
- Approved inventory `inventory#/workloads/0`
  - `/approved/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
