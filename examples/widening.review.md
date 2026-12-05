# Riftplan review

**Review status** complete · **New scope outside approved intent** confirmed

Per managed aws_iam_role_policy and role, for supported S3 Allow statements. Effective AWS access depends on additional policies and controls.

## `aws_iam_role_policy.billing_exporter`

The billing exporter’s inline identity policy would newly allow `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*`.

The approved inventory entry does not cover the new allowance for `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*`.

- **Policy change** `widened` · **Inventory intent** `outside_approved` · **Coverage** `policy_delta_and_intent`
- Terraform change `plan#/resource_changes/0/change` (`update`) for role `billing-exporter`
- Before policy `plan#/resource_changes/0/change/before/policy` (known). Role `plan#/resource_changes/0/change/before/role` (known, `billing-exporter`)
  - `#/Statement/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
- After policy `plan#/resource_changes/0/change/after/policy` (known). Role `plan#/resource_changes/0/change/after/role` (known, `billing-exporter`)
  - `#/Statement/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
  - `#/Statement/1` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*`
- Approved inventory `inventory#/workloads/0`
  - `/approved/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
