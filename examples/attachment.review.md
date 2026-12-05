# Riftplan review

**Review status** complete · **New scope outside approved intent** confirmed

Managed policy reviews compare the union of supported allowances from role attachments visible in this plan. Effective AWS access depends on additional policies and controls.

## Managed policy attachments for `billing-exporter`

The billing exporter would newly gain `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*` through its plan-visible managed policy attachments.

The approved inventory entry does not cover the new allowance for `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*`.

- **Policy change** `widened` · **Inventory intent** `outside_approved` · **Coverage** `policy_delta_and_intent`
- Attachment `aws_iam_role_policy_attachment.billing_archive` at `plan#/resource_changes/1/change` (`create`)
  - Before attachment absent at `plan#/resource_changes/1/change/before`.
  - After role `plan#/resource_changes/1/change/after/role` (known, `billing-exporter`). Policy ARN `plan#/resource_changes/1/change/after/policy_arn` (known).
    - Policy `aws_iam_policy.archive` matches ARN at `plan#/resource_changes/0/change/after/arn`. Document `plan#/resource_changes/0/change/after/policy` (known, Terraform marks this document unchanged).
      - `#/Statement/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/archived-invoices/*`
- Approved inventory `inventory#/workloads/0`
  - `/approved/0` allows `s3:GetObject` on `arn:aws:s3:::example-billing-ledger/daily-reports/*`
