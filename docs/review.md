# Review contract

`riftplan review --plan plan.json --inventory workloads.json [--format markdown|json]` writes the review to stdout. Markdown is the default. Both formats come from the same analysis. File or input errors produce an invalid review when an output format is available. Syntax and write errors go to stderr and exit 2.

## Inputs

Use the plan JSON from `terraform show -json saved.tfplan` (format 1.x). Save a normal, complete plan for the configuration under review. Terraform plan files can contain sensitive data. The review uses locations and supported grants as evidence and withholds role and policy attributes marked sensitive; Terraform marks these separately from their values. Keep the plan in an appropriate location.

The inventory is a JSON object with a `workloads` array. Use the exact IAM role name from the resource’s `role` attribute, including capitalization. Each entry declares a workload name and an `approved` array of action and ARN pairs. An empty approved array authorizes no newly added scope. The role name must identify one workload across the supplied plan and inventory. If deploying to accounts with colliding role names, review them with separate plans and inventories.

```json
{
  "workloads": [
    {
      "workload": "billing exporter",
      "role": "billing-exporter",
      "approved": [
        {"action": "s3:GetObject", "resource": "arn:aws:s3:::example-billing-ledger/daily-reports/*"}
      ]
    }
  ]
}
```

## Supported semantics

- Each inline comparison covers one managed `aws_iam_role_policy` plan entry and one resolved role. A move to another role is compared as removal for the old role and addition for the new role. Role names must be literal IAM names.
- `policy` must be a JSON string containing a policy document with `Version` set to `2012-10-17` and `Statement` as an array or single object. Each statement must use `Effect: Allow`, `Action`, and `Resource`. A string or nonempty array is accepted for either list. Optional string `Id` and `Sid` fields are ignored in the comparison.
- Supported actions are case-insensitive `s3:ListBucket` for a literal bucket ARN and `s3:GetObject` for an object ARN. Mixed statements can contain both resource types. Each action and each ARN must have at least one compatible counterpart. Bucket and object names are case-sensitive.
- ARNs use the commercial `arn:aws:s3:::` partition. Bucket names are literal, 3–63 lowercase ASCII letters, digits, dots, and hyphens, beginning and ending with a letter or digit and with no adjacent dots. Literal object keys use ASCII letters, digits, dots, underscores, slashes, and hyphens. Riftplan preserves slashes and dots literally. It does not validate all AWS naming or deployment rules.
- A wildcard is allowed as the entire object part (`bucket/*`) or as a single final `*` after a literal key prefix ending with `/` (`bucket/reports/*`). These match all object keys under the corresponding literal prefix, including nested keys. `reports/*` excludes `reports-old/*` and the key `reports`. Other wildcard positions, global `*`, `?`, variables, conditions, denies, `NotAction`, `NotResource`, and principal fields make the affected comparison incomplete.
- Order, JSON whitespace, duplicate grants and grants contained by a broader grant do not affect the permission set. A delta can have an `except` list of literal or prefix ARNs. For example, widening from `reports/daily/*` to `reports/*` adds `reports/*` except `reports/daily/*`. Outside-intent scope subtracts both the prior coverage and all approved coverage.

Riftplan compares additions against the inventory. Existing out-of-inventory permissions are outside this review. A new allowance from one inline policy may already be granted by another policy. Effective AWS access depends on additional policies and controls, including bucket policies, permission boundaries, SCPs and session policies. Plan entries outside coverage are listed for context. A plan with no supported entries has no comparisons even if the review completes.

## Customer-managed policy attachments

Riftplan compares the union of supported allowances before and after for each role represented by `aws_iam_role_policy_attachment` plan entries. Attaching an unchanged policy can add scope and detaching one can remove it. If another visible attachment retains the same grant, the grant remains in the union. A document update is compared for each role attached to that policy, with its own inventory entry. Inline policies keep their individual comparisons.

Both attachment snapshots use their literal `role` and `policy_arn`. The ARN must match exactly one `aws_iam_policy` resource change snapshot on the same side of the plan, including Terraform `no-op` policy entries. The supported ARN form is `arn:aws:iam::<12-digit-account>:policy/<name-or-path>`, with nonempty slash-separated components made from ASCII letters, digits, and `+=,.@_-`. Match evidence includes both ARN field locations, the role field, the policy document and statement, and the inventory entry. The review emits those locations without copying the IAM policy ARN.

Unknown or sensitive values, ambiguous or missing matches, and unsupported documents make the role comparison incomplete when they could affect its union. An unresolved attachment role can affect any managed comparison in the plan. Terraform configuration references alone cannot establish that the generated ARN equals a particular policy’s ARN, so a newly generated ARN remains unresolved until it is present in the plan values. A policy document with no resolved attachment is listed outside coverage. AWS-managed policies, role attachment mechanisms other than `aws_iam_role_policy_attachment`, and attachments outside the plan stay outside this model. Use separate plans when the same role name exists in separate accounts.

In the [attachment example](../examples/attachment.review.md), `aws_iam_policy.archive` is unchanged. The newly created attachment matches its known ARN and assigns it to the billing exporter. The before attachment is absent. Its after policy statement grants `archived-invoices/*`, while the inventory approves `daily-reports/*` only.

## GitHub Actions role trust

For managed `aws_iam_role` entries, Riftplan compares `before.assume_role_policy` and `after.assume_role_policy` for the named role. Add `approved_deployment_subjects` to that workload’s existing inventory entry as an array of supported subjects. An empty array approves zero subjects. An omitted or null array leaves new trust approval undetermined. The existing `approved` permission array still describes S3 intent.

- Use documented IAM JSON version `2012-10-17` with Allow statements whose action is the literal `sts:AssumeRoleWithWebIdentity`. Each statement names a single `Federated` principal, the commercial AWS `arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com`. Before and after must identify the same provider when both sides have grants.
- Each statement supplies both canonical `token.actions.githubusercontent.com:aud` and `token.actions.githubusercontent.com:sub` keys. `StringEquals` and `StringLike` can appear in the same statement on different claim keys. A claim may appear under one operator only. Values can be strings or nonempty arrays. The audience matches only the literal `sts.amazonaws.com`. The two claims are ANDed, and alternatives within the subject list are ORed.
- Riftplan accepts legacy `repo:OWNER/REPO:ref:refs/heads/BRANCH` and immutable `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH` subjects. Names and IDs compare exactly as strings. GitHub uses immutable subjects for eligible new, renamed, transferred or opted-in repositories. Riftplan evaluates the subject form in the plan. [GitHub OIDC subject formats](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims)
- Literal branches use ASCII letters, digits, dots, underscores, slashes, and hyphens within a valid Git branch spelling. The only wildcard is an entire branch segment `refs/heads/*` with one exact repository prefix and `StringLike`. In the inventory it approves all supported branch subjects for that exact repository spelling and format. Comparisons cover default branch-shaped subjects. Tags, pull requests, environments, customized subjects, other audiences and additional claims, operators or principals are outside coverage.
- Changed or unreadable unsupported trust policies produce an incomplete review with the role and affected policy or field. Readable, byte-identical unsupported trust documents for the same role carry no changed trust field to review. A role replacement that changes the known role name requires separate review. Marked sensitive role names and policy documents are withheld. Other findings with independent evidence remain in the report.

An out-of-intent finding provides a literal example subject matched by the candidate, excluded by the baseline, and excluded by the inventory. It is an example of a subject, with no assertion that a matching branch or token exists. The optional JSON `trust_reviews` array includes both snapshot pointers, claims, trust deltas and examples. Its `s3_context` shows supported allowances established on both sides by unchanged inline policies or an unchanged managed-policy union visible in the plan. This context has its own coverage and policy and role references. Effective AWS access depends on additional policies and controls.

[AWS IAM OIDC condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) · [AWS GitHub OIDC configuration](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)

## Plan states and evidence

Create and delete have an explicit absent side. An empty `Statement` array has zero grants in the model. A missing or null required attribute, empty policy string, unknown value, sensitive value, or unsupported construct produces uncertainty. Terraform `no-op` is shown separately from the semantic result, so an update containing equivalent policy text still shows an unchanged permission set. An ownership problem can leave the policy delta confirmed while inventory intent stays undetermined. Terraform’s incomplete flag or deferred changes make the overall review incomplete while preserving confirmed findings.

The JSON result has `schema_version: 1`. Its status is `complete`, `incomplete`, or `invalid`. Top-level `outside_approved` records whether there is a **confirmed** new allowance outside inventory. Each comparison has separate `policy_change` and `intent` fields, alongside `coverage`, scoped deltas and issues. An addition can have `policy_change: "widened"` and `intent: "within_approved"`. Inline comparisons are in `reviews`. The optional `managed_policy_reviews` array contains role comparisons with an `attachments` evidence list.

- `plan#/resource_changes/0/change/before/policy` means follow the JSON Pointer starting from the plan root.
- `#/Statement/0` under that snapshot is relative to the **decoded policy string**. An issue can concatenate both pointers, for example `plan#/resource_changes/0/change/after/policy#/Statement/1/Condition`.
- `inventory#/workloads/0` points to the owner’s entry. Follow `/approved/0` from that entry to inspect a specific allowance.

In the billing example, the before statement grants `daily-reports/*`, the second after statement adds `archived-invoices/*`, and the approved entry has only the daily scope.

## Mixed CI result

```sh
./riftplan review --plan examples/mixed.plan.json --inventory examples/workloads.json --format json > mixed.json
```

This example exits **2**. The first policy has a confirmed new allowance outside inventory. Terraform metadata marks the second policy unknown. The JSON has `status: "incomplete"` and `outside_approved: true`, so CI can distinguish confirmed findings from unknowns in a single review.

[Terraform plan format](https://developer.hashicorp.com/terraform/internals/json-format) · [IAM resource patterns](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) · [S3 permissions and ARN types](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)
