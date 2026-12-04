# Riftplan

A Terraform pull request changes an IAM statement. Which workload gains which permission, on which resource, and does anyone expect it to have that access?

Riftplan is a proposed reviewer for infrastructure changes. It connects a permission change to the workload names and resource addresses a platform team already uses in code review.

**Status — design brief.** The initial scope is AWS workload roles and S3 identity policies.

## A review someone can act on

A billing exporter may read objects under the daily reports prefix. A proposed change extends that permission to archived invoices. The review should identify the role, action, newly covered prefix, source policy and matching ownership declaration. It should also distinguish a broader identity policy from effective access, which may depend on bucket policies, organization controls and other inputs.

## First release

1. Read a saved Terraform plan in JSON and an explicit inventory mapping workload names to roles and approved resource scopes.
2. Compare a documented subset of IAM statements across the planned change. Return an unknown result when required values are unresolved or a policy construct is unsupported.
3. Produce a Markdown review and machine-readable result. Pair the permission-widening fixture with a narrowing change and a harmless statement reorder.

The release passes when a reviewer can trace each conclusion back to an input, and when unsupported cases remain visible in CI. An optional AWS validation mode can compare the old and new identity policies using Access Analyzer. Its custom checks incur AWS charges.

## Proposed stack

Use **Go** for a standalone CLI, typed plan decoding and fixture tests. Use **Terraform plan JSON** as the input contract and **AWS SDK for Go v2** for optional validation. Start with a Markdown artifact in **GitHub Actions**. A GitHub App becomes useful when teams need centrally installed review policies across repositories.

[AWS custom policy checks](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html)
