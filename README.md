<img src="docs/logo.png" alt="Riftplan logo" width="104" height="104">

# Riftplan

Review a Terraform IAM change offline. Riftplan shows which permissions an inline AWS role policy would add or remove, which workload owns the role, and whether the new scope exceeds its approved inventory.

> The billing exporter’s inline identity policy would newly allow `s3:GetObject` on the `archived-invoices/` prefix. Its approved inventory entry covers `daily-reports/` only.

## Quickstart

From the repository root, build with Go 1.25 or download a [release binary](https://github.com/git-vac/riftplan/releases/latest) and run it against the example inputs.

```sh
go build -o riftplan ./cmd/riftplan
./riftplan review --plan examples/widening.plan.json --inventory examples/workloads.json > review.md
./riftplan review --plan examples/widening.plan.json --inventory examples/workloads.json --format json > review.json
```

Both reviews exit **1** because the example adds a scope outside declared intent. Open `review.md` or read the [generated example](examples/widening.review.md). On Windows, build to `riftplan.exe` and invoke `./riftplan.exe`.

| Exit | Meaning |
| --- | --- |
| 0 | Completed within supported coverage. No new scope outside intent was confirmed. |
| 1 | Completed with new scope outside approved intent. |
| 2 | Incomplete, invalid, or a CLI error. Any confirmed findings remain in the report. |

Riftplan compares unconditional `s3:GetObject` and `s3:ListBucket` allows per managed `aws_iam_role_policy` and role. Effective AWS access depends on additional policies and controls. The binary and tests run without Terraform, AWS credentials, or an AWS account.

[Input schema, policy grammar, evidence and mixed-result example](docs/review.md) · [Terraform fixture and provenance](examples/README.md)
