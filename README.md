<img src="docs/logo.png" alt="Riftplan logo" width="104" height="104">

# Riftplan

Review a Terraform IAM change offline. Riftplan shows how inline policies and managed policy attachments change S3 permissions for a workload, and whether the new scope exceeds its approved inventory.

> A new attachment would let the billing exporter call `s3:GetObject` on the `archived-invoices/` prefix. The policy document stays unchanged. Its approved inventory entry covers `daily-reports/` only.

## Quickstart

From the repository root, build with Go 1.25 and run it against the example inputs. For a published binary, use the quickstart at its [release tag](https://github.com/git-vac/riftplan/releases/latest).

```sh
go build -o riftplan ./cmd/riftplan
./riftplan review --plan examples/attachment.plan.json --inventory examples/workloads.json > review.md
./riftplan review --plan examples/attachment.plan.json --inventory examples/workloads.json --format json > review.json
```

Both reviews exit **1** because the new attachment adds a scope outside declared intent. Open `review.md` or read the [generated attachment review](examples/attachment.review.md). On Windows, build to `riftplan.exe` and invoke `./riftplan.exe`.

| Exit | Meaning |
| --- | --- |
| 0 | Completed within supported coverage. No new scope outside intent was confirmed. |
| 1 | Completed with new scope outside approved intent. |
| 2 | Incomplete, invalid, or a CLI error. Any confirmed findings remain in the report. |

Riftplan compares unconditional `s3:GetObject` and `s3:ListBucket` allows. Managed-policy reviews combine the supported attachments visible in the plan for each role. Effective AWS access depends on additional policies and controls. The binary and tests run without Terraform, AWS credentials, or an AWS account.

[Input schema, policy grammar, evidence and mixed-result example](docs/review.md) · [Terraform fixture and provenance](examples/README.md)
