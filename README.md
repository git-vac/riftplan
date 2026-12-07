<img src="docs/logo.png" alt="Riftplan logo" width="104" height="104">

# Riftplan

Review a Terraform IAM change offline. Riftplan compares GitHub Actions role trust and S3 allowances against approved workload intent.

> The billing exporter’s role would trust any branch of the same GitHub repository. The inventory approves `main` and `release`. A token with the branch subject for `riftplan-review-branch` would match the new trust. The same plan shows the role retains `s3:GetObject` on `daily-reports/*`.

## Quickstart

From the repository root, build with Go 1.25 and run it against the example inputs. For a published binary, use the quickstart at its [release tag](https://github.com/git-vac/riftplan/releases/latest).

```sh
go build -o riftplan ./cmd/riftplan
./riftplan review --plan examples/trust-broader.plan.json --inventory examples/trust-workloads.json > review.md
./riftplan review --plan examples/trust-broader.plan.json --inventory examples/trust-workloads.json --format json > review.json
```

Both reviews exit **1** because the new trust adds an identity outside approval. Open `review.md` or read the [generated trust review](examples/trust-broader.review.md). On Windows, build to `riftplan.exe` and invoke `./riftplan.exe`.

| Exit | Meaning |
| --- | --- |
| 0 | Completed within supported coverage. No new scope outside intent was confirmed. |
| 1 | Completed with new scope outside approved intent. |
| 2 | Incomplete, invalid, or a CLI error. Any confirmed findings remain in the report. |

Riftplan supports GitHub Actions branch subjects and unconditional S3 `GetObject` and `ListBucket` allows. Effective AWS access depends on additional policies and controls. The CLI and tests run without Terraform or AWS credentials.

[Run as a PR check](examples/consumer/README.md) · [Review contract](docs/review.md) · [Terraform fixtures](examples/README.md)
