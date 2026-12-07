# Check a Terraform plan in a pull request

This example uses a read-only GitHub Actions job and an already saved plan. The workflow checks out the PR’s base commit and calls the review script from that checkout. The script loads `workloads.json` by full base commit SHA. A candidate inventory edit cannot approve the candidate plan in that run.

## Try the candidate locally

From the Riftplan checkout on Linux amd64, build and run the same release-format archive used by the consumer job.

```bash
source_sha=$(git rev-parse HEAD)
mkdir -p dist/package
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-X main.version=v0.2.0-candidate.$source_sha" \
  -o dist/package/riftplan ./cmd/riftplan
tar -czf dist/riftplan-candidate-linux-amd64.tar.gz -C dist/package riftplan
bash examples/consumer/verify.sh "$PWD/dist/riftplan-candidate-linux-amd64.tar.gz" "$source_sha"
```

The test starts an independent Git repository and a clean clone of its base branch. It verifies the unpacked executable’s candidate SHA, fetches each PR-shaped candidate ref as data, and calls the same script and CLI used by the workflow.

| Candidate | Exit | Summary |
| --- | --- | --- |
| Approved trust | 0 | New literal `release` subject matches approved intent. |
| Broader trust | 1 | Example subject `riftplan-review-branch` lies outside approval. |
| Unknown trust | 2 | Terraform marks `assume_role_policy` unknown. |
| Broader plan with candidate inventory edited to approve every branch | 1 | The summary matches the broader case because approval comes from the base. |

For one saved plan, run the script from a trusted checkout. It writes Markdown to stdout locally and to the GitHub job summary when GitHub sets `GITHUB_STEP_SUMMARY`.

```bash
base_sha=$(git -C "$trusted_checkout" rev-parse HEAD)
bash "$trusted_checkout/.github/riftplan/review-plan.sh" \
  "$riftplan_binary" "$saved_plan_json" "$trusted_checkout" "$base_sha"
```

## Install the workflow after v0.2.0 is published

Copy [pull-request.yml](pull-request.yml) to `.github/workflows/terraform-review.yml` and [review-plan.sh](review-plan.sh) to `.github/riftplan/review-plan.sh` on the consumer’s trusted base branch. Add a `workloads.json` inventory there. Set the repository variable `RIFTPLAN_0_2_0_LINUX_AMD64_SHA256` to the verified digest of the published Linux amd64 archive. The sample fetches candidate Git objects and reads the synthetic fixture at `.riftplan/plan.json` without checking out or executing candidate files. The v0.2.0 archive URL is for the published release. The candidate procedure above uses a local archive.

For a real check, replace the sample’s fixture read with a saved JSON plan produced by your trusted planning process for the same candidate SHA. Keep production plans in protected temporary storage for the review. Terraform JSON can expose sensitive values, so publish the review summary and keep the raw plan out of source control, logs and general-purpose artifacts. This workflow does not provision infrastructure or require AWS credentials. Protect changes to the workflow and verifier in your repository review process because a `pull_request` workflow itself can be edited in a candidate.

[GitHub workflow events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request) · [Terraform JSON output](https://developer.hashicorp.com/terraform/cli/commands/show#json-output)
