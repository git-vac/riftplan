#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
  echo 'Usage: verify.sh RELEASE_FORMAT_ARCHIVE CANDIDATE_SHA' >&2
  exit 2
fi

source_repo=$(cd "$(dirname "$0")/../.." && pwd)
archive=$1
candidate_sha=$2
ci_summary=${GITHUB_STEP_SUMMARY:-}
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
mkdir "$work/package"
binary="$work/package/riftplan"
tar -xzf "$archive" -C "$work/package" riftplan
test "$("$binary" --version)" = "riftplan v0.2.0-candidate.$candidate_sha"

consumer="$work/consumer"
git init -q -b main "$consumer"
git -C "$consumer" config user.name "Riftplan fixture"
git -C "$consumer" config user.email "fixture@example.com"
mkdir -p "$consumer/.github/riftplan" "$consumer/.github/workflows"
cp "$source_repo/examples/trust-workloads.json" "$consumer/workloads.json"
cp "$source_repo/examples/consumer/review-plan.sh" "$consumer/.github/riftplan/"
cp "$source_repo/examples/consumer/pull-request.yml" "$consumer/.github/workflows/terraform-review.yml"
git -C "$consumer" add .
git -C "$consumer" commit -qm "Set approved deployment identities"
base=$(git -C "$consumer" rev-parse HEAD)

for scenario in approved broader unknown; do
  git -C "$consumer" switch -q -c "$scenario" "$base"
  mkdir -p "$consumer/.riftplan"
  cp "$source_repo/examples/trust-$scenario.plan.json" "$consumer/.riftplan/plan.json"
  git -C "$consumer" add .riftplan/plan.json
  git -C "$consumer" commit -qm "Add synthetic $scenario plan"
done

git -C "$consumer" switch -q -c self-approval broader
sed 's@heads/release"@heads/*"@' "$consumer/workloads.json" > "$work/edited-inventory.json"
cp "$work/edited-inventory.json" "$consumer/workloads.json"
git -C "$consumer" add workloads.json
git -C "$consumer" commit -qm "Broaden candidate inventory"
test "$(git -C "$consumer" diff --name-only broader self-approval)" = "workloads.json"
for pair in approved:1 broader:2 unknown:3 self-approval:4; do
  git -C "$consumer" update-ref "refs/pull/${pair#*:}/head" "${pair%:*}"
done

runner="$work/runner"
git clone -q --no-local --branch main --single-branch "$consumer" "$runner"
test "$(git -C "$runner" rev-parse HEAD)" = "$base"
test -z "$(git -C "$runner" status --porcelain)"

run_case() {
  local scenario=$1 expected=$2 evidence=$3 pr=$4 status=0 head summary
  head=$(git -C "$consumer" rev-parse "$scenario")
  summary="$work/$scenario.md"
  git -C "$runner" fetch -q --no-tags --depth=1 origin "refs/pull/$pr/head"
  test "$(git -C "$runner" rev-parse FETCH_HEAD)" = "$head"
  git --no-replace-objects -C "$runner" show "$head:.riftplan/plan.json" > "$work/plan.json"
  GITHUB_STEP_SUMMARY="$summary" bash "$runner/.github/riftplan/review-plan.sh" \
    "$binary" "$work/plan.json" "$runner" "$base" || status=$?
  test "$status" -eq "$expected"
  grep -Fq "$evidence" "$summary"
  printf '%s returned %s\n' "$scenario" "$status"
}

run_case approved 0 'within_approved' 1
run_case broader 1 'Newly trusted GitHub identity outside approved intent' 2
run_case unknown 2 'assume_role_policy is unknown at plan time' 3
run_case self-approval 1 'Newly trusted GitHub identity outside approved intent' 4
cmp "$work/broader.md" "$work/self-approval.md"
test "$(git -C "$runner" rev-parse HEAD)" = "$base"
test -z "$(git -C "$runner" status --porcelain)"

# Establish that the edit would approve the broader plan if the check used it.
"$binary" review --plan "$work/plan.json" --inventory "$work/edited-inventory.json" --format markdown > "$work/untrusted.md"
grep -Fq 'within_approved' "$work/untrusted.md"
grep -Fq 'Existing S3 scope in verified unchanged policy sources' "$work/broader.md"
if [[ -n $ci_summary ]]; then
  {
    printf '## Clean consumer checkout\n\n'
    printf '| Candidate | Exit |\n| --- | --- |\n'
    printf '| Approved trust | 0 |\n| Broader trust | 1 |\n| Unknown trust | 2 |\n| Broader trust with candidate inventory edit | 1 |\n\n'
    cat "$work/broader.md"
  } >> "$ci_summary"
fi
