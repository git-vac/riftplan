#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 4 ]]; then
  echo 'Usage: review-plan.sh RIFTPLAN PLAN_JSON REPO TRUSTED_BASE_SHA' >&2
  exit 2
fi

binary=$1
plan=$2
repo=$3
base=$4

publish() {
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    cat >> "$GITHUB_STEP_SUMMARY"
  else
    cat
  fi
}

if [[ ! $base =~ ^[0-9a-f]{40}$ ]] || [[ ! -x $binary ]]; then
  printf '## Riftplan review incomplete\n\nExpected an executable and a full trusted base commit SHA.\n' | publish
  exit 2
fi

umask 077
review_dir=$(mktemp -d)
trap 'rm -f -- "$review_dir/inventory.json" "$review_dir/review.md"; rmdir -- "$review_dir"' EXIT

if ! git --no-replace-objects -C "$repo" show "$base:workloads.json" > "$review_dir/inventory.json" 2>/dev/null; then
  printf '## Riftplan review incomplete\n\nCould not load workloads.json from the trusted base commit.\n' | publish
  exit 2
fi

status=0
"$binary" review --plan "$plan" --inventory "$review_dir/inventory.json" --format markdown > "$review_dir/review.md" || status=$?
case $status in
  0|1|2) publish < "$review_dir/review.md" ;;
  *)
    printf '## Riftplan review incomplete\n\nThe reviewer failed before it could complete the check.\n' | publish
    status=2
    ;;
esac
exit "$status"
