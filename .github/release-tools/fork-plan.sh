#!/usr/bin/env bash
# Resolve fork releases from a single tested commit. Never accept an arbitrary
# workflow ref as a source for a privileged job.
set -euo pipefail
fail() { echo "::error::$*" >&2; exit 1; }
[[ $GITHUB_REPOSITORY == microdog/sub2api ]] || fail 'Wrong repository'
base=$(<backend/cmd/server/VERSION)
[[ $base =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Expected an upstream X.Y.Z version'
sha=$(git rev-parse HEAD)
[[ $sha == "$(git rev-parse refs/remotes/origin/fork)" ]] || fail 'Release only the current fork head'
run_id=''
case $GITHUB_EVENT_NAME in
  workflow_dispatch)
    [[ $GITHUB_REF == refs/heads/fork ]] || fail 'Dry runs require the fork branch'
    revision=r${REVISION:-}
    [[ $revision =~ ^r[1-9][0-9]{0,8}$ ]] || fail 'Revision must be a positive integer'
    ;;
  push)
    prefix="refs/tags/fork/v$base-"
    revision=${GITHUB_REF#"$prefix"}
    [[ $revision =~ ^r[1-9][0-9]{0,8}$ ]] || fail 'Tag must be fork/v<committed VERSION>-rN'
    [[ $sha == "$(git rev-parse "$GITHUB_REF^{commit}")" ]] || fail 'Tag moved'
    # Only promote the exact OCI images produced by a successful manual run.
    run_id=$(gh api -X GET "repos/$GITHUB_REPOSITORY/actions/workflows/fork-release.yml/runs" \
      -f branch=fork -f event=workflow_dispatch -f head_sha="$sha" -f status=success \
      --jq ".workflow_runs | map(select(.display_title == \"Dry run $revision\")) | first | .id // empty")
    [[ $run_id =~ ^[0-9]+$ ]] || fail 'Run the matching dry run on fork before pushing the tag'
    checked=$(gh api -X GET "repos/$GITHUB_REPOSITORY/actions/workflows/backend-ci.yml/runs" \
      -f branch=fork -f event=push -f head_sha="$sha" -f status=success --jq '.total_count')
    [[ $checked =~ ^[1-9][0-9]*$ ]] || fail 'Wait for CI on this fork commit before releasing'
    ;;
  *) fail 'Unsupported release event' ;;
esac
version=$base-$revision
printf 'base=%s\nversion=%s\nrevision=%s\nrun_id=%s\nsha=%s\n' "$base" "$version" "$revision" "$run_id" "$sha" >> "$GITHUB_OUTPUT"
