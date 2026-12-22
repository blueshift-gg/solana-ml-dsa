#!/usr/bin/env bash
set -euo pipefail

# HEAD is the commit for both lightweight and annotated release tags.
sha=$(git rev-parse HEAD)
if ! git merge-base --is-ancestor "$sha" refs/remotes/origin/main; then
  echo "::error::Release commit $sha must be on main."
  exit 1
fi

# Check the latest main push for this commit, including pending or failed runs.
runs="repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs"
if ! gh api "$runs?event=push&branch=main&head_sha=$sha&per_page=1" |
  jq -e --arg sha "$sha" '.workflow_runs[0] |
    .head_sha == $sha and .head_branch == "main" and .event == "push" and .conclusion == "success"' >/dev/null; then
  echo "::error::Release commit $sha needs a successful CI push run on main."
  exit 1
fi
