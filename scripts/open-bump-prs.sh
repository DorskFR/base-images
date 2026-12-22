#!/usr/bin/env bash
# Opens the pull requests for the branches update.yml leaves behind. Run by open-bump-prs.timer.
set -euo pipefail

repo=${REPO:-DorskFR/base-images}

open_pr() {
  local branch=$1 label=$2 ahead message title body
  if ! ahead=$(gh api "repos/$repo/compare/main...$branch" -q .ahead_by 2>&1); then
    if [[ $ahead == *"HTTP 404"* ]]; then echo "$branch: no branch"; return; fi
    echo "$branch: $ahead" >&2; exit 1
  fi
  [ "$ahead" -gt 0 ] || { echo "$branch: nothing new"; return; }
  if [ -n "$(gh pr list -R "$repo" --head "$branch" --base main --state open --json number -q '.[].number')" ]; then
    echo "$branch: already open"; return
  fi
  message=$(gh api "repos/$repo/commits/$branch" -q .commit.message)
  title=${message%%$'\n'*}
  body=$(tail -n +3 <<<"$message")
  gh pr create -R "$repo" --base main --head "$branch" --title "$title" --body "${body:-$title}" --label "$label"
}

open_pr bump/digests automerge
open_pr bump/sources needs-review
