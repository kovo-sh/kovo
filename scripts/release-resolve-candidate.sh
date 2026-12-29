#!/usr/bin/env bash
# Validates a release version and resolves the commit it would release. Shared by release.yml (`prepare`) and
# release-rehearsal.yml (`prepare`), so the rehearsal refuses exactly what a release refuses. Read-only: it fetches and
# queries, and never tags, pushes or publishes.
#
# Usage: bash scripts/release-resolve-candidate.sh <version> <commit>
#   version (one of):
#     --version <tag>        the release tag, e.g. v0.8.0 or v0.8.0-rc.1
#     --next-rc              rehearsal: the -rc.0 of the patch after every existing v* tag
#   commit (one of):
#     --ref <ref>            a branch, tag or commit on main or on a release/v* branch
#     --newest-green         the newest origin/main commit green on both verify.yml and candidate-smoke.yml
#   --promote-from <tag>     with --version and --ref: release the commit of this existing prerelease tag
#
# Env: GITHUB_REPOSITORY and GH_TOKEN (for `gh api`).
# Stdout: key=value lines in $GITHUB_OUTPUT format; everything else goes to stderr. Exit 1 = refused, 2 = usage.
set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}
usage() {
  echo "release-resolve-candidate: $*" >&2
  exit 2
}
trim() { printf '%s' "$1" | xargs; }

version="" next_rc="false" ref="" newest_green="false" promote_from=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version | --ref | --promote-from)
      [[ $# -ge 2 ]] || usage "$1 requires a value"
      value="$(trim "$2")"
      case "$1" in
        --version) version="$value" ;;
        --ref) ref="$value" ;;
        --promote-from) promote_from="$value" ;;
      esac
      shift 2
      ;;
    --next-rc) next_rc="true"; shift ;;
    --newest-green) newest_green="true"; shift ;;
    *) usage "unknown argument: $1" ;;
  esac
done
[[ "$next_rc" == "false" || -z "$version" ]] || usage "--version and --next-rc exclude each other"
[[ "$newest_green" == "false" || -z "$ref" ]] || usage "--ref and --newest-green exclude each other"
[[ "$newest_green" == "true" || -n "$ref" ]] || usage "one of --ref or --newest-green is required"
if [[ -n "$promote_from" && ("$next_rc" == "true" || "$newest_green" == "true") ]]; then
  usage "--promote-from needs --version and --ref"
fi
: "${GITHUB_REPOSITORY:?}"

if [[ "$next_rc" == "true" ]]; then
  git fetch --tags --prune origin >&2
  newest_base="$(git tag --list 'v*' | sed -nE 's/^v([0-9]+\.[0-9]+\.[0-9]+)(-.*)?$/\1/p' | sort -V | tail -n 1)"
  IFS=. read -r major minor patch <<<"${newest_base:-0.0.0}"
  version="v${major}.${minor}.$((patch + 1))-rc.0"
fi

if [[ ! "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
  fail "Invalid version '${version}'. Expected strict semver with leading 'v' (e.g. v0.8.0 or v0.8.0-rc.1)."
fi
major="${BASH_REMATCH[1]}"
minor="${BASH_REMATCH[2]}"
prerelease="${BASH_REMATCH[4]}"
if [[ -n "$prerelease" ]]; then
  is_prerelease="true"
  minor_tag=""
else
  is_prerelease="false"
  minor_tag="${major}.${minor}"
fi

promote_mode="false"
if [[ -n "$promote_from" ]]; then
  # Promote-by-digest: re-tag the exact, already-smoked prerelease images as the final release.
  promote_mode="true"
  if [[ ! "$promote_from" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$ ]]; then
    fail "Invalid promote_from '${promote_from}'. Expected an existing prerelease tag such as v0.8.0-rc.1."
  fi
  if [[ -n "$prerelease" ]]; then
    fail "promote_from requires a final (non-prerelease) target version such as v0.8.0, got '${version}'."
  fi
  if [[ "${promote_from%%-*}" != "$version" ]]; then
    fail "promote_from '${promote_from}' must be a prerelease of '${version}' (same MAJOR.MINOR.PATCH)."
  fi
fi

# The refspec is explicit so a clone configured to track only one branch still gets origin/main and origin/release/v*.
git fetch --tags --prune origin '+refs/heads/*:refs/remotes/origin/*' >&2

# Head commits of the green main-branch runs of one workflow, sorted for comm.
green_main_shas() {
  gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/$1/runs?branch=main&status=success&per_page=100" \
    | jq -r '.workflow_runs[] | select(.head_branch == "main" and .conclusion == "success") | .head_sha' \
    | sort -u
}

if [[ "$newest_green" == "true" ]]; then
  ref="newest green main commit"
  verified="$(green_main_shas verify.yml)"
  smoked="$(green_main_shas candidate-smoke.yml)"
  green="$(comm -12 <(printf '%s\n' "$verified") <(printf '%s\n' "$smoked"))"
  # awk reads the whole list (no early exit), so rev-list never dies of SIGPIPE under pipefail.
  sha="$(git rev-list --topo-order origin/main \
    | awk 'NR == FNR { green[$1] = 1; next } !found && ($1 in green) { print $1; found = 1 }' <(printf '%s\n' "$green") -)"
  [[ -n "$sha" ]] || fail "No recent origin/main commit is green on both verify.yml and candidate-smoke.yml."
elif [[ "$promote_mode" == "true" ]]; then
  if ! git rev-parse -q --verify "refs/tags/${promote_from}" >/dev/null 2>&1; then
    fail "promote_from tag '${promote_from}' does not exist on origin."
  fi
  sha="$(git rev-list -n 1 "refs/tags/${promote_from}")"
  if [[ "$ref" != "main" ]]; then
    ref_sha="$(git rev-parse --verify "${ref}^{commit}" 2>/dev/null || git rev-parse --verify "refs/remotes/origin/${ref}^{commit}" 2>/dev/null || true)"
    if [[ "$ref_sha" != "$sha" ]]; then
      fail "ref '${ref}' does not resolve to promote_from '${promote_from}' commit ${sha}. Leave ref as 'main' when promoting."
    fi
  fi
elif [[ "$ref" != refs/* ]] && git rev-parse --verify "refs/remotes/origin/${ref}^{commit}" >/dev/null 2>&1; then
  sha="$(git rev-parse --verify "refs/remotes/origin/${ref}^{commit}")"
elif git rev-parse --verify "${ref}^{commit}" >/dev/null 2>&1; then
  sha="$(git rev-parse --verify "${ref}^{commit}")"
else
  fail "Unable to resolve ref '${ref}' to a commit."
fi

if ! git merge-base --is-ancestor "$sha" origin/main; then
  # Same names as the 'release/v*' push filter in verify.yml: `*` never crosses a slash.
  release_branches="$(git for-each-ref --contains "$sha" --format='%(refname:lstrip=2)' 'refs/remotes/origin/release/v*')"
  if [[ -z "$release_branches" ]]; then
    fail "Commit ${sha} (from ref '${ref}') is not an ancestor of origin/main or of any origin/release/v* branch. Only commits on main or on a release/v* branch can be released."
  fi
  echo "Commit ${sha} is on: ${release_branches//$'\n'/, }" >&2
fi

# Kernel changes are reviewed before they land. Older ones landed first, with a `Post-review: pending <id>` trailer; a
# later commit with `Closes-post-review: <id>` and `Reviewed-by:` accepted each. A commit from between the two holds a
# kernel change nobody accepted.
review_ids() { sed -nE "s/^$1:[[:space:]]*(pending[[:space:]]+)?([^[:space:]]+).*/\\2/Ip" | sort -u; }
pending_ids="$(git log -i -E --grep='^Post-review:[[:space:]]*pending[[:space:]]' --format=%B "$sha" -- | review_ids Post-review)"
closed_ids="$(git log -i -E --all-match --grep='^Closes-post-review:' --grep='^Reviewed-by:' --format=%B "$sha" -- | review_ids Closes-post-review)"
open_ids="$(comm -23 <(printf '%s\n' "$pending_ids") <(printf '%s\n' "$closed_ids"))"
if [[ -n "$open_ids" ]]; then
  fail "Commit ${sha} holds kernel changes without an accepted review (${open_ids//$'\n'/, }). Release a commit that also holds the 'Closes-post-review:' + 'Reviewed-by:' commit of each."
fi

if git rev-parse -q --verify "refs/tags/${version}" >/dev/null 2>&1 \
  || git ls-remote --exit-code --tags origin "refs/tags/${version}" >/dev/null 2>&1; then
  fail "Tag '${version}' already exists on origin. Choose a new semver version."
fi

verify_url="$(
  gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/verify.yml/runs?head_sha=${sha}&per_page=20" \
    | jq -r '[.workflow_runs[] | select(.status == "completed" and .conclusion == "success")] | .[0].html_url // ""'
)"
if [[ -z "$verify_url" ]]; then
  # Fallback when GitHub secondary head_sha index lags recent pushes: query recent runs and match exact head_sha.
  verify_url="$(
    gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/verify.yml/runs?per_page=100" \
      | jq -r --arg sha "$sha" '[.workflow_runs[] | select(.head_sha == $sha and .status == "completed" and .conclusion == "success")] | .[0].html_url // ""'
  )"
fi
if [[ -z "$verify_url" ]]; then
  fail "No successful 'Verify Kovo' (verify.yml) run found for commit ${sha}. Wait for its CI to turn green before releasing."
fi

# A green `Candidate Container Smoke` (candidate-smoke.yml) run on `main` or a `release/v*` branch for this exact SHA
# lets a release skip its inline gate, so the human approval opens in ~15s. Runs on other branches do not count (a
# feature-branch dispatch runs that branch's copy of the workflow). Any miss, API errors included, falls back to the
# inline gate.
candidate_smoke_url=""
if [[ "$promote_mode" != "true" ]]; then
  for query in "head_sha=${sha}&per_page=20" "per_page=100"; do
    # The second query covers a head_sha index that lags recent pushes.
    [[ -z "$candidate_smoke_url" ]] || break
    candidate_smoke_url="$(
      { gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/candidate-smoke.yml/runs?${query}" || echo '{}'; } \
        | jq -rs --arg sha "$sha" '[.[].workflow_runs // [] | .[] | select(.head_sha == $sha and (.head_branch // "" | test("^(main|release/v[^/]*)$")) and .status == "completed" and .conclusion == "success")] | .[0].html_url // ""'
    )"
  done
  if [[ -n "$candidate_smoke_url" ]]; then
    echo "Found green candidate-smoke.yml run for ${sha}: ${candidate_smoke_url}" >&2
  else
    echo "No green candidate-smoke.yml run for ${sha} yet." >&2
  fi
fi

cat <<OUT
version=${version}
sha=${sha}
short_sha=${sha:0:7}
is_prerelease=${is_prerelease}
minor_tag=${minor_tag}
promote_mode=${promote_mode}
promote_from=${promote_from}
verify_url=${verify_url}
candidate_smoke_passed=$([[ -n "$candidate_smoke_url" ]] && echo true || echo false)
candidate_smoke_url=${candidate_smoke_url}
OUT
