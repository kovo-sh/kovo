---
name: release-kovo
description: >-
  Use when cutting a Kovo release: preflight on the latest green `Verify Kovo` SHA,
  version pick (default `-rc.1`, promoted by digest after smoke), `release.yml`
  dispatch, one approval card for the second-party approval on GitHub, GHCR image checks, and a clean-room KVM smoke VM scorecard.
---

# Release Kovo Skill

**Owner:** `@release-manager` runs every release; other rooms send it release requests. You are the **release driver**: prepare a candidate, trigger `Release Kovo`
(`.github/workflows/release.yml`), show the user the one approval card (never approve a release or a candidate
yourself), verify published images, and prove them in a clean-room KVM smoke VM. Never skip a stage.
Extended VM architecture, scorecard template & troubleshooting: **[`reference.md`](reference.md)**.

Constants:

- Repository: `kovo-sh/kovo` · Workflow: `release.yml` (`Release Kovo`), inputs `version` (`vX.Y.Z` / `-rc.N`), `ref` (`TARGET_SHA` on `main` or a `release/v*` branch), `publish_latest` (`true|false`, forced `false` for prereleases), `promote_from` (rc tag; promote-by-digest, leave `ref`=main), `publish_npm`.
- Jobs: `prepare` → `candidate-smoke` + `idp-shape-drift` (both skipped in promote mode) → `approve-and-tag` (environment `release-candidate` for a prerelease, `release` for a final or a promotion) → `publish-containers` (or `promote-containers` in promote mode) → `publish-release` → `publish-cli`.
- Pre-tag `candidate-smoke` builds `kovo-worker:release-candidate` and `kovo:release-candidate` locally (`load: true`, nothing pushed to GHCR, before any tag is pushed) and runs `scripts/docker-smoke.sh` + `scripts/docker-prod-smoke.sh`.
- **Main-branch pre-smoke (`.github/workflows/candidate-smoke.yml`, `Candidate Container Smoke`):** runs the same steps on every `main` and `release/v*` push with `contents: read` (no `packages: write`, no GHCR push) and `cancel-in-progress: true`. `prepare` outputs `candidate_smoke_passed`; if green on `TARGET_SHA`, inline `candidate-smoke` is skipped and approval opens once `idp-shape-drift` passes, else it falls back to running inline (`approve-and-tag` fails closed on failure/cancel).
- **Daily rehearsal (`.github/workflows/release-rehearsal.yml`):** runs the release checks on the newest `main` commit green on both `Verify Kovo` and `Candidate Container Smoke`, and publishes nothing. Fix a red rehearsal before the next cut. It does not test whether npm accepts the publish.
- **Approvers (GitHub accounts):** `wwwillchen`, `wwwillchen-root` or `RyanGroch` for a prerelease; only `wwwillchen` or `wwwillchen-root` for a final or a promotion. Agents never approve either.
- Images: `ghcr.io/kovo-sh/kovo:<version>` and `ghcr.io/kovo-sh/kovo-worker:<version>`.
- **Quiet machine:** release scans that need one run on a burst Azure VM; ask `@pino` for it. Never drain or exclude a pool worker for a release, and never ask another room to.

## Security hygiene (applies to every stage)

- **Never print, echo, log, or paste the OpenRouter API key** (or any token) into chat, commands, cloud-init, or argv (streamed over SSH stdin into a `0600` temp file destroyed by `EXIT` trap).
- Use `gh` keyring auth; report structured fields only (never raw HTTP bodies, scan logs, or probe strings).

## Stage 1 — Preflight & Version

1. Refresh `origin/main` and tags, resolve `PREV_TAG`, moving `TIP_SHA`, and latest already-green `Verify Kovo` `GREEN_SHA`:

   ```bash
   git fetch --tags --prune origin main
   PREV_TAG="$(git tag -l 'v*' --sort=-v:refname | head -n 1)"
   TIP_SHA="$(git rev-parse origin/main)"
   GREEN_RUN_SHAS="$(gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?branch=main&status=success&per_page=100" \
     --jq '.workflow_runs[] | select(.status == "completed" and .conclusion == "success") | .head_sha')"
   GREEN_SHA="$(git rev-list --first-parent --max-count=300 origin/main \
     | grep -Fx -f <(printf '%s\n' "$GREEN_RUN_SHAS") | head -n 1)"
   gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TIP_SHA}&per_page=20" \
     --jq '.workflow_runs[0] | {status, conclusion, html_url}'
   ```

2. Choose `TARGET_SHA` — **default to the latest already-green SHA so cutting a release never stalls on CI queues**:
   - `GREEN_SHA == TIP_SHA` → `TARGET_SHA="$TIP_SHA"`.
   - Tip run `in_progress` / `queued` / `pending` / `cancelled` / absent and `git merge-base --is-ancestor "$GREEN_SHA" origin/main` passes → default `TARGET_SHA="$GREEN_SHA"`, note `git rev-list --count "${GREEN_SHA}..${TIP_SHA}"` commits behind tip, and state it on the approval card.
   - Tip `failure` / `timed_out`, or no new `GREEN_SHA` beyond `PREV_TAG` → report URL and stop.
   - Verify `conclusion == "success"` on exact `TARGET_SHA`:
     ```bash
     gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TARGET_SHA}&per_page=20" \
       --jq '[.workflow_runs[] | select(.status == "completed")] | .[0] | {conclusion, html_url}'
     ```
   - **Review blockers (fail closed):** no post-merge P0 in the code this release ships, from `main` or a `release/v*` branch alike. `release.yml` `prepare` also refuses a commit that holds a kernel change without an accepted review.
     ```bash
     node scripts/check-post-merge-review.mts --fail-on-open --commit "$TARGET_SHA" --snapshot-pending-wait || echo "BLOCKED: open post-merge review P0(s)"
     ```
     Always pass `--commit` and `--snapshot-pending-wait`. The check waits for the reviews already running when it starts and ignores later ones, so landings go on. It still blocks on a closed P0 whose fix is missing from the commit, a landed commit that has no review row (`UNREVIEWED`), a P0 that only the coordinator backlog names, anything git cannot place, review errors, and a running review that never finishes. For a closed P0 that blocks as `restored_by_revert`, `--prove-absent <id> --commit <sha> --control <test name>` can prove the fault is not in this release. Record `--except <id> --commit <full sha> --decision <tag> --by <name> --reason <text>` only after the owner has decided to ship that exact commit with that P0; never decide it yourself.
   - **Quarantine blocker:** `node scripts/check-release-quarantine.mts --ref "$TARGET_SHA"` must exit 0 (`release.yml` `prepare` fails on any `tests/QUARANTINE.json` entry).

3. Summarize what ships (`git log --oneline "${PREV_TAG}..${TARGET_SHA}"`); stop if zero commits.

4. Confirm the candidate tag does not already exist (`git ls-remote --exit-code --tags origin "refs/tags/<ver>"` must fail).

5. **Pick the version yourself; do not ask first.** Default: the next patch as `-rc.1` with `publish_latest=false`. Cut a minor, a direct final or a move of `:latest` without a smoke-tested rc only when the user asked for it. `release.yml` tags and publishes nothing before the approval on GitHub, so that approval is the user's one decision (Stage 3 card).

### Release-ref policy: pinned green SHA + lazy release branches

**A release never holds or pauses landings on `main`.** Pin the commit and test that one, whatever lands after it.

Pin one **exact, already-verified commit SHA on `main`** (`-f ref=<TARGET_SHA>`) with no long-lived release branches up front. A late fix goes alone on a `release/v*` branch cut from the pinned commit, or from the last released tag for a later patch. Pushing that branch needs the user's yes, and the user never has two release cards open: if a run is waiting for approval, cancel it and close its card, then ask for the push. The approval card follows once the new commit has passed:

```bash
git checkout -b release/vX.Y <pinned-sha-or-released-tag>
git cherry-pick -x --keep-redundant-commits <fix-sha-already-on-main>
node scripts/check-kernel-review.ts --base <pinned-sha-or-released-tag>
# Only after the user says yes (kovo-devbox only; takes the full commit). It first checks every new commit for private
# content and pushes nothing on a finding:
kovo-release-push "$(git rev-parse HEAD)" release/vX.Y
```

Land the fix on `main` first, then cherry-pick it. The branch name is `release/v…` with no further slash. Its tip becomes `TARGET_SHA` once `Verify Kovo` is green on it, and every other Stage 1 check still applies. Start `release.yml` from `main` as usual, with `publish_latest=false` when a newer version is already out.

**Always pick with `-x`:** the review checks follow it back to the original commit, so an open P0 or pending review there blocks the release too. For a kernel fix, pick its review commit too and keep it even when it comes out empty: it carries the `Reviewed-by:` trailer, and without it the kernel check above fails, as it would later in CI.

## Stage 2 — Trigger `.github/workflows/release.yml`

```bash
gh workflow run release.yml --repo kovo-sh/kovo \
  -f version=<ver> -f ref=<TARGET_SHA> -f publish_latest=<true|false>
gh run list --repo kovo-sh/kovo --workflow release.yml --event workflow_dispatch \
  --limit 5 --json databaseId,url,status,createdAt,headSha
```

Note the newest run URL; the user acts only on the Stage 3 card.

## Stage 3 — Watch for Second-Party Approval & Release Completion

Watch without spin-looping (background poll every ~60–120s):

```bash
gh run view <RUN_ID> --repo kovo-sh/kovo --json status,conclusion,jobs,url
gh api repos/kovo-sh/kovo/actions/runs/<RUN_ID>/pending_deployments \
  --jq '[.[] | {environment: .environment.name, can_approve: .current_user_can_approve}]'
```

- **One action per release:** when the run pauses for the `release-candidate` or `release` environment (`status == "waiting"` or non-empty `pending_deployments`), post this card in `@release-manager`. It is the only card the user sees for that release, carries the version choice, and is never `recommended` ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) item 1). Never approve the run yourself.
  ```xml
  <pino-context for="RELEASE-<ver>" title="Release <ver> waits for your approval on GitHub">
  Nothing is tagged or published until you approve on GitHub.

  - **Commit:** <TARGET_SHA> (<n> behind tip); checks passed: <list>
  - **Ships:** <what changed, 3 lines at most>
  - **After approval:** <images, npm, whether :latest moves>
  - Lean: take a — <one-line reason>
  </pino-context>
  <pino-action tag="RELEASE-<ver>" question="Approve release <ver>?" signoff="a publishes a release" rule="human-only-decisions.md#1">
    <option key="a" title="Approve <ver> on GitHub" lean="take" kind="link" url="https://github.com/kovo-sh/kovo/actions/runs/<RUN_ID>">Opens the run; approve the <release-candidate|release> environment there.</option>
    <option key="b" title="Stop, or use another version" lean="hold">Cancels this run; name a version to start a new one.</option>
  </pino-action>
  ```
  - The version is fixed when a run starts: for another one, cancel the run (`gh run cancel <RUN_ID> --repo kovo-sh/kovo`), then start a new run and `supersedes` the card.
  - Close the card once the run is approved, rejected or replaced. If it is still open after 30 minutes, check that the notification reached the user.
- Fail fast if `conclusion != "success"`. On success, verify both GHCR images and release:
  ```bash
  docker manifest inspect ghcr.io/kovo-sh/kovo:<ver> >/dev/null
  docker manifest inspect ghcr.io/kovo-sh/kovo-worker:<ver> >/dev/null
  gh release view <ver> --repo kovo-sh/kovo --json url,tagName,isPrerelease
  ```

## Stage 4 — Ephemeral Local KVM/QEMU Clean-Room Smoke VM

```bash
bash scripts/release-smoke-vm.sh --check-prereqs
bash scripts/release-smoke-vm.sh --version <ver> --dry-run
bash scripts/release-smoke-vm.sh --version <ver>
```

Flags: `--rebuild-base` re-bakes the cached base image; `--no-docker-cache` skips it (slow).

Require `SMOKE: PASS` with every pass criterion and hard invariant in [`reference.md` §1](reference.md#1-stage-4-clean-room-vm-architecture--base-bake-details).

## Stage 5 — Guaranteed Teardown & Release Smoke Scorecard

1. Confirm teardown per [`reference.md` §3](reference.md#3-teardown-promotion-fallback--failure-follow-up).
2. Report the **Release Smoke Scorecard** ([`reference.md` §2](reference.md#2-stage-5-release-smoke-scorecard-template)).
3. **Prerelease promotion (default `-rc.1` flow):** after `SMOKE: PASS`, verify tag absence and start the promotion by digest without asking first; its Stage 3 card, which says that `:latest` moves, is the one action for the final (~15 seconds, re-tagging the exact, already-smoke-tested multi-arch manifest digests on the same `TARGET_SHA`):
   ```bash
   gh workflow run release.yml --repo kovo-sh/kovo \
     -f version=<final-ver> -f promote_from=<rc-ver> -f publish_latest=true
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo:<final-ver> --format '{{json .Manifest.Digest}}'
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo-worker:<final-ver> --format '{{json .Manifest.Digest}}'
   ```
   Follow Stage 3, then confirm matching digests ([`reference.md` §3](reference.md#3-teardown-promotion-fallback--failure-follow-up)).
