---
name: release-kovo
description: >-
  Use when cutting a Kovo release: preflight on the latest green `Verify Kovo` SHA,
  tagged version prompt (default `-rc.1`, promoted by digest after smoke) with
  explicit user confirmation, `release.yml` dispatch + second-party `release`
  approval, GHCR image checks, and a clean-room KVM smoke VM scorecard.
---

# Release Kovo Skill

You are the **release driver**: prepare a candidate, get explicit user confirmation, trigger `Release Kovo`
(`.github/workflows/release.yml`), hand the second-party approval link to the user (never approve `release`
yourself), verify published images, and prove them in a clean-room KVM smoke VM. Never skip a stage.
Extended VM architecture, scorecard template & troubleshooting: **[`reference.md`](reference.md)**.

Constants:

- Repository: `kovo-sh/kovo` · Workflow: `release.yml` (`Release Kovo`), inputs `version` (`vX.Y.Z` / `-rc.N`), `ref` (`TARGET_SHA` on `main`), `publish_latest` (`true|false`, forced `false` for prereleases), `promote_from` (rc tag; promote-by-digest, leave `ref`=main), `publish_npm`.
- Jobs: `prepare` → `candidate-smoke` + `idp-shape-drift` (both skipped in promote mode) → `approve-and-tag` (`environment: release`) → `publish-containers` (or `promote-containers` in promote mode) → `publish-release` → `publish-cli`.
- Pre-tag `candidate-smoke` builds `kovo-worker:release-candidate` and `kovo:release-candidate` locally (`load: true`, nothing pushed to GHCR, before any tag is pushed) and runs `scripts/docker-smoke.sh` + `scripts/docker-prod-smoke.sh`.
- **Main-branch pre-smoke (`.github/workflows/candidate-smoke.yml`, `Candidate Container Smoke`):** runs the same steps on every `main` push with `contents: read` (no `packages: write`, no GHCR push) and `cancel-in-progress: true`. `prepare` outputs `candidate_smoke_passed`; if green on `TARGET_SHA`, inline `candidate-smoke` is skipped and approval opens in ~15s, else it falls back to running inline (`approve-and-tag` fails closed on failure/cancel).
- Images: `ghcr.io/kovo-sh/kovo:<version>` and `ghcr.io/kovo-sh/kovo-worker:<version>`.

## Security hygiene (applies to every stage)

- **Never print, echo, log, or paste the OpenRouter API key** (or any token) into chat, commands, cloud-init, or argv (streamed over SSH stdin into a `0600` temp file destroyed by `EXIT` trap).
- Use `gh` keyring auth; report structured fields only (never raw HTTP bodies, scan logs, or probe strings).

## Stage 1 — Preflight & Version Confirmation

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
   - Tip run `in_progress` / `queued` / `pending` / `cancelled` / absent and `git merge-base --is-ancestor "$GREEN_SHA" origin/main` passes → default `TARGET_SHA="$GREEN_SHA"`, note `git rev-list --count "${GREEN_SHA}..${TIP_SHA}"` commits behind tip, and include the wait-for-tip option in step 5 (if chosen, watch in background — never spin-loop).
   - Tip `failure` / `timed_out`, or no new `GREEN_SHA` beyond `PREV_TAG` → report URL and stop.
   - Verify `conclusion == "success"` on exact `TARGET_SHA`:
     ```bash
     gh api "repos/kovo-sh/kovo/actions/workflows/verify.yml/runs?head_sha=${TARGET_SHA}&per_page=20" \
       --jq '[.workflow_runs[] | select(.status == "completed")] | .[0] | {conclusion, html_url}'
     ```
   - **Mandatory R3-05 blockers (fail closed):** zero open kernel post-reviews and zero open post-merge P0s at `TARGET_SHA`:
     ```bash
     KR_WT="$(mktemp -d)" && git worktree add --detach "$KR_WT" "$TARGET_SHA" >/dev/null
     KR_RC=0; node scripts/check-kernel-review.ts --fail-on-pending --root "$KR_WT" || KR_RC=$?
     git worktree remove --force "$KR_WT"
     [ "$KR_RC" -eq 0 ] || echo "BLOCKED: open kernel post-review(s) at ${TARGET_SHA}"
     node scripts/check-post-merge-review.mts --fail-on-open || echo "BLOCKED: open post-merge review P0(s)"
     ```
   - **Quarantine blocker:** `node scripts/check-release-quarantine.mts --ref "$TARGET_SHA"` must exit 0 (`release.yml` `prepare` fails on any `tests/QUARANTINE.json` entry).

3. Summarize what ships (`git log --oneline "${PREV_TAG}..${TARGET_SHA}"`); stop if zero commits.

4. Confirm the candidate tag does not already exist (`git ls-remote --exit-code --tags origin "refs/tags/<ver>"` must fail).

5. Propose the next version with **one `<pino-action tag="RELEASE">` card** (never a separate `RELEASE-LATEST` or `RELEASE-REF` card) and **wait for explicit user confirmation before triggering anything**:
   - **When `GREEN_SHA == TIP_SHA`:**
     ```xml
     <pino-action tag="RELEASE" question="Which release should we cut from <TIP_SHA>?">
       <evidence>Lean: take a — the rc stays off :latest until the KVM smoke passes</evidence>
       <option key="a" title="v0.0.5-rc.1, :latest after KVM smoke" lean="take" before=":latest = <PREV_TAG>" after="v0.0.5-rc.1 published; :latest moves only after smoke">Prerelease now; promote to :latest only after the KVM smoke passes.</option>
       <option key="b" title="v0.0.5 patch + move :latest" lean="hold" before=":latest = <PREV_TAG>" after=":latest = v0.0.5">Final patch release that moves :latest now.</option>
       <option key="c" title="v0.0.5 patch, keep :latest" lean="hold" before=":latest = <PREV_TAG>" after="v0.0.5 published; :latest = <PREV_TAG>">Final patch release; :latest stays where it is.</option>
       <option key="d" title="v0.1.0 minor + move :latest" lean="hold" before=":latest = <PREV_TAG>" after=":latest = v0.1.0">Minor release that moves :latest now.</option>
     </pino-action>
     ```
   - **When `GREEN_SHA != TIP_SHA`:**
     ```xml
     <pino-action tag="RELEASE" question="Tip CI is not green yet. Which release should we cut?">
       <evidence>Lean: take a — the rc stays off :latest until the KVM smoke passes</evidence>
       <option key="a" title="v0.0.5-rc.1 on green <GREEN_SHA>" lean="take" before="no release on <GREEN_SHA>" after="v0.0.5-rc.1 on <GREEN_SHA>; :latest unchanged">Prerelease on the last green commit now.</option>
       <option key="b" title="v0.0.5 patch + :latest on <GREEN_SHA>" lean="hold" before=":latest = <PREV_TAG>" after=":latest = v0.0.5 on <GREEN_SHA>">Final patch release on the last green commit; moves :latest.</option>
       <option key="c" title="Wait for tip <TIP_SHA> CI, then rc.1" lean="hold" before="tip CI pending" after="v0.0.5-rc.1 on <TIP_SHA> once green">Cut v0.0.5-rc.1 once tip CI is green.</option>
     </pino-action>
     ```
   - Option `a` (`-rc.1`, `publish_latest=false`) runs the Stage 4 smoke (default `--target` in `scripts/release-smoke-vm.sh`); on `SMOKE: PASS`, Stage 5 offers:
     ```xml
     <pino-action tag="RELEASE-PROMOTE" question="Smoke passed. Cut final v0.0.5 on the same verified SHA?">
       <evidence>Lean: take yes — same digests as the smoke-tested rc</evidence>
       <option key="yes" title="Promote: final v0.0.5, publish_latest=true" lean="take" before=":latest = <PREV_TAG>; v0.0.5-rc.1 smoke-passed" after=":latest = v0.0.5 (same digests)">Same SHA and digests as the -rc build.</option>
       <option key="no" title="Keep the -rc only" lean="hold" before=":latest = <PREV_TAG>; v0.0.5-rc.1 smoke-passed" after=":latest = <PREV_TAG> (rc only)">Leave :latest unchanged.</option>
     </pino-action>
     ```

### Release-ref policy: pinned green SHA + lazy hotfix branches

Pin one **exact, already-verified commit SHA on `main`** (`-f ref=<TARGET_SHA>`) with no long-lived release branches up front. Only if a surgical patch is needed **after `main` has moved on**, branch lazily from the tag:

```bash
git checkout -b release/vX.Y vX.Y.0
git cherry-pick -x <fix-sha-already-on-main>
```

Land the fix on `main` first, then cherry-pick it. Today `release.yml`'s `prepare` job rejects commits that are not ancestors of `origin/main` (and `verify.yml` runs on `main` pushes/PRs), so the first real hotfix must extend both workflows for `release/*`.

## Stage 2 — Trigger `.github/workflows/release.yml`

```bash
gh workflow run release.yml --repo kovo-sh/kovo \
  -f version=<ver> -f ref=<TARGET_SHA> -f publish_latest=<true|false>
gh run list --repo kovo-sh/kovo --workflow release.yml --event workflow_dispatch \
  --limit 5 --json databaseId,url,status,createdAt,headSha
```

Post the newest run URL to the user.

## Stage 3 — Watch for Second-Party Approval & Release Completion

Watch without spin-looping (background poll every ~60–120s):

```bash
gh run view <RUN_ID> --repo kovo-sh/kovo --json status,conclusion,jobs,url
gh api repos/kovo-sh/kovo/actions/runs/<RUN_ID>/pending_deployments \
  --jq '[.[] | {environment: .environment.name, can_approve: .current_user_can_approve}]'
```

- When paused for the `release` environment (`status == "waiting"` or non-empty `pending_deployments`), immediately post the direct approval URL for second-party approval (never approve yourself):
  `RELEASE-APPROVAL: second-party approval needed for <ver> → https://github.com/kovo-sh/kovo/actions/runs/<RUN_ID>`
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

Boots a disposable keyless KVM VM on the cached read-only Docker-ready base (`--rebuild-base` re-bakes; `--no-docker-cache` = slow no-base path), runs the released compose stack behind `docker-proxy` (`EXEC: "0"`), does one bounded scan and checks `GET /runs/<runId>` ([`reference.md` §1](reference.md#1-stage-4-clean-room-vm-architecture--base-bake-details)).

Require `SMOKE: PASS` with every pass criterion and hard invariant in [`reference.md` §1](reference.md#1-stage-4-clean-room-vm-architecture--base-bake-details).

## Stage 5 — Guaranteed Teardown & Release Smoke Scorecard

1. Confirm teardown per [`reference.md` §3](reference.md#3-teardown-promotion-fallback--failure-follow-up).
2. Report the **Release Smoke Scorecard** ([`reference.md` §2](reference.md#2-stage-5-release-smoke-scorecard-template)).
3. **Prerelease promotion (default `-rc.1` flow):** after `SMOKE: PASS`, post the Stage 1 step 5 `RELEASE-PROMOTE` card.
   On explicit `yes`, verify tag absence and promote by digest (~15 seconds, re-tagging the exact, already-smoke-tested multi-arch manifest digests on the same `TARGET_SHA`):
   ```bash
   gh workflow run release.yml --repo kovo-sh/kovo \
     -f version=<final-ver> -f promote_from=<rc-ver> -f publish_latest=true
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo:<final-ver> --format '{{json .Manifest.Digest}}'
   docker buildx imagetools inspect ghcr.io/kovo-sh/kovo-worker:<final-ver> --format '{{json .Manifest.Digest}}'
   ```
   Watch Stages 2–3 for second-party approval and confirm matching digests ([`reference.md` §3](reference.md#3-teardown-promotion-fallback--failure-follow-up)).
