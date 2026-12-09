# Release Kovo — Detailed Smoke Invariants, Scorecard Template & Troubleshooting

On-demand reference for [`release-kovo/SKILL.md`](SKILL.md).

## 1. Stage 4 Clean-Room VM Architecture & Base Bake Details

- **README topology inside the ephemeral VM:** Ubuntu 24.04 cloud VM (`-enable-kvm -m 6144 -smp 4`) booted on a disposable `overlay.qcow2` over the cached read-only Docker-ready base (`~/.cache/kovo-release-vm/ubuntu-24.04-docker-ready-<bakeHash>.qcow2`, `chmod 444`, SHA256-re-verified each run).
- **Keyless base bake (`<bakeHash>`):** short SHA256 over the upstream Ubuntu image + bake cloud-init spec + schema version. Installs only `docker.io`, `docker-compose-v2`, `curl`, `jq`, then scrubs `authorized_keys`, SSH host keys, `/var/lib/cloud/instances`, and `/etc/machine-id` before clean poweroff (zero API keys, zero SSH keys, zero Docker images/containers, zero `/data`).
- **Topology & checks:** relaxes `kernel.apparmor_restrict_unprivileged_userns`, fetches released `docker-compose.yml` + `docker/chromium-seccomp.json` at the tag (`--source-repo`, default `kovo-sh/kovo`), boots `docker-proxy` (`EXEC: "0"`, internal-only bridge) + `kovo` (no `docker.sock`, `DOCKER_HOST=tcp://docker-proxy:2375`, `cap_drop: ALL`, `no-new-privileges`, Chromium seccomp, tini init), proves `docker exec` returns 403 through `docker-proxy`, runs locked-down UID 10001 `kovo-worker:<ver>` handshake (`--network none`, `--read-only`, `cap-drop ALL`) through `docker-proxy`, checks `/settings` + client JS bundles for internal provider strings, drives `chromiumSandbox: true` "Sign in with browser" capture (0 leftover Chromium/zombies), seeds `OpenRouter DeepSeek V4.1 Flash` (`deepseek/deepseek-v4.1-flash-1017`, `responses`), runs one bounded scan, audits `kovo.sqlite` + `agent-sessions/<session_id>.sqlite` on disk, and checks authenticated `GET /runs/<runId>` with a bootstrap session cookie jar.
- **Pass criteria (all required):** `healthHttp == 200`, `uiUnauthHttp == 401`, `uiHttp == 200`, `runUiHttp == 200`, `modelProfileSeeded == true`, `status == "complete"`, `errors.* == 0`, `costUsd <= budgetUsd`, plus every hard invariant:
  - `composeTopologyOk == true`
  - `dockerProxyExecBlocked == true`
  - `(workerCount >= 1 or workerContainersStarted >= 1)` and `workerImageHandshakeOk == true`
  - `browserSandboxOk == true`
  - `zeroInternalProviderStrings == true`
  - `turnsUsed == 0` or `durableTranscriptTurns > 0` (`transcriptsMissing == 0`)
  - `phase0Completed == true` or `endpointsCount >= 1`
- On `SMOKE: FAIL`, report failing `Hard invariants:` rows and `failedStep`; do not dig into raw VM logs in the main thread.

## 2. Stage 5 Release Smoke Scorecard Template

```text
Release Smoke Scorecard — <ver>
GitHub Release: <url> (prerelease: <bool>, latest: <bool>)
Target SHA:     <TARGET_SHA>
Release run:    <run url> (approved by second party, conclusion: success)
GHCR images:    ghcr.io/kovo-sh/kovo:<ver> @ <digest>
                ghcr.io/kovo-sh/kovo-worker:<ver> @ <digest>
VM smoke:       PASS | FAIL — /health 200, UI 200, run view 200, workers started <n>,
                scan status <status>, probes <n>, findings <n>, cost $<x>, errors 0
Invariants:     compose+docker-proxy EXEC=0 <ok>, workerImageHandshakeOk <bool>,
                browserSandboxOk <bool>, zeroInternalProviderStrings <bool>,
                turnsUsed <n> / durableTranscriptTurns <n>, phase0Completed <bool> / endpoints <n>
Teardown:       VM destroyed, workdir + key file removed
```

## 3. Teardown, Promotion Fallback & Failure Follow-Up

- **Teardown:** verify `teardown: vm=destroyed workdir=removed` (read-only base image stays `0444`). If either says `STILL RUNNING` / `STILL PRESENT`, kill the QEMU PID and remove the workdir before reporting.
- **Promotion verification:** confirm both `ghcr.io/kovo-sh/kovo:<final-ver>` and `ghcr.io/kovo-sh/kovo-worker:<final-ver>` manifest digests equal the `-rc` digests from Stage 3 and both git tags resolve to `TARGET_SHA` (`git fetch --tags origin && git rev-parse '<final-ver>^{commit}' '<rc-ver>^{commit}'`). Re-running Stage 4 is optional because digests are identical.
- **Fallback if `release.yml` lacks `promote_from`:** dispatch a rebuild (`-f version=<final> -f ref=<TARGET_SHA> -f publish_latest=true`) through Stages 2–3 and re-run Stage 4 since rebuilt digests differ.
- **Post-publish smoke failure:** report plainly and offer `RELEASE-FOLLOWUP: a (hotfix + patch release) | b (mark prerelease) | c (investigate first)`. Never delete tags or releases without explicit user confirmation.
