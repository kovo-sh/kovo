# Running Kovo with Docker Compose (Option B)

Kovo runs as two unprivileged containers without Docker-in-Docker or `--privileged`:

1. **`kovo`** (UID `10001`, Playwright + Node UI/orchestrator) talks only to `docker-proxy` over an internal bridge network (`docker_socket_net`).
2. **`docker-proxy`** ([`tecnativa/docker-socket-proxy`](https://github.com/tecnativa/docker-socket-proxy)) exposes only the minimal Docker API endpoints (`CONTAINERS=1`, `IMAGES=1`, `POST=1`, `INFO=1`, `PING=1`) so `kovo` can spawn isolated, `--network none`, `--read-only`, `--cap-drop ALL`, UID `10001` **`kovo-worker`** sibling containers.

## Quick start (2 commands)

```sh
docker compose pull
docker compose up
```

Then open the one-time `?bootstrap=<secret>` URL printed in the `kovo` logs (for example, `http://127.0.0.1:8000/?bootstrap=...`).

To develop Kovo from source (Node, Docker, Playwright, and worker-image setup), see [DEVELOPMENT.md](DEVELOPMENT.md).

To build `kovo` from your local checkout instead of pulling from GHCR:

```sh
npm run worker:build
KOVO_WORKER_IMAGE=kovo-worker:local docker compose up --build
```

`KOVO_WORKER_IMAGE` feeds both the `kovo` build arg and its runtime environment, so the locally built `kovo` spawns the `kovo-worker:local` sandbox you just built instead of pulling `ghcr.io/kovo-sh/kovo-worker`. When unset it defaults to `ghcr.io/kovo-sh/kovo-worker:${KOVO_VERSION:-latest}`, keeping the worker tag in lockstep with the `kovo` tag.

### Common environment overrides

- `KOVO_PORT` (default `8000`): host port published to `127.0.0.1:${KOVO_PORT}` (set before `docker compose up`, e.g. `KOVO_PORT=8080 docker compose up`).
- `KOVO_VERSION` (default `latest`): image tag for `ghcr.io/kovo-sh/kovo` and (unless `KOVO_WORKER_IMAGE` is set) `ghcr.io/kovo-sh/kovo-worker`.
- `KOVO_WORKER_IMAGE` (default `ghcr.io/kovo-sh/kovo-worker:${KOVO_VERSION:-latest}`): worker sandbox image passed to both the `kovo` build and runtime.
- `KOVO_PUBLIC_ORIGIN`: optional static HTTPS origin override if terminating TLS behind a reverse proxy. When omitted, opening your HTTPS proxy URL (`X-Forwarded-Proto: https`) and signing in with the one-time setup token automatically pins that single origin in `/data/pinned-origin` (mode `0600`) across restarts.

## GHCR images & tags

Multi-arch (`linux/amd64`, `linux/arm64`) images are published by [`.github/workflows/docker-publish.yml`](../.github/workflows/docker-publish.yml) with SBOMs and build provenance attestations:

- `ghcr.io/kovo-sh/kovo` — web UI, scope broker, verification RPC server, and Playwright runtime
- `ghcr.io/kovo-sh/kovo-worker` — hardened `--network none` verification sandbox

Tag conventions:

| Trigger                                            | Tag(s)                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------- |
| Approved release (`release.yml`, `vX.Y.Z`)         | `vX.Y.Z`, `X.Y`, `latest` (non-prerelease, unless `publish_latest=false`) |
| Approved prerelease (`release.yml`, `vX.Y.Z-rc.1`) | `vX.Y.Z-rc.1`                                                             |
| Push to `main`                                     | `edge`, `sha-<commit>`, `sha-<7-char>`                                    |

## `docker-socket-proxy` security model

`kovo` never mounts `/var/run/docker.sock` directly. Instead:

- `docker-proxy` mounts `/var/run/docker.sock:ro` on an `internal: true` Docker network (`docker_socket_net`) with `EXEC=0`, `BUILD=0`, `VOLUMES=0`, `NETWORKS=0`, `SECRETS=0`, `SWARM=0`, and `SYSTEM=0`.
- `docker-proxy` alone runs with `label=disable`: where Docker has its SELinux support on, SELinux refuses the socket to a labelled container. Engines without SELinux ignore the option.
- `kovo` connects via `DOCKER_HOST=tcp://docker-proxy:2375` to inspect/pull `kovo-worker` and create/start/stop/remove ephemeral worker containers.
- Each sibling worker runs with `--network none`, `--read-only`, `--user 10001:10001`, `--cap-drop ALL`, and `--security-opt no-new-privileges`.

## Chromium sandbox (`docker/chromium-seccomp.json`)

"Sign in with browser" and every other in-container browser runs Chromium with its renderer sandbox **on** (`chromiumSandbox: true`; Kovo never falls back to `--no-sandbox`). Chromium's unprivileged user-namespace sandbox needs `clone`/`unshare(CLONE_NEWUSER)` and `chroot`, which Docker's default seccomp profile blocks. Under that default profile Chromium aborts with `No usable sandbox!`. So the `kovo` service runs with:

```yaml
security_opt:
  - no-new-privileges:true
  - seccomp=./docker/chromium-seccomp.json
  - apparmor=unconfined
cap_drop:
  - ALL
shm_size: 512m
init: true
```

- [`docker/chromium-seccomp.json`](../docker/chromium-seccomp.json) is Docker's default profile ([`moby/profiles` `seccomp/default.json`](https://github.com/moby/profiles/blob/main/seccomp/default.json)) with exactly two changes. First, it **adds** only `chroot`, `clone` (without the namespace-flag mask), `clone3` and `unshare`. Second, it **removes** every capability-gated upstream rule, so `mount`, `umount2`, `ptrace`, `bpf`, `setns`, `reboot`, `kexec_load`, `init_module`, `sethostname`, and the others in that group stay blocked even inside the sandbox's own user namespace. It covers `SCMP_ARCH_X86_64` and `SCMP_ARCH_AARCH64` (Linux, WSL2, Docker Desktop on Intel and Apple Silicon).
- No `CAP_SYS_ADMIN`, no `seccomp=unconfined`, no `--privileged`, no SUID helper: user namespaces work with `no-new-privileges` and `cap_drop: [ALL]`.
- `init: true` makes Docker's `tini` PID 1, so orphaned Chromium processes are reaped instead of piling up as zombies under the Node server.
- The profile path is resolved relative to `docker-compose.yml`. If you fetched only the compose file, also fetch the profile; otherwise `docker compose up` fails with `opening seccomp profile ... no such file or directory`:

  ```sh
  curl -fsSLO https://raw.githubusercontent.com/kovo-sh/kovo/main/docker-compose.yml
  curl -fsSL --create-dirs -o docker/chromium-seccomp.json https://raw.githubusercontent.com/kovo-sh/kovo/main/docker/chromium-seccomp.json
  ```

- **Ubuntu 23.10+ / 24.04 hosts** default to `kernel.apparmor_restrict_unprivileged_userns=1`. That host-level AppArmor gate denies `CLONE_NEWUSER` to unconfined processes even with `apparmor=unconfined` plus `docker/chromium-seccomp.json`, so sign-in still reports `No usable sandbox!`. Check the host with `sysctl kernel.apparmor_restrict_unprivileged_userns`. Pick one fix (background: Chromium's [AppArmor userns notes](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md)):

  1. **Scoped AppArmor userns profile (preferred on shared hosts).** Grant `userns` only to the Playwright Chromium headless shell that the `kovo` image installs under `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`, and keep the restriction on for everything else. AppArmor matches the exec path as seen inside the container's mount namespace. As root:

     ```sh
     cat >/etc/apparmor.d/kovo-chromium-userns <<'EOF'
     abi <abi/4.0>,
     include <tunables/global>

     profile kovo-chromium-userns /opt/ms-playwright/chromium_headless_shell-*/** flags=(unconfined) {
       userns,
       include if exists <local/kovo-chromium-userns>
     }
     EOF
     apparmor_parser -r /etc/apparmor.d/kovo-chromium-userns
     ```

  2. **Host-wide sysctl one-liner (CI runners and single-tenant hosts).** This is what `verify.yml` and `release.yml` run on the `ubuntu-24.04` runner before `scripts/docker-prod-smoke.sh`:

     ```sh
     sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
     # persist across reboots:
     echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/60-kovo-chromium-userns.conf
     ```

  Either fix relaxes only the host AppArmor userns gate. `docker/chromium-seccomp.json` still limits the container to its syscall allowlist, and the smoke test's default-seccomp negative control still has to fail closed. Never work around this with `KOVO_INSECURE_NO_SANDBOX=1` outside local development.

- **VM-backed engines (macOS, Windows, the Linux Kovo VM)** run the `kovo` container on the VM's kernel, not the host's. An Ubuntu 24.04 VM guest has the same restriction, so the host sysctl says nothing there. `kovo doctor` (row `apparmor-userns`) and the check after `kovo up` / `kovo upgrade` launch Chromium with its sandbox inside the running `kovo` container instead: PASS only when it starts, FAIL with Chromium's own error, and WARN `unknown` when the probe cannot run (no `kovo` container yet). On native Linux the host sysctl above still explains a failure. On Kovo's own VMs (the macOS Colima profile `kovo` and the Linux Kovo VM) `kovo setup --json` and every stack command install fix 1 inside the VM as root, then load it, and keep the AppArmor unit enabled so it loads at every boot. Kovo never changes an engine it does not own (Docker Desktop, OrbStack, your own Colima). There, the failed check prints the fix 1 commands to run as root inside that engine's VM.

`scripts/docker-prod-smoke.sh` boots the production image with exactly these options. Its `browser-sandbox-e2e` leg drives the real sign-in capture against a hermetic login fixture and asserts that Chromium runs sandboxed. It also runs a negative control proving that the same launch under Docker's default profile fails closed.

## Scratch storage: `kovo_scratch` vs `KOVO_HOST_SCRATCH_DIR`

Worker IPC (`/kovo-ipc`) and staged repositories (`/repos`) are mounted per session—never the scratch root itself.

1. **Named volume + `volume-subpath` (default, Docker Engine 26.0+):**
   - `KOVO_WORKER_SCRATCH_VOLUME=kovo_scratch` mounts `/scratch` in `kovo`, and each worker receives only `type=volume,source=kovo_scratch,volume-subpath=<sessionId>/...`.
   - Works out of the box on Linux, macOS Docker Desktop, and WSL2 with zero host path configuration.

2. **Host bind-mount (`KOVO_HOST_SCRATCH_DIR`, older Docker daemons or host inspection):**
   - In [`docker-compose.yml`](../docker-compose.yml), comment out `KOVO_WORKER_SCRATCH_VOLUME` and `kovo_scratch:/scratch`, uncomment `KOVO_HOST_SCRATCH_DIR`, and mount `${KOVO_HOST_SCRATCH_DIR}:/scratch`.
   - Set `KOVO_HOST_SCRATCH_DIR` to an absolute host path in `.env` (must be writable by UID `10001`). Each worker receives only `${KOVO_HOST_SCRATCH_DIR}/<sessionId>/...`.

## End-to-end Compose smoke test

Verify a local build in the exact `docker-compose.yml` topology (`docker-proxy` sidecar, `kovo-worker:v4` sibling workers, scratch volume subpaths):

```sh
docker build -t kovo:local --build-arg KOVO_WORKER_IMAGE=kovo-worker:v4 .
newgrp docker -c 'bash scripts/docker-prod-smoke.sh --kovo-image kovo:local --worker-image kovo-worker:v4'
```

## Releasing a versioned tag (human-approved)

Versioned releases are triggered via [`.github/workflows/release.yml`](../.github/workflows/release.yml) and gated by a protected GitHub Environment (**`release-candidate`** or **`release`**, see [Set up the approval environments](#set-up-the-approval-environments)) plus a `v*` Tag Ruleset (`Restrict creations`, `Restrict updates`, `Restrict deletions`, bypassed only by the release GitHub App). Direct `git push origin v*` tag pushes are blocked and cannot publish versioned container images.

1. Kick off the release workflow from the GitHub Actions UI (**Release Kovo → Run workflow**) or via CLI:

   ```sh
   gh workflow run release.yml -f version=v0.8.0
   # Optional: target a specific commit on main or skip updating :latest
   gh workflow run release.yml -f version=v0.8.0-rc.1 -f ref=main -f publish_latest=false
   ```

2. The **`prepare`** job validates the semver string, confirms the commit is on `main` or on a `release/v*` branch, checks that `Verify Kovo` passed on that exact SHA, ensures the tag does not already exist, and posts a release preview in the workflow summary.
3. The **`approve-and-tag`** job pauses until a required reviewer of its environment (`release-candidate` for a prerelease such as `v0.8.0-rc.1`, `release` for everything else) clicks **Review deployments → Approve and deploy**, then mints a short-lived `contents: write` token from the release GitHub App and pushes the annotated `vX.Y.Z` tag.
4. Once tagged, **`publish-containers`** builds and publishes multi-arch `kovo` and `kovo-worker` images with SBOMs and provenance attestations, and **`publish-release`** creates the GitHub Release with the published manifest digests.

### Set up the approval environments

| Release                                                   | Waits in            |
| --------------------------------------------------------- | ------------------- |
| Prerelease, for example `v0.8.0-rc.1`                     | `release-candidate` |
| Final version, for example `v0.8.0`                       | `release`           |
| Final version promoted from a prerelease (`promote_from`) | `release`           |
| Prerelease status empty or unknown                        | `release`           |

Do this once for each of the two environments, before the first release that uses it, under **Settings → Environments**:

1. Create the environment with the exact name `release-candidate` or `release`. If a run names an environment that does not exist, GitHub creates it without any protection.
2. Turn on **Required reviewers** and add that environment's own reviewers. The two lists are independent.
3. Under **Deployment branches and tags**, choose **Selected branches and tags** and allow only `main`, the branch the release workflow is started from.
4. Only then add the environment secrets `RELEASE_APP_ID` and `RELEASE_APP_PRIVATE_KEY` of the release GitHub App. Both environments need the same two secrets with the same values. Do not store them as repository secrets, where any workflow could read them without approval.

Neither environment inherits reviewers, rules or secrets from the other. If a secret is missing, **`approve-and-tag`** fails before it creates the tag and names the environment to fix.

### Release from a branch, and rehearse

To ship fixes without everything else on `main`, push a `release/v*` branch (for example `release/v0.8`), wait for `Verify Kovo` to pass on its tip, and run the same workflow from `main` with `-f ref=release/v0.8`. Add `-f publish_latest=false` when a newer version is already out, so `:latest` does not move back. Before asking for approval, check the open review findings that affect that commit: `node scripts/check-post-merge-review.mts --fail-on-open --commit <sha>`.

[`.github/workflows/release-rehearsal.yml`](../.github/workflows/release-rehearsal.yml) runs the same checks every day on the newest `main` commit that is green on `Verify Kovo` and `Candidate Container Smoke`, on amd64 and arm64, and publishes nothing. To rehearse a specific commit: `gh workflow run release-rehearsal.yml -f ref=<sha>`. It cannot tell whether npm accepts the publish, because npm ties that trust to `release.yml`.
