# Developing Kovo

This guide covers setting up a workstation to build, run, and test Kovo from source. To run released images instead, see
[Running Kovo with Docker Compose](DOCKER.md).

## Prerequisites

| Requirement           | Version / check                                                      | Needed for                                 |
| --------------------- | -------------------------------------------------------------------- | ------------------------------------------ |
| Node.js               | `>= 24.13.1` (`node --version`; see `engines` in `package.json`)     | Everything                                 |
| Docker Engine         | `>= 26.0` (`docker version --format '{{.Server.Version}}'`)          | Worker sandbox, smoke tests, Compose stack |
| Playwright Chromium   | `1.65.1` (pinned in `package.json`), incl. `chromium-headless-shell` | Browser sign-in capture, UI tests          |
| KVM + QEMU (optional) | `/dev/kvm` readable and writable, `qemu-system-x86_64` on `PATH`     | Clean-room release VM smoke only           |

### Supply-chain safety configuration (recommended)

Kovo's maintainers install dependencies with lifecycle scripts disabled and a minimum release age, which blocks most
malicious-package attacks that depend on a freshly published version or an install hook. To use the same setup:

`~/.npmrc`:

```ini
ignore-scripts=true
min-release-age=7
```

`~/.config/uv/uv.toml` (only if you work on Python tooling):

```toml
exclude-newer = "7 days"
```

The bootstrap steps below work with `ignore-scripts=true`: the worker image already installs its dependencies with
`--ignore-scripts`, and browsers and the worker image are installed by explicit commands. If you use a sandboxing wrapper for package managers (for example
`sandbox-dev npm ci`), run the install commands through it. Nothing else in Kovo depends on that wrapper.

### Docker

- Install Docker Engine **26.0 or newer**. The default scratch storage uses named-volume `volume-subpath` mounts, which
  older daemons do not support (see [Scratch storage](DOCKER.md#scratch-storage-kovo_scratch-vs-kovo_host_scratch_dir)).
- Your shell must reach the daemon without `sudo`. Add yourself to the `docker` group, then log out and back in (or use
  `newgrp docker` in the current shell):

  ```sh
  sudo usermod -aG docker "$USER"
  newgrp docker -c 'docker info --format "{{.ServerVersion}}"'
  ```

- **Ubuntu 23.10+ / 24.04:** the host sets `kernel.apparmor_restrict_unprivileged_userns=1` by default. That blocks
  Chromium's user-namespace sandbox, and browser sign-in fails with `No usable sandbox!`. Check it with
  `sysctl kernel.apparmor_restrict_unprivileged_userns`. To fix it, use the scoped AppArmor profile or the sysctl
  described in [Chromium sandbox](DOCKER.md#chromium-sandbox-dockerchromium-seccompjson). Don't use
  `KOVO_INSECURE_NO_SANDBOX=1` as a workaround.

### Playwright

`playwright-core` and `@playwright/test` are pinned to `1.65.1`. Install the matching browser after `npm ci`, so the
browser revision matches the pinned library:

```sh
npx playwright install chromium               # Chromium + chromium-headless-shell
npx playwright install --only-shell chromium  # headless-only machines (CI, servers)
sudo npx playwright install-deps chromium     # Linux: system libraries, if the launch fails on missing .so files
```

Browsers go to `~/.cache/ms-playwright` unless you set `PLAYWRIGHT_BROWSERS_PATH`.

### KVM (optional)

`scripts/release-smoke-vm.sh` boots a disposable Ubuntu VM to smoke-test published images in a clean room. It needs
hardware virtualization, `/dev/kvm` with read and write access (`sudo usermod -aG kvm "$USER"`, then log in again),
`qemu-system-x86_64`, `qemu-img`, a systemd user session (the VMs run in `kovo-vm-isolated.slice`), and a seed-ISO
builder (`cloud-localds`, `xorriso`, `genisoimage`, or `mkisofs`). To list missing pieces with install hints, run:

```sh
bash scripts/release-smoke-vm.sh --check-prereqs
```

You don't need KVM for day-to-day development.

## Bootstrap

From a fresh clone:

```sh
git clone https://github.com/kovo-sh/kovo.git
cd kovo
npm ci
npm run worker:install
npm run worker:build
npx playwright install chromium
npm run build
```

Then start the server with `npm start` and open the one-time `http://127.0.0.1:8000/?bootstrap=...` URL it prints.

### Building the worker image

Every agent worker runs in the `kovo-worker` image. Running `npm run worker:build` calls `scripts/worker-source-hash.sh`,
which:

1. Computes a deterministic hash of `worker/`: the git tree hash of `worker/` at `HEAD`, or a content hash of the
   files when the checkout isn't a git repository. Uncommitted edits don't change the hash, but `docker build` still
   copies them into the image.
2. Builds the image with `KOVO_WORKER_SOURCE_HASH` and `KOVO_WORKER_SDK_VERSION` build args and tags it
   `kovo-worker:v4` and `kovo-worker:local`.

Rebuild after you edit anything under `worker/`. A stale image runs old worker code. To print the hash without
building, run `bash scripts/worker-source-hash.sh --print-hash`.

### File permissions: host `umask` and container UID 10001

Worker containers run as UID/GID `10001:10001` with `--read-only --network none --cap-drop ALL`. The host shares files
with them through bind mounts and volume subpaths, so UID 10001 must be able to read whatever the host writes.

- Kovo's own writers for shared files set file modes explicitly instead of relying on the umask. This keeps them
  working under a restrictive host `umask 077`. You don't need to loosen your umask.
- If you point `KOVO_HOST_SCRATCH_DIR` at a host directory, UID `10001` must be able to write to it
  (`sudo chown 10001:10001 <dir>` or a shared group with matching mode bits).
- If you write files into a shared directory by hand or from your own scripts, make them readable by UID 10001.
  Otherwise the worker fails with `EACCES`.

### Verify the setup

Run these checks once after bootstrap and again after you change Node, Docker, or Playwright:

```sh
node scripts/preflight-node-capabilities.ts   # umask/UID 10001 shared-plane, scratch spill, headless Chromium, worker image
bash scripts/docker-smoke.sh                  # worker image: UID 10001 + --network none bridge handshake (<5s)
npm run check                                 # TypeScript typecheck
bash scripts/sim-gate.sh                      # fast zero-LLM gate
```

`preflight-node-capabilities.ts` exits `0` when every check passes. Add `--json` for machine-readable output, or
`--no-docker` / `--no-browser` to skip checks for something you haven't installed yet. Each failure prints a code. The
next section explains each one.

Before you open a pull request, run `bash scripts/worker-gate.sh --preflight` (static, AST, size, and contract checks
plus a selection of tests, no Vite build) and `npm run fmt:check`.

## Troubleshooting

| Symptom                                                                            | Cause and fix                                                                                                                                                      |
| ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `EBADENGINE` warnings, or syntax errors when running `.ts` scripts                 | Node is older than `24.13.1`. Upgrade Node. Kovo runs TypeScript directly through Node's type stripping.                                                           |
| `npm ci` cannot resolve a just-published version                                   | `min-release-age` is blocking it. Wait for the version to age in, or pin the previous release. Don't turn the setting off globally.                                |
| `Docker daemon is not reachable` / `permission denied ... docker.sock`             | Your shell isn't in the `docker` group yet. Run `sudo usermod -aG docker "$USER"`, log in again, or wrap the command: `newgrp docker -c '<cmd>'`.                  |
| `WORKER_IMAGE_MISSING` or `No such image: kovo-worker:v4`                          | Run `npm run worker:build`. Set `KOVO_WORKER_IMAGE` if you use a different tag.                                                                                    |
| Worker behaves like old code after editing `worker/`                               | The image is stale. Run `npm run worker:build` again.                                                                                                              |
| `SHARED_MOUNT_UNREADABLE`, `SCRATCH_SPILL_EACCES`, or `EACCES` inside a worker     | UID 10001 can't read a host-written file. Find the files you created by hand, or the custom `KOVO_HOST_SCRATCH_DIR`, and fix their modes or ownership (see above). |
| `PLAYWRIGHT_MISSING` / `Executable doesn't exist at .../chromium_headless_shell-*` | The browser doesn't match the pinned Playwright version. Run `npx playwright install chromium` again.                                                              |
| `PLAYWRIGHT_LAUNCH_FAILED` / `error while loading shared libraries`                | System libraries are missing. Run `sudo npx playwright install-deps chromium`.                                                                                     |
| `No usable sandbox!` during browser sign-in                                        | The Ubuntu AppArmor userns restriction is on. Apply a fix from [Chromium sandbox](DOCKER.md#chromium-sandbox-dockerchromium-seccompjson).                          |
| Worker start fails with a mount error mentioning `volume-subpath`                  | Docker Engine is older than 26.0. Upgrade, or switch to `KOVO_HOST_SCRATCH_DIR` ([details](DOCKER.md#scratch-storage-kovo_scratch-vs-kovo_host_scratch_dir)).      |
| `release-smoke-vm.sh` reports `/dev/kvm` missing or not read/write                 | Enable VT-x/AMD-V in firmware, load `kvm_intel`/`kvm_amd`, and add yourself to the `kvm` group.                                                                    |
