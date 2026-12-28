// Linux sandbox runtime: reuse a working Docker engine, else install rootless Docker (official static binaries,
// pinned + SHA-256 verified) side by side under `~/.kovo/runtime/docker`. Never calls sudo: every one-time root fix
// (uidmap, nftables, the user bus, subuid range, userns sysctl, the rootlesskit and the scoped Chromium AppArmor userns
// profiles) is written to ONE script the human runs. `ensureRunning` restarts Kovo's engine on demand (e.g. after a reboot without linger).
// Every process / file / network effect goes through the injected `ctx`, so tests can fake them.
import { createHash } from 'node:crypto'
import { basename, dirname, join } from 'node:path'
import { extractTarGz } from '../extract-tgz.mjs'
import { appendSetupLog, setupLogFile } from '../setup-log.mjs'
import { mirrorRegistryLogins } from './docker-registry-logins.mjs'
import { dockerdDns } from './linux-dns.mjs'
import {
  exists, identity, linuxArch, linuxPaths, QUERY_TIMEOUT_MS, readOrNull, RESUME_COMMAND, run, runtimeDir,
  SERVICE_NAME, systemPath,
} from './linux-host.mjs'
import { kvmGroupChange, recordKvmGroupAsk } from './linux-kvm.mjs'
import {
  chromiumFix, dropOfferedScript, firewallFailure, firewallTool, hostFixes, needsHuman, rootlesskitStep, userBusFix,
  writeRootUninstall,
} from './linux-root-fixes.mjs'
import {
  CGROUP_INFO_ARGS, cgroupDriverArgs, engineCgroups, kvmGroupRoute, NO_USER_BUS, stopDockerd, USER_BUS_HINT, userBus,
  userBusAnswers, waitForUserManager,
} from './linux-session.mjs'

export { APPARMOR_PROFILE_NAME, linuxPaths, RESUME_COMMAND, SERVICE_NAME, shQuote } from './linux-host.mjs'
export { apparmorProfile } from './linux-root-fixes.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env?: Record<string, string | undefined>, timeoutMs?: number }} ExecOptions
 * @typedef {{
 *   readFile(path: string, enc: 'utf8'): Promise<string>,
 *   writeFile(path: string, data: string | Uint8Array, opts?: { mode?: number }): Promise<void>,
 *   mkdir(path: string, opts: { recursive: true, mode?: number }): Promise<unknown>,
 *   rm(path: string, opts: { recursive: true, force: true }): Promise<void>,
 *   access(path: string): Promise<void>,
 *   chmod(path: string, mode: number): Promise<void>,
 *   open(path: string, flags: string): Promise<{ close(): Promise<void> }>,
 * }} RuntimeFs
 * @typedef {{
 *   exec(cmd: string, args: string[], opts?: ExecOptions): Promise<ExecResult>,
 *   fetch(url: string): Promise<{ ok: boolean, status: number, arrayBuffer(): Promise<ArrayBuffer> }>,
 *   fs: RuntimeFs,
 *   homedir: string,
 *   env: Record<string, string | undefined>,
 *   sleep(ms: number): Promise<void>,
 *   log(line: string): void,
 *   interactive: boolean,
 * }} RuntimeCtx
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ kind: 'ready', engine: 'docker' | 'kovo-rootless-docker', dockerHost: string | null,
 *   composeArgv(args: string[]): string[], dockerArgv(args: string[]): string[] }} Ready
 * @typedef {{ kind: 'ready', engine: 'kovo-vm', dockerHost: string, composeArgv(args: string[]): string[],
 *   dockerArgv(args: string[]): string[] }} ClientReady Kovo's pinned clients driving another engine's socket
 * @typedef {Ready | { kind: 'missing', plan: string } | { kind: 'blocked', reason: string, remediation: Remediation[] }}
 *   DetectResult
 * @typedef {Ready
 *   | { kind: 'needs_human', reason: string, action: string, resumeCommand: string, later: Remediation[],
 *     script: { changes: { change: string, undo: string }[] } }
 *   | { kind: 'restart_required', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[] }} InstallResult `restart_required`: an update removed
 *   the running kernel's modules; only the user can restart, and setup then goes on from `resumeCommand`
 * @typedef {{ name: string, remove: string }} KeptPackage a system package Kovo's root script installed; uninstall keeps it.
 *   `remove` is the optional step, in plain words with the exact command
 * @typedef {{ kind: 'none', packages: KeptPackage[] } | { kind: 'needs_root', script: string, command: string, how: string,
 *   leftovers: string[], packages: KeptPackage[] }} RootFollowUp
 *   Root-owned leftovers Kovo cannot remove itself: `script` lives OUTSIDE `~/.kovo` so a purge keeps it. `how` says where
 *   to run `command` and which password it asks for.
 * @typedef {{ kind: 'none' } | { kind: 'added', user: string, remove: string }} KvmGroupChange `added`: an admin put `user` in
 *   the kvm group because Kovo asked; `remove` is the optional undo, like {@link KeptPackage}'s
 * @typedef {{ kind: 'cleaned', removed: string[], rootFollowUp: RootFollowUp, kvmGroup: KvmGroupChange }} CleanupResult
 */

export const DOCKER_VERSION = '29.10.2'
export const COMPOSE_VERSION = '5.8.1'
/** BuildKit client compose builds through; without it compose falls back to the classic builder. */
export const BUILDX_VERSION = '0.39.1'

const DOCKER_STATIC = 'https://download.docker.com/linux/static/stable'
const COMPOSE_RELEASES = 'https://github.com/docker/compose/releases/download'
const BUILDX_RELEASES = 'https://github.com/docker/buildx/releases/download'
/** docker/buildx release asset arch per `uname -m` family. */
const BUILDX_ARCH = Object.freeze({ x86_64: 'amd64', aarch64: 'arm64' })

/**
 * Pinned official artifacts per `uname -m`. Docker publishes no checksum files for the static tarballs (hashes taken
 * from the tarballs); buildx hashes come from the release's `checksums.txt`.
 */
export const PINS = Object.freeze({
  x86_64: Object.freeze({
    docker: `6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9`,
    extras: `6d5c1ca19b94d47a7fe07af0156fb1a228728880d2a45baaa013afa39bf2d200`,
    compose: `cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359`,
    buildx: `903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4`,
  }),
  aarch64: Object.freeze({
    docker: `99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f`,
    extras: `9cdadfde2a77c27308ed06d0b610e9ddaf8b21449cb38f99f674020de91fc932`,
    compose: `e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce`,
    buildx: `05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8`,
  }),
})
/** @typedef {{ x86_64: ArtifactPins, aarch64: ArtifactPins }} PinTable */
/** @typedef {{ docker: string, extras: string, compose: string, buildx: string }} ArtifactPins */
const ENGINE_START_POLLS = 60
const ENGINE_START_POLL_MS = 1_000
/** systemd waits for dockerd to exit; an engine that runs no container exits within seconds. */
const ENGINE_STOP_TIMEOUT_MS = 60_000
const USERNS_DENIED = 'fork/exec /proc/self/exe: permission denied'

function engineEnv(ctx, endpoint) {
  const env = { ...ctx.env }
  if (endpoint !== null) {
    env.DOCKER_HOST = endpoint
    delete env.DOCKER_CONTEXT
  }
  return env
}

/** Which docker CLI to drive: the system one unless it is a podman shim, else ours when installed. */
async function dockerClients(ctx) {
  const p = linuxPaths(ctx.homedir)
  const clients = []
  let podman = false
  const sys = await run(ctx, 'docker', ['--version'])
  if (sys.code === 0 && /podman/i.test(sys.stdout)) podman = true
  else if (sys.code === 0) clients.push('docker')
  if (await exists(ctx, p.docker)) clients.push(p.docker)
  if (!podman) podman = (await run(ctx, 'podman', ['--version'])).code === 0
  return { clients, podman }
}

/**
 * Kovo's pinned docker CLI, run with DOCKER_CONFIG = the runtime root so it finds the pinned compose and buildx plugins
 * in `cli-plugins/` (a user-owned client keeps the user's `~/.docker`). The one argv prefix for every command Kovo's
 * client runs (plain docker, buildx and compose alike). The user's registry logins are mirrored into that dir first, so
 * private base-image pulls see the user's `docker login`.
 * @param {ReturnType<typeof linuxPaths>} p @returns {string[]}
 */
const managedDocker = p => {
  mirrorRegistryLogins(p.userDockerConfig, p.root)
  return ['env', `DOCKER_CONFIG=${p.root}`, p.docker]
}

/**
 * Readiness with a known engine + compose, as the Ready ADT. `docker` is the client argv prefix; compose defaults to
 * its plugin.
 * @param {string[]} docker @param {string[]} [compose]
 */
function ready(engine, dockerHost, docker, compose = [...docker, 'compose']) {
  return { kind: 'ready', engine, dockerHost, dockerArgv: args => [...docker, ...args], composeArgv: args => [...compose, ...args] }
}

/**
 * The argv prefix of a docker client: Kovo's own through {@link managedDocker}, the system one as is.
 * @param {ReturnType<typeof linuxPaths>} p @param {string} client `docker` or Kovo's pinned CLI path
 */
const clientArgv = (p, client) => (client === p.docker ? managedDocker(p) : [client])
/**
 * Compose for a client when its own `compose` plugin is missing: Kovo's client finds Kovo's pinned plugin through
 * {@link managedDocker}; the system client runs Kovo's pinned compose binary.
 * @param {ReturnType<typeof linuxPaths>} p @param {string} client
 */
const pinnedCompose = (p, client) => (client === p.docker ? [...managedDocker(p), 'compose'] : [p.compose])

/** The caller-configured Docker CLI used by existing standalone stack installations. */
export const systemDocker = () => ready('docker', null, ['docker'])

const PODMAN_NOTE =
  'Podman is installed but Kovo cannot use it yet (it rejects Kovo\'s seccomp profile); Kovo installs rootless Docker side by side.'

/**
 * `docker buildx version` through Kovo's managed client (client-only: no engine needed). True only when the plugin
 * file is present AND runs, so a truncated or wrong-arch plugin counts as missing.
 * @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p
 */
async function buildxWorks(ctx, p) {
  const [cmd, ...base] = managedDocker(p)
  return (await run(ctx, cmd, [...base, 'buildx', 'version'])).code === 0
}

/**
 * @typedef {Ready
 *   | { kind: 'needs_compose' | 'needs_buildx', engine: Ready['engine'], endpoint: string | null, client: string }
 *   | { kind: 'stopped' }
 *   | { kind: 'absent', podman: boolean }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[] }} Probe
 */

/**
 * Find a working Docker engine: the CLI default (DOCKER_HOST / active context), `/var/run/docker.sock`, then
 * the rootless socket under the runtime dir. Ready needs a compose too (plugin, or Kovo's pinned binary).
 * @param {RuntimeCtx} ctx
 * @returns {Promise<Probe>}
 */
async function probe(ctx) {
  const p = linuxPaths(ctx.homedir)
  if ((await linuxArch(ctx)) === null) {
    return blocked('Kovo\'s rootless Docker supports x86_64 and aarch64 Linux only.', 'Install Docker Engine yourself, then re-run setup')
  }
  const { uid } = await identity(ctx)
  const recorded = await recordedEngineDir(ctx)
  const rootlessDirs = new Set([await runtimeDir(ctx, uid), ...(recorded === null ? [] : [recorded])])
  const { clients, podman } = await dockerClients(ctx)
  const endpoints = [null, 'unix:///var/run/docker.sock', ...[...rootlessDirs].map(dir => `unix://${join(dir, 'docker.sock')}`)]
  for (const client of clients) {
    const engine = client === 'docker' ? 'docker' : 'kovo-rootless-docker'
    const [cmd, ...base] = clientArgv(p, client)
    for (const endpoint of endpoints) {
      const env = engineEnv(ctx, endpoint)
      if ((await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], env)).code !== 0) continue
      ctx.log(`linux runtime: ${engine} engine answers via ${endpoint ?? 'CLI default endpoint'}`)
      const composeWorks = (await run(ctx, cmd, [...base, 'compose', 'version'], env)).code === 0
      if (!composeWorks && !(await exists(ctx, p.compose))) return { kind: 'needs_compose', engine, endpoint, client }
      // Kovo's own client must also build: lab boot runs `docker buildx` through it (`lab-build.mjs`).
      if (client === p.docker && !(await buildxWorks(ctx, p))) return { kind: 'needs_buildx', engine, endpoint, client }
      return composeWorks
        ? ready(engine, endpoint, clientArgv(p, client))
        : ready(engine, endpoint, clientArgv(p, client), pinnedCompose(p, client))
    }
  }
  if ((await readOrNull(ctx, p.manifest)) !== null) return { kind: 'stopped' }
  return { kind: 'absent', podman }
}

/**
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export async function detect(ctx) {
  return describe(ctx, await probe(ctx))
}

/** @param {RuntimeCtx} ctx @param {Probe} found @returns {Promise<DetectResult>} */
async function describe(ctx, found) {
  switch (found.kind) {
    case 'ready':
    case 'blocked':
      return found
    case 'needs_compose':
    case 'needs_buildx':
    case 'stopped':
    case 'absent': {
      // Report every one-time root step up front, before any download or engine start.
      const engineRuns = found.kind === 'needs_compose' || found.kind === 'needs_buildx'
      const fixes = engineRuns ? await chromiumFix(ctx) : await hostFixes(ctx, await identity(ctx))
      if (fixes.kind === 'blocked') return fixes
      const plan = missingPlan(found)
      if (fixes.steps.length === 0) return { kind: 'missing', plan }
      return { kind: 'missing', plan: `${plan} One-time root step first (one script, one password): ${fixes.reasons.join('; ')}.` }
    }
    default:
      return assertNever(found)
  }
}

/** @param {Extract<Probe, { kind: 'needs_compose' | 'needs_buildx' | 'stopped' | 'absent' }>} found */
function missingPlan(found) {
  switch (found.kind) {
    case 'needs_compose':
      return `Docker works but has no compose; Kovo will install docker compose v${COMPOSE_VERSION}.`
    case 'needs_buildx':
      return `Kovo's docker buildx plugin is missing or does not run; Kovo will reinstall docker buildx v${BUILDX_VERSION}.`
    case 'stopped':
      return 'Kovo\'s rootless Docker is installed but not running; Kovo will start it.'
    case 'absent': {
      const plan = `Kovo will install rootless Docker ${DOCKER_VERSION} into ~/.kovo/runtime/docker (no sudo needed).`
      return found.podman ? `${PODMAN_NOTE} ${plan}` : plan
    }
    default:
      return assertNever(found)
  }
}

/**
 * Make the selected engine answer without installing anything: a stopped Kovo rootless dockerd (e.g. after a reboot
 * on a host that denies lingering) is started on demand, idempotently (a live Kovo dockerd from the pidfile is only
 * waited for). Every stack command resolves its runtime through this, so any `kovo` command brings the engine back. A
 * running Kovo engine that cannot start containers for lack of the user bus is started again without that bus.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult | InstallResult>}
 */
export async function ensureRunning(ctx) {
  const found = await probe(ctx)
  if (found.kind === 'ready') {
    if (!(await lacksUserBus(ctx, found)) || !(await stopIdleEngine(ctx, found))) return found
  } else if (found.kind !== 'stopped') return describe(ctx, found)
  const p = linuxPaths(ctx.homedir)
  const ident = await identity(ctx)
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  const alive = pid !== undefined && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))
  const recorded = alive ? await recordedEngineDir(ctx) : null
  const current = await runtimeDir(ctx, ident.uid)
  /** @type {{ mode: string, xdg: string }} */
  let started = { mode: 'background', xdg: current }
  if (!alive || recorded !== current) {
    try {
      if (alive) {
        // The runtime dir moved under a live dockerd (linger, or a later login): its socket is not where Kovo looks.
        ctx.log(`linux runtime: dockerd pid ${pid} serves ${recorded ?? 'an unrecorded dir'}, not ${current}; restarting it`)
        await stopDockerd(ctx, /** @type {string} */ (pid), () => isOurPid(ctx, /** @type {string} */ (pid)))
      }
      started = await restartEngine(ctx, ident)
    } catch (error) {
      return {
        kind: 'blocked',
        reason: `Kovo's rootless Docker is installed but could not be started: ${error?.message ?? error}`,
        remediation: [{ title: 'Re-run setup to repair the sandbox', command: RESUME_COMMAND }],
      }
    }
  }
  const endpoint = `unix://${join(started.xdg, 'docker.sock')}`
  const how = alive && recorded === current ? `found dockerd pid ${pid}` : `started dockerd (${started.mode})`
  ctx.log(`linux runtime: ensureRunning ${how}; waiting for ${endpoint}`)
  if (!(await waitForEngine(ctx, endpoint))) return engineDidNotStart(ctx, ident, started.mode)
  if (!(await buildxWorks(ctx, p)))
    return describe(ctx, { kind: 'needs_buildx', engine: 'kovo-rootless-docker', endpoint, client: p.docker })
  return ready('kovo-rootless-docker', endpoint, managedDocker(p))
}

/**
 * Does this answering engine need the user bus to start containers, and is the bus still missing after Kovo tried to
 * start it? Such an engine answers `docker info`, but every container start fails.
 * @param {RuntimeCtx} ctx @param {Ready} engine
 */
async function lacksUserBus(ctx, engine) {
  const xdg = await runtimeDir(ctx, (await identity(ctx)).uid)
  if (await userBusAnswers(ctx, xdg)) return false
  const [cmd, ...args] = engine.dockerArgv([...CGROUP_INFO_ARGS])
  const socket = /^unix:\/\/(\/.+)$/.exec(engine.dockerHost ?? '')?.[1]
  const dirs = socket === undefined ? [xdg] : [xdg, dirname(socket)]
  const cgroups = await engineCgroups(ctx, await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost)), dirs)
  return cgroups.kind === 'no_user_bus' && (await userBus(ctx, xdg)).kind !== 'running'
}

/**
 * Stop Kovo's own engine so it can start with other settings. Never one Kovo did not install, nor one with containers.
 * @param {RuntimeCtx} ctx @param {Ready} engine @returns {Promise<boolean>} stopped
 */
async function stopIdleEngine(ctx, engine) {
  const own = await engineProcess(ctx)
  if (own.kind !== 'user_service' && own.kind !== 'background') return false
  const [cmd, ...args] = engine.dockerArgv(['ps', '-q'])
  const containers = await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost))
  if (containers.code !== 0 || containers.stdout.trim() !== '') return false
  if (own.kind === 'background') {
    await stopDockerd(ctx, own.pid, () => isOurPid(ctx, own.pid))
    return true
  }
  const stop = await ctx.exec('systemctl', ['--user', 'stop', SERVICE_NAME], { env: ctx.env, timeoutMs: ENGINE_STOP_TIMEOUT_MS })
  return stop.code === 0
}

/** The background dockerd's recorded runtime dir. @returns {Promise<string | null>} */
async function recordedEngineDir(ctx) {
  const dir = (await readOrNull(ctx, linuxPaths(ctx.homedir).engineDir))?.trim()
  return dir ? dir : null
}

/** Start the installed engine again: the existing user unit when present, else a background dockerd. */
async function restartEngine(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const launch = await dockerdLaunch(ctx, ident)
  if (await exists(ctx, p.unit)) {
    // Rewrite the unit so an engine installed by an older Kovo picks up the current launch (e.g. the sandbox DNS).
    await ctx.fs.writeFile(p.unit, systemdUnit(p, launch.args, launch.env))
    await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
    const start = await run(ctx, 'systemctl', ['--user', 'start', SERVICE_NAME])
    if (start.code === 0) return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
    ctx.log(`linux runtime: systemctl --user start failed (${start.stderr.trim()}); using a background dockerd`)
  }
  return spawnBackground(ctx, ident, launch)
}

/** @param {never} value */
function assertNever(value) {
  throw new Error(`unhandled runtime probe: ${JSON.stringify(value)}`)
}

function blocked(reason, title) {
  return { kind: 'blocked', reason, remediation: [{ title, command: RESUME_COMMAND }] }
}

async function download(ctx, url, sha256) {
  const res = await ctx.fetch(url)
  if (!res.ok) throw new Error(`download failed: ${url} -> HTTP ${res.status}`)
  const bytes = new Uint8Array(await res.arrayBuffer())
  const got = createHash('sha256').update(bytes).digest('hex')
  if (got !== sha256) throw new Error(`SHA-256 mismatch for ${url}: expected ${sha256}, got ${got}`)
  return bytes
}

/** Unpack a downloaded tarball (system tar, else the built-in reader on a Linux without tar); throws on failure. */
async function unpack(ctx, file, dest, opts) {
  const host = { env: ctx.env, exec: (cmd, args, o) => ctx.exec(cmd, args, { ...o, env: ctx.env }) }
  const res = await extractTarGz(host, file, dest, { ...opts, timeoutMs: 120_000 })
  if (res.kind === 'failed') throw new Error(`unpacking ${basename(file)} failed: ${res.reason}`)
}

/**
 * Kovo's pinned Docker clients (docker CLI, compose, buildx) driving `dockerHost` (the Kovo VM's forwarded socket).
 * @param {string} home @param {'kovo-vm'} engine @param {string} dockerHost @returns {ClientReady}
 */
export function kovoClientsReady(home, engine, dockerHost) {
  const docker = managedDocker(linuxPaths(home))
  const composeArgv = args => [...docker, 'compose', ...args]
  return { kind: 'ready', engine, dockerHost, dockerArgv: args => [...docker, ...args], composeArgv }
}

/**
 * Kovo's pinned clients are installed AND its buildx plugin runs (`docker buildx version` through the managed client),
 * so a broken plugin sends setup back to {@link installClients}.
 * @param {RuntimeCtx} ctx
 */
export async function clientsInstalled(ctx) {
  const p = linuxPaths(ctx.homedir)
  for (const path of [p.docker, p.compose, p.buildx]) if (!(await exists(ctx, path))) return false
  return buildxWorks(ctx, p)
}

/**
 * Install only Kovo's pinned docker CLI (no engine), compose and buildx under `~/.kovo/runtime/docker` (idempotent).
 * Writes no install manifest: native detection keeps treating the rootless engine as absent.
 * @param {RuntimeCtx} ctx @param {PinTable} pinTable
 */
export async function installClients(ctx, pinTable = PINS) {
  if (await clientsInstalled(ctx)) return
  const arch = await linuxArch(ctx)
  if (arch === null) throw new Error('Kovo\'s Docker client supports x86_64 and aarch64 Linux only.')
  const pins = { arch, ...pinTable[arch] }
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await ctx.fs.mkdir(p.downloads, { recursive: true })
  const name = `docker-${DOCKER_VERSION}.tgz`
  const file = join(p.downloads, name)
  await ctx.fs.writeFile(file, await download(ctx, `${DOCKER_STATIC}/${arch}/${name}`, pins.docker))
  await unpack(ctx, file, p.bin, { stripComponents: 1, only: ['docker/docker'] })
  await installBinaries(ctx, pins, { engine: false })
  await installBuildx(ctx, pins)
  ctx.log(`linux runtime: installed the docker ${DOCKER_VERSION} client, compose and buildx`)
}

/** Download + verify every pinned artifact, then unpack binaries into `bin/` and compose into `cli-plugins/`. */
async function installBinaries(ctx, pins, { engine }) {
  const p = linuxPaths(ctx.homedir)
  const arch = pins.arch
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await ctx.fs.mkdir(p.pluginDir, { recursive: true })
  await ctx.fs.mkdir(p.downloads, { recursive: true })
  if (engine) {
    const tarballs = [
      [`docker-${DOCKER_VERSION}.tgz`, pins.docker],
      [`docker-rootless-extras-${DOCKER_VERSION}.tgz`, pins.extras],
    ]
    for (const [name, sha] of tarballs) {
      const bytes = await download(ctx, `${DOCKER_STATIC}/${arch}/${name}`, sha)
      const file = join(p.downloads, name)
      await ctx.fs.writeFile(file, bytes)
      await unpack(ctx, file, p.bin, { stripComponents: 1 })
      ctx.log(`linux runtime: installed ${name}`)
    }
  }
  const bytes = await download(ctx, `${COMPOSE_RELEASES}/v${COMPOSE_VERSION}/docker-compose-linux-${arch}`, pins.compose)
  await ctx.fs.writeFile(p.compose, bytes, { mode: 0o755 })
  await ctx.fs.chmod(p.compose, 0o755)
  ctx.log(`linux runtime: installed docker compose v${COMPOSE_VERSION}`)
  if (engine) await installBuildx(ctx, pins)
  await ctx.fs.rm(p.downloads, { recursive: true, force: true })
}

/** The pinned buildx CLI plugin beside Kovo's compose (Kovo's own client only; see {@link managedDocker}). */
async function installBuildx(ctx, pins) {
  const p = linuxPaths(ctx.homedir)
  const name = `buildx-v${BUILDX_VERSION}.linux-${BUILDX_ARCH[pins.arch]}`
  const bytes = await download(ctx, `${BUILDX_RELEASES}/v${BUILDX_VERSION}/${name}`, pins.buildx)
  await ctx.fs.mkdir(p.pluginDir, { recursive: true })
  await ctx.fs.writeFile(p.buildx, bytes, { mode: 0o755 })
  await ctx.fs.chmod(p.buildx, 0o755)
  ctx.log(`linux runtime: installed docker buildx v${BUILDX_VERSION}`)
}

function systemdQuote(arg) {
  return `"${arg.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('%', '%%')}"`
}

/** systemd --user unit for Kovo's rootless dockerd (mirrors Docker's dockerd-rootless-setuptool.sh unit). */
export function systemdUnit(paths, dockerdArgs, env) {
  const exec = [paths.dockerdRootless, ...dockerdArgs].map(systemdQuote).join(' ')
  return [
    '[Unit]',
    'Description=Kovo rootless Docker engine',
    '',
    '[Service]',
    `Environment=${systemdQuote(`PATH=${paths.bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`)}`,
    ...Object.entries(env).map(([k, v]) => `Environment=${systemdQuote(`${k}=${v}`)}`),
    `ExecStart=${exec}`,
    'ExecReload=/bin/kill -s HUP $MAINPID',
    'TimeoutSec=0',
    'RestartSec=2',
    'Restart=always',
    'StartLimitBurst=3',
    'StartLimitInterval=60s',
    'LimitNOFILE=infinity',
    'LimitNPROC=infinity',
    'LimitCORE=infinity',
    'TasksMax=infinity',
    'Delegate=yes',
    'Type=notify',
    'NotifyAccess=all',
    'KillMode=mixed',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n')
}

/** Say once in `~/.kovo/logs/setup.log` why Kovo's engine is no systemd user service (setup re-runs repeat the refusal). */
async function logLingerDenied(ctx, reason) {
  const line = `step=runtime linger=denied engine=background reason=${JSON.stringify(reason)}`
  ctx.log(`linux runtime: ${line}`)
  const home = join(ctx.homedir, '.kovo')
  if ((await readOrNull(ctx, setupLogFile(home)))?.includes(`${line}\n`)) return
  const written = appendSetupLog(home, line)
  if (written.kind === 'failed') ctx.log(`linux runtime: could not write setup.log: ${written.reason}`)
}

/**
 * How Kovo's own rootless engine runs right now, without starting it (`kovo doctor`).
 * @param {Pick<RuntimeCtx, 'exec' | 'fs' | 'homedir' | 'env'>} ctx
 * @returns {Promise<{ kind: 'not_installed' } | { kind: 'background', pid: string } | { kind: 'user_service' }
 *   | { kind: 'not_running' }>}
 */
export async function engineProcess(ctx) {
  const p = linuxPaths(ctx.homedir)
  if (!(await exists(ctx, p.manifest))) return { kind: 'not_installed' }
  // The pidfile first: a unit file may exist although `systemctl --user start` failed and a background dockerd runs.
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))) return { kind: 'background', pid }
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  return active.code === 0 ? { kind: 'user_service' } : { kind: 'not_running' }
}

/**
 * Lingering first, whether or not this session reaches a user manager: it gives a `su` / `sudo -u` / cron session the
 * user slice + `/run/user/<uid>` that rootless dockerd's systemd cgroup driver needs, and keeps dockerd past logout.
 * @returns {Promise<boolean>} lingering
 */
async function ensureLinger(ctx, ident) {
  const linger = await run(ctx, 'loginctl', ['show-user', ident.user, '--property=Linger', '--value'])
  if (linger.code === 0 && linger.stdout.trim() === 'yes') return true
  const enable = await run(ctx, 'loginctl', ['enable-linger', ident.user])
  if (enable.code !== 0) {
    await logLingerDenied(ctx, enable.stderr.trim() || `loginctl exited ${enable.code}`)
    return false
  }
  // Uninstall disables lingering again only when Kovo turned it on.
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.lingerMarker, `${ident.user}\n`)
  if (!(await waitForUserManager(ctx, ident.uid))) ctx.log('linux runtime: lingering enabled, but no user manager appeared yet')
  return true
}

/** systemd --user only when the user lingers (else dockerd would die at logout) AND this session reaches it. */
async function useSystemd(ctx, ident) {
  if (!(await ensureLinger(ctx, ident))) return false
  return (await run(ctx, 'systemctl', ['--user', 'show-environment'])).code === 0
}

/** dockerd args (either way it is started) + dockerd-rootless.sh env (the sandbox resolver, {@link dockerdDns}). */
async function dockerdLaunch(ctx, ident) {
  const dns = await dockerdDns(ctx)
  const args = ['--data-root', linuxPaths(ctx.homedir).dataRoot, ...dns.args]
  if ((await firewallTool(ctx)) !== 'iptables') args.push('--firewall-backend=nftables')
  args.push(...(await cgroupDriverArgs(ctx, ident.uid, await runtimeDir(ctx, ident.uid))))
  return { args, env: dns.env }
}

/** @returns {Promise<{ mode: 'systemd' | 'background', xdg: string }>} */
async function startEngine(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  // Lingering first: it can bring up the user manager the cgroup driver depends on.
  const systemd = await useSystemd(ctx, ident)
  const launch = await dockerdLaunch(ctx, ident)
  if (systemd) {
    await ctx.fs.mkdir(join(ctx.homedir, '.config', 'systemd', 'user'), { recursive: true })
    await ctx.fs.writeFile(p.unit, systemdUnit(p, launch.args, launch.env))
    await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
    const start = await run(ctx, 'systemctl', ['--user', 'enable', '--now', SERVICE_NAME])
    if (start.code === 0) return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
    ctx.log(`linux runtime: systemctl --user start failed (${start.stderr.trim()}); using a background dockerd`)
    await ctx.fs.rm(p.unit, { recursive: true, force: true })
  }
  return spawnBackground(ctx, ident, launch)
}

/**
 * Detached rootless dockerd with a pidfile (hosts without a lingering systemd user manager). Its runtime dir is
 * recorded beside the pidfile: `/run/user/<uid>` may appear later (linger, a login), and the socket stays where it was.
 * @returns {Promise<{ mode: 'background', xdg: string }>}
 */
async function spawnBackground(ctx, ident, launch) {
  const p = linuxPaths(ctx.homedir)
  const xdg = await runtimeDir(ctx, ident.uid)
  await ctx.fs.mkdir(join(ctx.homedir, '.kovo', 'logs'), { recursive: true })
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.mkdir(xdg, { recursive: true, mode: 0o700 })
  const path = `${p.bin}:${systemPath(ctx)}`
  const env = { ...ctx.env, ...launch.env, XDG_RUNTIME_DIR: xdg, PATH: path, KOVO_DOCKERD_LOG: p.dockerdLog }
  const spawn = await ctx.exec(
    'sh',
    ['-c', 'nohup setsid "$0" "$@" >>"$KOVO_DOCKERD_LOG" 2>&1 </dev/null & echo $!', p.dockerdRootless, ...launch.args],
    { env, timeoutMs: QUERY_TIMEOUT_MS },
  )
  const pid = spawn.stdout.trim()
  if (spawn.code !== 0 || !/^\d+$/.test(pid)) throw new Error(`could not start dockerd: ${spawn.stderr.trim()}`)
  await ctx.fs.writeFile(p.engineDir, `${xdg}\n`)
  await ctx.fs.writeFile(p.pidfile, `${pid}\n`)
  return { mode: 'background', xdg }
}

async function waitForEngine(ctx, endpoint) {
  const [cmd, ...base] = managedDocker(linuxPaths(ctx.homedir))
  const env = engineEnv(ctx, endpoint)
  for (let i = 0; i < ENGINE_START_POLLS; i++) {
    if ((await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], env)).code === 0) return true
    await ctx.sleep(ENGINE_START_POLL_MS)
  }
  return false
}

async function engineLogTail(ctx, mode) {
  const p = linuxPaths(ctx.homedir)
  if (mode === 'systemd') {
    const res = await run(ctx, 'journalctl', ['--user', '-u', SERVICE_NAME, '-n', '40', '--no-pager'])
    return res.stdout
  }
  return ((await readOrNull(ctx, p.dockerdLog)) ?? '').split('\n').slice(-40).join('\n')
}

/**
 * Make a Docker engine usable: reuse a working one, else install + start Kovo's rootless Docker.
 * @param {RuntimeCtx} ctx
 * @param {PinTable} pinTable
 * @returns {Promise<InstallResult>}
 */
async function installWith(ctx, pinTable) {
  const result = await prepareEngine(ctx, pinTable)
  if (result.kind === 'ready') await dropOfferedScript(ctx)
  return result
}

/** @param {RuntimeCtx} ctx @param {PinTable} pinTable @returns {Promise<InstallResult>} */
async function prepareEngine(ctx, pinTable) {
  const found = await probe(ctx)
  if (found.kind === 'blocked') return found
  if (found.kind === 'ready' || found.kind === 'needs_compose' || found.kind === 'needs_buildx') {
    const noBus = found.kind === 'ready' && (await lacksUserBus(ctx, found))
    const chromium = await chromiumFix(ctx)
    const bus = noBus ? await userBusFix(ctx, (await identity(ctx)).uid) : { reasons: [], steps: [] }
    const steps = [...chromium.steps, ...bus.steps]
    if (steps.length > 0) return needsHuman(ctx, [...chromium.reasons, ...bus.reasons], steps)
    if (found.kind === 'ready') {
      if (!noBus) return found
      // Kovo knows no package for the bus: its own engine starts again without container limits.
      if (!(await stopIdleEngine(ctx, found))) return blocked(NO_USER_BUS, USER_BUS_HINT)
    }
  }
  const p = linuxPaths(ctx.homedir)
  const arch = /** @type {'x86_64' | 'aarch64'} */ (await linuxArch(ctx))
  const pins = { arch, ...pinTable[arch] }
  if (found.kind === 'needs_compose' || found.kind === 'needs_buildx') {
    // A working engine without compose: add only Kovo's pinned compose binary. Kovo's own client also needs a buildx
    // that runs (an engine installed before Kovo pinned buildx, or a broken plugin): reinstall only the plugin.
    if (found.kind === 'needs_compose') await installBinaries(ctx, pins, { engine: false })
    const buildx = found.client === p.docker ? await repairBuildx(ctx, p, pins) : null
    if (buildx !== null) return buildx
    return found.kind === 'needs_compose'
      ? ready(found.engine, found.endpoint, clientArgv(p, found.client), pinnedCompose(p, found.client))
      : ready(found.engine, found.endpoint, clientArgv(p, found.client))
  }
  const ident = await identity(ctx)
  const fixes = await hostFixes(ctx, ident)
  if (fixes.kind === 'blocked') return fixes
  if (fixes.steps.length > 0) return needsHuman(ctx, fixes.reasons, fixes.steps)

  if (found.kind === 'absent') {
    await installBinaries(ctx, pins, { engine: true })
    await ctx.fs.writeFile(p.manifest, `${JSON.stringify({ docker: DOCKER_VERSION, compose: COMPOSE_VERSION, buildx: BUILDX_VERSION, arch })}\n`)
  }
  const { mode, xdg } = await startEngine(ctx, ident)
  const endpoint = `unix://${join(xdg, 'docker.sock')}`
  ctx.log(`linux runtime: dockerd started (${mode}); waiting for ${endpoint}`)
  if (!(await waitForEngine(ctx, endpoint))) return engineDidNotStart(ctx, ident, mode)
  return (await repairBuildx(ctx, p, pins)) ?? ready('kovo-rootless-docker', endpoint, managedDocker(p))
}

/**
 * Reinstall Kovo's pinned buildx plugin when `docker buildx version` fails through Kovo's client (an engine installed
 * before Kovo pinned buildx, or a broken plugin). @returns {Promise<Extract<InstallResult, { kind: 'blocked' }> | null>}
 *   null when buildx runs
 * @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p @param {ArtifactPins & { arch: string }} pins
 */
async function repairBuildx(ctx, p, pins) {
  if (await buildxWorks(ctx, p)) return null
  await installBuildx(ctx, pins)
  if (await buildxWorks(ctx, p)) return null
  return {
    kind: 'blocked',
    reason: `Kovo reinstalled its docker buildx v${BUILDX_VERSION} plugin (${p.buildx}) but \`docker buildx version\` still fails.`,
    remediation: [{ title: 'Re-run setup to repair the sandbox', command: RESUME_COMMAND }],
  }
}

/** @returns {Promise<Extract<InstallResult, { kind: 'needs_human' | 'restart_required' | 'blocked' }>>} */
async function engineDidNotStart(ctx, ident, mode) {
  const p = linuxPaths(ctx.homedir)
  const tail = await engineLogTail(ctx, mode)
  ctx.log(`linux runtime: dockerd did not come up:\n${tail}`)
  if (tail.includes(USERNS_DENIED)) {
    const chromium = await chromiumFix(ctx)
    const reasons = ['AppArmor blocks unprivileged user namespaces', ...chromium.reasons]
    return needsHuman(ctx, reasons, [rootlesskitStep(p.rootlesskit), ...chromium.steps])
  }
  const firewall = await firewallFailure(ctx, tail)
  if (firewall.kind === 'fixes') return needsHuman(ctx, firewall.reasons, firewall.steps)
  if (firewall.kind === 'blocked' || firewall.kind === 'restart_required') return firewall
  const kvm = await kvmGroupRoute(ctx, ident.user)
  await recordKvmGroupAsk(ctx, ident.user)
  return {
    kind: 'blocked',
    reason: `Kovo's rootless Docker did not start (${mode}). Last log lines:\n${tail.trim()}`,
    remediation: [
      ...(kvm.kind === 'kvm_group' ? [{ title: kvm.title, command: kvm.command }] : []),
      { title: 'Inspect ~/.kovo/logs, fix the engine error, then re-run setup', command: RESUME_COMMAND },
    ],
  }
}

/** Is `pid` our dockerd-rootless (its cmdline names Kovo's runtime dir)? Guards against a recycled pid. */
async function isOurPid(ctx, pid) {
  const cmdline = await readOrNull(ctx, `/proc/${pid}/cmdline`)
  return cmdline !== null && cmdline.includes(linuxPaths(ctx.homedir).root)
}

/**
 * Stop Kovo's dockerd and remove only what Kovo installed. Lingering is turned off again when Kovo turned it on.
 * With `purge`, root-owned leftovers (AppArmor profiles, sysctl drop-ins) go into `~/.kovo-uninstall-root.sh` for the
 * human, and packages Kovo's script installed and the kvm group change are named as optional; Kovo never runs sudo itself.
 * @param {RuntimeCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<CleanupResult>}
 */
export async function cleanup(ctx, { purge }) {
  const p = linuxPaths(ctx.homedir)
  const removed = []
  const lingerUser = (await readOrNull(ctx, p.lingerMarker))?.trim()
  if (await exists(ctx, p.unit)) {
    await run(ctx, 'systemctl', ['--user', 'disable', '--now', SERVICE_NAME])
    await ctx.fs.rm(p.unit, { recursive: true, force: true })
    await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
    removed.push(p.unit)
  }
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid)) {
    if (await isOurPid(ctx, pid)) await run(ctx, 'kill', ['-TERM', pid])
    await ctx.fs.rm(p.pidfile, { recursive: true, force: true })
    await ctx.fs.rm(p.engineDir, { recursive: true, force: true })
    removed.push(p.pidfile)
  }
  // Image layers are owned by subordinate uids: delete them from inside the user namespace first.
  if ((await exists(ctx, p.dataRoot)) && (await exists(ctx, p.rootlesskit))) {
    const rm = await run(ctx, p.rootlesskit, ['rm', '-rf', p.dataRoot])
    if (rm.code !== 0) ctx.log(`linux runtime: rootlesskit rm of ${p.dataRoot} failed: ${rm.stderr.trim()}`)
  }
  if (await exists(ctx, p.root)) {
    await ctx.fs.rm(p.root, { recursive: true, force: true })
    removed.push(p.root)
  }
  if (lingerUser) {
    const off = await run(ctx, 'loginctl', ['disable-linger', lingerUser])
    if (off.code === 0) removed.push(`linger for ${lingerUser}`)
    else ctx.log(`linux runtime: loginctl disable-linger failed: ${off.stderr.trim()}`)
    await ctx.fs.rm(p.lingerMarker, { recursive: true, force: true })
  }
  const rootFollowUp = purge ? await writeRootUninstall(ctx) : { kind: 'none', packages: [] }
  const kvmGroup = purge ? await kvmGroupChange(ctx) : { kind: /** @type {const} */ ('none') }
  // Without purge a later purge still has to name what the admin changed.
  for (const path of [p.enableScript, ...(purge ? [p.rootLedger, p.kvmGroupAsked] : [])]) {
    if (!(await exists(ctx, path))) continue
    await ctx.fs.rm(path, { recursive: true, force: true })
    removed.push(path)
  }
  ctx.log(`linux runtime: cleanup removed ${removed.length} path(s)`)
  return { kind: 'cleaned', removed, rootFollowUp, kvmGroup }
}

/**
 * The runtime bound to a pin table (tests inject digests of their fake artifacts; production uses `PINS`).
 * @param {PinTable} pinTable
 */
export function createLinuxRuntime(pinTable) {
  return { detect, ensureRunning, install: (/** @type {RuntimeCtx} */ ctx) => installWith(ctx, pinTable), cleanup }
}

/** @param {RuntimeCtx} ctx */
export const install = ctx => installWith(ctx, PINS)
