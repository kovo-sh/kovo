// Docker Compose lifecycle for the README topology (kovo + docker-socket-proxy with EXEC=0).
//
// Layout of the Kovo home (`~/.kovo`, `KOVO_HOME`, or `--dir`):
//   docker-compose.yml            bundled copy of the repo's compose file (CLI-managed)
//   docker/chromium-seccomp.json  bundled Chromium userns seccomp profile (CLI-managed)
//   compose.kovo-cli.yml          generated image pins for this CLI version (CLI-managed)
//   compose.kovo-local-lab.yml    local-lab consent overlay, written once by `kovo lab boot` (CLI-managed)
//   compose.override.yml          optional user customizations (never touched; auto-included)
//   .env                          optional user settings/secrets (never touched)
//   kovo-cli.json                 non-secret CLI state (tag, port, bind, managed file hashes)
//   session.json                  owner-only (0600) session for `kovo scan` / `kovo runs`
import { createHash } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { isIP } from 'node:net'
import { userInfo } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { resolveDockerSocket } from './docker-socket.mjs'
import { runtimeFor, systemDocker } from './runtime/index.mjs'
import { kvmGroupRoute } from './runtime/linux-session.mjs'
import { VM_ENGINE } from './runtime/linux-vm-runtime.mjs'
import { selectedLinuxEngine, setupStatePath } from './setup-state.mjs'
import { httpRequest } from './http.mjs'
import { remoteDashboardSteps } from './setup-ready.mjs'
import { isRemoteSession } from './openrouter-auth.mjs'
import { redactText } from './fix-prompt.mjs'
import { CliError, STATE_FILE, isNonTerminalRunStatus, parseIntOption, readState, stackConnection } from './util.mjs'
import { CLI_VERSION, DEFAULT_IMAGE_TAG, IMAGE_TAG_RE, compareVersions, imagesForTag } from './version.mjs'
import {
  DEGRADED_DOCKER_HINT, checkHealth, degradedDockerRemediation, describeHealth, listWorkspace, mintPairingLink, normalizeServerUrl,
  resolveConnection, resolveHome, writeSession, TOKEN_RE,
} from './rpc.mjs'

const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
export const BUNDLED_COMPOSE = join(ASSETS_DIR, 'docker-compose.yml')
export const BUNDLED_SECCOMP = join(ASSETS_DIR, 'chromium-seccomp.json')

export const COMPOSE_FILE = 'docker-compose.yml'
export const SECCOMP_FILE = join('docker', 'chromium-seccomp.json')
export const PIN_FILE = 'compose.kovo-cli.yml'
export const USER_OVERRIDE_FILE = 'compose.override.yml'
export const LOCAL_LAB_FILE = 'compose.kovo-local-lab.yml'
export { STATE_FILE, readState }
export const DEFAULT_PORT = 8000
export const DEFAULT_BIND = '127.0.0.1'
export const DEFAULT_PROJECT = 'kovo'
export const SERVICES = Object.freeze(['kovo', 'docker-proxy'])

const sha256 = buf => createHash('sha256').update(buf).digest('hex')

export function stackPaths(home) {
  return {
    home,
    compose: join(home, COMPOSE_FILE),
    seccomp: join(home, SECCOMP_FILE),
    pin: join(home, PIN_FILE),
    localLab: join(home, LOCAL_LAB_FILE),
    userOverride: join(home, USER_OVERRIDE_FILE),
    state: join(home, STATE_FILE),
    env: join(home, '.env'),
  }
}

function writeAtomic(file, content, mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, content, { mode })
  try {
    renameSync(tmp, file)
    chmodSync(file, mode)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

function writeState(home, patch) {
  const next = { ...readState(home), ...patch, cliVersion: CLI_VERSION, updatedAt: new Date().toISOString() }
  writeAtomic(stackPaths(home).state, `${JSON.stringify(next, null, 2)}\n`, 0o600)
  return next
}

/** Minimal `.env` reader (KEY=VALUE, optional quotes, `#` comments) — read-only, never rewritten. */
export function readDotEnv(file) {
  const out = {}
  let raw
  try {
    raw = readFileSync(file, 'utf8')
  } catch {
    return out
  }
  for (const line of raw.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line)
    if (!m) continue
    let value = m[2]
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1)
    else value = value.replace(/\s+#.*$/, '')
    out[m[1]] = value
  }
  return out
}

/**
 * Materialize the bundled compose + seccomp files into `home`. CLI-managed files are kept in sync
 * with the bundled version (so a CLI upgrade upgrades the topology); a file the user edited by hand
 * is backed up to `<file>.bak-<timestamp>` before being replaced. `.env`, `compose.override.yml`,
 * session/state files, and Docker volumes are never touched.
 */
export function materializeStack(home, { now = Date.now } = {}) {
  const paths = stackPaths(home)
  mkdirSync(home, { recursive: true, mode: 0o700 })
  const state = readState(home)
  const managed = state.managedFiles ?? {}
  const result = { created: [], updated: [], unchanged: [], backups: [] }
  const nextManaged = {}
  for (const [rel, src, dest] of [[COMPOSE_FILE, BUNDLED_COMPOSE, paths.compose], [SECCOMP_FILE, BUNDLED_SECCOMP, paths.seccomp]]) {
    const bundled = readFileSync(src)
    const bundledHash = sha256(bundled)
    nextManaged[rel] = bundledHash
    if (!existsSync(dest)) {
      mkdirSync(dirname(dest), { recursive: true, mode: 0o755 })
      writeAtomic(dest, bundled)
      result.created.push(rel)
      continue
    }
    const currentHash = sha256(readFileSync(dest))
    if (currentHash === bundledHash) {
      result.unchanged.push(rel)
      continue
    }
    if (managed[rel] !== currentHash) {
      const backup = `${dest}.bak-${new Date(now()).toISOString().replace(/[:.]/g, '-')}`
      copyFileSync(dest, backup)
      result.backups.push(backup)
    }
    writeAtomic(dest, bundled)
    result.updated.push(rel)
  }
  writeState(home, { managedFiles: nextManaged })
  return result
}

/** Generated compose overlay pinning the server image and the worker image the server spawns. */
export function renderPinFile({ kovoImage, workerImage }) {
  return [
    '# Generated by @kovo-sh/cli — pins the Kovo images for this CLI version. Regenerated by `kovo up`;',
    '# put your own customizations in compose.override.yml instead (it is auto-included).',
    'services:',
    '  kovo:',
    `    image: ${JSON.stringify(kovoImage)}`,
    '    environment:',
    `      KOVO_WORKER_IMAGE: ${JSON.stringify(workerImage)}`,
    '',
  ].join('\n')
}

/**
 * Consent overlay for local-lab targets: sets the server's documented `KOVO_ALLOW_LOCAL_LAB=1` opt-in on the `kovo`
 * service only (docker-proxy and the server's LabRunner refusal are untouched). Written when the user chooses an app
 * that needs a lab; the user's own compose.override.yml is never edited.
 */
export function renderLocalLabFile() {
  return [
    '# Generated by @kovo-sh/cli when you chose an app that runs in a local lab (`kovo lab boot`).',
    '# It allows the Kovo server to test lab origins such as http://<lab>-web:3000. Delete it and run `kovo up` to revoke.',
    'services:',
    '  kovo:',
    '    environment:',
    '      KOVO_ALLOW_LOCAL_LAB: "1"',
    '',
  ].join('\n')
}

/** @returns {{ kind: 'enabled', file: string } | { kind: 'not_enabled' }} whether the consent overlay is in place */
export function localLabConsent(home) {
  const file = stackPaths(home).localLab
  return existsSync(file) && readFileSync(file, 'utf8') === renderLocalLabFile() ? { kind: 'enabled', file } : { kind: 'not_enabled' }
}

/**
 * Write the consent overlay and recreate the `kovo` service through the normal `kovo up` path (same tag, port and
 * bind), waiting for /health. Callers invoke it only when the running server lacks the opt-in, so it runs once.
 * @returns {Promise<{ kind: 'enabled' } | { kind: 'failed', reason: string }>}
 */
export async function enableLocalLab(ctx, home) {
  writeAtomic(stackPaths(home).localLab, renderLocalLabFile())
  try {
    await startStack(ctx, { json: true, dir: home, tag: resolveStackConfig(ctx, home).tag })
    return { kind: 'enabled' }
  } catch (error) {
    const hint = error instanceof CliError && error.hint ? ` ${error.hint}` : ''
    const message = String(error?.message ?? error).replace(/\.$/, '')
    return { kind: 'failed', reason: redactText(`Kovo could not restart with local labs enabled: ${message}.${hint}`) }
  }
}

/**
 * The bind lands verbatim in the compose short-syntax port mapping `"${KOVO_BIND_HOST}:${KOVO_PORT}:8000"`, whose
 * host_ip Compose only accepts as an IP literal. Normalize `localhost` (also healing a saved `kovo-cli.json` bind)
 * and refuse anything else here, before any state write, pin file or image pull.
 */
function normalizeBindHost(raw) {
  const bind = String(raw).trim()
  if (bind.toLowerCase() === 'localhost') return DEFAULT_BIND
  if (isIP(bind) === 0) throw new CliError(`--bind must be an IP address such as 127.0.0.1 (got "${bind}").`)
  return bind
}

/** Resolve stack settings: flag > process env > `<home>/.env` > saved state > default. */
export function resolveStackConfig(ctx, home, flags = {}, { forUp = false } = {}) {
  const dotenv = readDotEnv(stackPaths(home).env)
  const state = readState(home)
  const pick = (...vals) => vals.find(v => v !== undefined && v !== null && String(v).trim() !== '')
  const portRaw = pick(flags.port, ctx.env.KOVO_PORT, dotenv.KOVO_PORT, state.port, DEFAULT_PORT)
  const port = parseIntOption('port', String(portRaw), { min: 1, max: 65535 })
  const bind = normalizeBindHost(pick(flags.bind, ctx.env.KOVO_BIND_HOST, ctx.env.KOVO_BIND, dotenv.KOVO_BIND_HOST, state.bind, DEFAULT_BIND))
  // `kovo up` always pins the images released with this CLI unless --tag is explicit.
  const tag = String(forUp ? pick(flags.tag, DEFAULT_IMAGE_TAG) : pick(flags.tag, state.tag, DEFAULT_IMAGE_TAG))
  if (!IMAGE_TAG_RE.test(tag)) throw new CliError(`--tag must be a Docker image tag such as ${DEFAULT_IMAGE_TAG} (got "${tag}").`)
  const images = imagesForTag(tag)
  const kovoImage = pick(ctx.env.KOVO_IMAGE, images.kovoImage)
  const workerImage = pick(ctx.env.KOVO_WORKER_IMAGE, images.workerImage)
  const project = String(pick(ctx.env.KOVO_COMPOSE_PROJECT, state.project, DEFAULT_PROJECT))
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(project)) throw new CliError('KOVO_COMPOSE_PROJECT must be a lowercase compose project name.')
  // Kovo only answers on loopback origins (or KOVO_PUBLIC_ORIGIN): `origin` is the Host/Origin we present.
  return { home, port, bind, tag, kovoImage, workerImage, project, ...stackConnection({ bind, port }) }
}

/**
 * Environment passed to `docker compose` (exact variable names used by docker-compose.yml). `dockerSock` is the
 * resolved host engine socket docker-proxy mounts (`resolveDockerSocket`; rootless-aware).
 */
export function composeEnv(ctx, config, dockerSock) {
  return {
    ...ctx.env,
    KOVO_VERSION: config.tag,
    KOVO_IMAGE: config.kovoImage,
    KOVO_WORKER_IMAGE: config.workerImage,
    KOVO_PORT: String(config.port),
    KOVO_BIND_HOST: config.bind,
    KOVO_DOCKER_SOCK: dockerSock.path,
  }
}

// Share one runtime and one socket resolution across a stack operation.
const runtimes = new WeakMap()
const dockerSockByConfig = new WeakMap()

/**
 * Why a stack command could not get Kovo's managed engine running (`ensureRunning` returned non-ready).
 * @param {{kind: 'missing', plan: string} | {kind: 'restart_required'} | {kind: 'blocked' | 'needs_human', reason: string}} result
 */
export function managedEngineError(result) {
  const reason = result.kind === 'restart_required'
    ? 'Windows needs a restart to finish preparing the sandbox.'
    : redactText((result.kind === 'missing' ? result.plan : result.reason) ?? 'Kovo could not start its sandbox engine.')
  return new CliError(reason, { hint: 'Run `kovo setup --json` to finish preparing the sandbox.' })
}

/** Kovo VM dashboard forwards established per stack config (QEMU drops them when the VM restarts). */
const vmPublished = new WeakMap()

/**
 * The engine a stack command drives. On the Kovo VM the dashboard port is also forwarded from host 127.0.0.1 into
 * the guest (idempotent), so `http://127.0.0.1:<port>` works after every VM (re)start, as with a native engine.
 */
async function stackRuntime(ctx, config) {
  const runtime = await engineRuntime(ctx, config)
  if (runtime.engine !== VM_ENGINE) return runtime
  let published = vmPublished.get(config)
  if (!published) {
    published = runtime.publish({ hostPort: config.port, guestPort: config.port }).then(result => {
      if (result.kind === 'ok') return runtime
      throw new CliError(`Kovo could not publish its dashboard port from the Kovo VM: ${redactText(result.reason)}`, {
        hint: 'Free the port (or pass --port), then run `kovo setup --json` again.',
      })
    })
    vmPublished.set(config, published)
  }
  return published
}

async function engineRuntime(ctx, config) {
  if (ctx.stackRuntime) return ctx.stackRuntime
  if (ctx.platform !== 'win32' && !existsSync(setupStatePath(config.home))) return systemDocker()
  let pending = runtimes.get(ctx)
  if (!pending) {
    // ensureRunning restarts Kovo's own stopped engine (e.g. after a reboot) so every stack command self-heals.
    pending = runtimeFor(ctx, false).ensureRunning().then(result => {
      if (result.kind === 'ready') return result
      throw managedEngineError(result)
    })
    runtimes.set(ctx, pending)
  }
  return pending
}

/** @param {import('./runtime/index.mjs').ReadyRuntime} runtime */
function runtimeEnv(runtime, env) {
  if (runtime.engine === 'wsl-kovo') {
    const names = [
      'KOVO_VERSION', 'KOVO_IMAGE', 'KOVO_WORKER_IMAGE', 'KOVO_PORT', 'KOVO_BIND_HOST', 'KOVO_DOCKER_SOCK',
      'KOVO_PUBLIC_ORIGIN', 'KOVO_TELEMETRY', 'KOVO_WORKER_SCRATCH_VOLUME', 'DO_NOT_TRACK',
    ].filter(name => env[name] !== undefined)
    const windowsOnly = new Set([...names, 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'])
    const forwarded = (env.WSLENV ?? '').split(':').filter(entry => entry && !windowsOnly.has(entry.split('/')[0]))
    return { ...env, WSLENV: [...forwarded, ...names].join(':') }
  }
  if (!('dockerHost' in runtime) || runtime.dockerHost === null) return env
  const selected = { ...env, DOCKER_HOST: runtime.dockerHost }
  delete selected.DOCKER_CONTEXT
  // QEMU's host forward reaches the guest on its slirp NIC, never its loopback; only the forward binds the host (on
  // 127.0.0.1), and slirp accepts no other inbound traffic.
  if (runtime.engine === VM_ENGINE && selected.KOVO_BIND_HOST !== undefined) selected.KOVO_BIND_HOST = '0.0.0.0'
  return selected
}

export async function runStackDocker(ctx, config, args, options = {}) {
  const runtime = await stackRuntime(ctx, config)
  const [command, ...argv] = runtime.dockerArgv(args)
  return ctx.runner(command, argv, { ...options, env: runtimeEnv(runtime, options.env ?? ctx.env) })
}

/** The docker-proxy socket for `config` (memoized per config object). */
export function stackDockerSocket(ctx, config) {
  let resolved = dockerSockByConfig.get(config)
  if (!resolved) {
    resolved = stackRuntime(ctx, config).then(runtime => {
      if (runtime.engine === 'wsl-kovo') return { path: '/var/run/docker.sock', source: 'kovo WSL distro' }
      if (runtime.engine === VM_ENGINE) return { path: '/var/run/docker.sock', source: 'Kovo VM' }
      const runner = (_command, args, options) => runStackDocker(ctx, config, args, options)
      return resolveDockerSocket({ ...ctx, runner, env: runtimeEnv(runtime, ctx.env) }, readDotEnv(stackPaths(config.home).env))
    })
    dockerSockByConfig.set(config, resolved)
  }
  return resolved
}

export function composeArgs(config) {
  return ['compose', ...composeProjectArgs(config)]
}

function composeProjectArgs(config) {
  const paths = stackPaths(config.home)
  const args = ['--project-name', config.project, '--project-directory', config.home, '-f', paths.compose]
  if (existsSync(paths.pin)) args.push('-f', paths.pin)
  if (existsSync(paths.localLab)) args.push('-f', paths.localLab)
  if (existsSync(paths.userOverride)) args.push('-f', paths.userOverride)
  return args
}

export async function runCompose(ctx, config, args, options = {}) {
  const runtime = await stackRuntime(ctx, config)
  const [command, ...argv] = runtime.composeArgv(args)
  return ctx.runner(command, argv, { cwd: config.home, ...options, env: runtimeEnv(runtime, options.env ?? ctx.env) })
}

export async function compose(ctx, config, args, options = {}) {
  const env = composeEnv(ctx, config, await stackDockerSocket(ctx, config))
  return runCompose(ctx, config, [...composeProjectArgs(config), ...args], { ...options, env })
}

function requireStack(config) {
  const paths = stackPaths(config.home)
  if (!existsSync(paths.compose)) {
    throw new CliError(`No Kovo stack found in ${config.home}.`, { hint: 'Run `kovo up` first (or pass --dir).' })
  }
}

function dockerFailure(what, res) {
  const detail = String(res.stderr || res.stdout || '').trim().split('\n').slice(-3).join(' | ').slice(0, 400)
  return new CliError(`${what} failed (exit ${res.code})${detail ? `: ${detail}` : ''}.`, { hint: 'Run `kovo doctor` to diagnose Docker.' })
}

/** `compose up` failures; the no-user-session one gets a plain message ({@link noUserSessionError}). */
async function composeUpFailure(res) {
  const text = `${res.stderr ?? ''}\n${res.stdout ?? ''}`
  if (!/\/sys\/fs\/cgroup\/user\.slice\/user-\d+\.slice/.test(text)) return dockerFailure('`docker compose up -d`', res)
  const user = userInfo().username
  return noUserSessionError(user, await kvmGroupRoute({ fs: fsp }, user))
}

/**
 * A `su` / `sudo -u` / cron login has no systemd user session: rootless dockerd's systemd cgroup driver finds no user
 * slice, so no container starts. The kvm-group route to the Kovo VM comes first when /dev/kvm exists but is denied.
 * @param {string} user
 * @param {Awaited<ReturnType<typeof kvmGroupRoute>>} kvm
 */
export function noUserSessionError(user, kvm) {
  const native = `log in as ${user} directly (SSH or the desktop session), then run \`kovo setup --json\``
  const hint = kvm.kind === 'kvm_group' ? `${kvm.title}: \`${kvm.command}\`. Or ${native}.` : `${native[0].toUpperCase()}${native.slice(1)}.`
  return new CliError(
    'Docker could not start Kovo\'s containers: this login has no systemd user session (it was opened with `su`, '
      + '`sudo -u` or cron), so the engine cannot create container cgroups.',
    { hint },
  )
}

// Worker scratch mounts use `volume-subpath` (Docker Engine 26.0 / API 1.45). Older engines reject the
// mount option at worker create time or silently ignore the subpath.
export const MIN_DOCKER_API_VERSION = '1.45'
export const APPARMOR_USERNS_SYSCTL = '/proc/sys/kernel/apparmor_restrict_unprivileged_userns'
// Scoped AppArmor profile documented in docs/DOCKER.md (fix 1): restriction stays on, Chromium gets `userns`.
export const APPARMOR_USERNS_PROFILE = '/etc/apparmor.d/kovo-chromium-userns'
const DOCKER_API_HINT = `Upgrade to Docker Engine 26.0+ (API ${MIN_DOCKER_API_VERSION}+, https://docs.docker.com/engine/install/): `
  + 'Kovo worker scratch mounts use volume-subpath, which older engines (e.g. Debian 12 docker.io 20.10) reject or ignore.'
const APPARMOR_USERNS_HINT = 'Run `kovo setup --json`: it writes ~/.kovo/run/enable-sandbox.sh with the scoped '
  + `${APPARMOR_USERNS_PROFILE} AppArmor profile (the restriction stays on for everything else); run that script once as root.`

/** Classify `docker version --format json` output against the Engine 26+ (API >= 1.45) requirement. */
export function evaluateDockerApiVersion(res) {
  let server
  try {
    server = JSON.parse(String(res.stdout ?? '')).Server
  } catch {
    server = undefined
  }
  const apiVersion = server?.ApiVersion
  if (typeof apiVersion !== 'string' || !/^\d+\.\d+$/.test(apiVersion)) {
    const why = String(res.stderr ?? '').trim().split('\n').at(-1) || `docker version exited ${res.code} without Server.ApiVersion`
    return { ok: false, detail: why.slice(0, 200), hint: 'Start the Docker daemon and make sure `docker version` reports a server.' }
  }
  const ok = compareVersions(apiVersion, MIN_DOCKER_API_VERSION) >= 0
  const detail = `Engine ${server.Version ?? 'unknown'} (API ${apiVersion}, need >= ${MIN_DOCKER_API_VERSION})`
  return { ok, detail, hint: DOCKER_API_HINT }
}

export async function checkDockerApiVersion(ctx, config) {
  const args = ['version', '--format', 'json']
  const result = config ? await runStackDocker(ctx, config, args) : await ctx.runner('docker', args, {})
  return evaluateDockerApiVersion(result)
}

/**
 * Ubuntu 23.10+/24.04 AppArmor userns gate: denies Chromium's sandbox userns even with the bundled seccomp
 * profile, so browser persona sign-in later fails with "No usable sandbox!". `ctx.readTextFile` is injectable.
 */
export function checkAppArmorUserns(ctx) {
  if (ctx.platform !== 'linux') return { ok: true, detail: `not applicable on ${ctx.platform}`, hint: APPARMOR_USERNS_HINT }
  let raw
  try {
    raw = ctx.readTextFile(APPARMOR_USERNS_SYSCTL)
  } catch (error) {
    if (error?.code === 'ENOENT') return { ok: true, detail: 'kernel has no AppArmor userns restriction', hint: APPARMOR_USERNS_HINT }
    return { ok: false, detail: `cannot read ${APPARMOR_USERNS_SYSCTL}: ${error?.message ?? error}`, hint: APPARMOR_USERNS_HINT }
  }
  const value = String(raw).trim()
  const detail = `kernel.apparmor_restrict_unprivileged_userns=${value}`
  if (value === '0') return { ok: true, detail, hint: APPARMOR_USERNS_HINT }
  if (value === '1') {
    try {
      ctx.readTextFile(APPARMOR_USERNS_PROFILE)
      return { ok: true, detail: `${detail} with scoped ${APPARMOR_USERNS_PROFILE} profile`, hint: APPARMOR_USERNS_HINT }
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        return { ok: false, detail: `cannot read ${APPARMOR_USERNS_PROFILE}: ${error?.message ?? error}`, hint: APPARMOR_USERNS_HINT }
      }
    }
  }
  return { ok: false, detail: `${detail} blocks the Chromium sandbox (browser persona sign-in fails)`, hint: APPARMOR_USERNS_HINT }
}

/**
 * The AppArmor userns gate where Chromium actually runs: the Kovo VM has its own kernel, so the host sysctl does not
 * apply there. @param {string} home Kovo home (its setup state records the selected Linux engine)
 */
export function checkSandboxUserns(ctx, home) {
  if (ctx.platform === 'linux' && selectedLinuxEngine(home) === 'vm')
    return { ok: true, detail: 'not applicable: Chromium runs inside the Kovo VM, on its own kernel', hint: APPARMOR_USERNS_HINT }
  return checkAppArmorUserns(ctx)
}

/** Fail-closed `kovo up` / `kovo upgrade` preflight shared with `kovo doctor`'s rows. */
async function assertDockerPreflights(ctx, config) {
  for (const result of [await checkDockerApiVersion(ctx, config), checkSandboxUserns(ctx, config.home)]) {
    if (!result.ok) throw new CliError(`Docker preflight failed: ${result.detail}.`, { hint: result.hint })
  }
}

/** Pull the pinned server and worker images on the selected engine. */
export async function pullStackImages(ctx, config, { pull = false, json = false } = {}) {
  const pulled = []
  for (const image of [config.kovoImage, config.workerImage]) {
    if (!pull && (await runStackDocker(ctx, config, ['image', 'inspect', '--format', '{{.Id}}', image])).code === 0) continue
    if (!json) ctx.err(`[kovo] Pulling ${image} ...`)
    const res = await runStackDocker(ctx, config, ['pull', image], { stdio: json ? 'pipe' : 'inherit' })
    if (res.code !== 0) throw dockerFailure(`docker pull ${image}`, res)
    pulled.push(image)
  }
  return pulled
}

/** Read the owner session token from the running `kovo` container (`/data/local-session`). */
export async function readContainerSessionToken(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/local-session'])
  const token = String(res.stdout ?? '').trim()
  if (res.code !== 0 || !TOKEN_RE.test(token)) {
    throw new CliError('Could not read the Kovo session from the running container.', {
      hint: 'Is the stack running? Check `kovo status` / `kovo logs`.',
    })
  }
  return token
}

/** Read the per-start bootstrap secret (fallback when pairing links cannot be minted). */
async function readContainerBootstrap(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/bootstrap'])
  const secret = String(res.stdout ?? '').trim()
  return res.code === 0 && TOKEN_RE.test(secret) ? secret : null
}

/**
 * Poll /health until `ok` or the timeout. Connection errors and non-degraded failures (still starting) are retried;
 * a definite `degraded` body (the server is up but docker-proxy cannot reach the engine) returns at once.
 */
export async function waitForHealth(ctx, conn, timeoutSec) {
  const deadline = ctx.now() + timeoutSec * 1000
  let last
  for (;;) {
    last = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
    if (last.ok || last.degraded) return last
    if (ctx.now() >= deadline) return last
    await ctx.sleep(ctx.pollMs ?? 1_000)
  }
}

/** Mint a one-click pairing link (and persist the CLI session) for the local stack. */
export async function loginLocal(ctx, config, { save = true, token, bootstrapFallback = true } = {}) {
  const sessionToken = token ?? await readContainerSessionToken(ctx, config)
  const conn = { url: config.url, origin: config.origin, token: sessionToken }
  let pairing
  try {
    pairing = await mintPairingLink(ctx, conn)
  } catch (error) {
    const secret = bootstrapFallback ? await readContainerBootstrap(ctx, config) : null
    if (!secret) throw error
    pairing = { url: `${config.origin}/?bootstrap=${secret}`, expiresAt: null, ttlSeconds: null, kind: 'bootstrap' }
  }
  const sessionFile = save ? writeSession(config.home, { url: config.url, origin: config.origin, token: sessionToken }) : null
  return { pairing, sessionFile }
}

export async function startStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err

  const version = await runCompose(ctx, config, ['version', '--short'], { cwd: ctx.cwd })
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)
  await assertDockerPreflights(ctx, config)

  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })

  const pulled = await pullStackImages(ctx, config, flags)
  const dockerSock = await stackDockerSocket(ctx, config)
  log(`[kovo] Starting stack in ${home} (${config.kovoImage}; docker-proxy socket ${dockerSock.path} via ${dockerSock.source}) ...`)
  const up = await compose(ctx, config, ['up', '-d', '--no-build', '--remove-orphans'])
  if (up.code !== 0) throw await composeUpFailure(up)

  const summary = { dir: home, url: config.origin, tag: config.tag, kovoImage: config.kovoImage, workerImage: config.workerImage, pulled, files }
  if (flags.wait === false) return { config, summary: { ...summary, healthy: null } }
  log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
  const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec)
  if (health.degraded) {
    const { command } = degradedDockerRemediation(flags.dir)
    throw new CliError(`Kovo started but its Docker engine is unavailable (${describeHealth(health)}).`, {
      hint: `${DEGRADED_DOCKER_HINT} docker-proxy mounts ${dockerSock.path} (resolved from ${dockerSock.source}). Then run: ${command}`,
    })
  }
  if (!health.ok) {
    throw new CliError(`Kovo did not become healthy within ${timeoutSec}s (last: ${describeHealth(health)}).`, {
      hint: 'Inspect `kovo logs --service kovo` and `kovo doctor`.',
    })
  }
  return { config, summary: { ...summary, healthy: true } }
}

export async function cmdUp(ctx, flags) {
  const { config, summary } = await startStack(ctx, flags)
  let pairing = null
  if (summary.healthy) {
    try {
      pairing = (await loginLocal(ctx, config)).pairing
    } catch (error) {
      if (!flags.json) ctx.err(`[kovo] Could not mint a pairing link: ${error.message}`)
    }
  }
  emitUp(ctx, flags, { ...summary, pairingUrl: pairing?.url ?? null, pairingExpiresAt: pairing?.expiresAt ?? null })
  return 0
}

function emitUp(ctx, flags, summary) {
  if (flags.json) {
    ctx.out(JSON.stringify(summary, null, 2))
    return
  }
  ctx.out('')
  ctx.out(`  Kovo ${summary.tag} is ${summary.healthy === null ? 'starting' : 'running'}`)
  ctx.out(`  URL        : ${summary.url}`)
  if (summary.pairingUrl) {
    ctx.out(`  Sign in    : ${summary.pairingUrl}`)
    ctx.out('               (one-time link, expires in 5 minutes — run `kovo login` for a new one)')
  } else if (summary.healthy === null) {
    ctx.out('  Sign in    : run `kovo login` once the stack is healthy')
  }
  ctx.out(`  Stack dir  : ${summary.dir}`)
  ctx.out('')
}

export async function cmdDown(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const args = ['down', '--remove-orphans']
  if (flags.volumes === true) args.push('--volumes')
  const res = await compose(ctx, config, args, { stdio: flags.json ? 'pipe' : 'inherit' })
  if (res.code !== 0) throw dockerFailure('`docker compose down`', res)
  ctx.err(flags.volumes === true
    ? '[kovo] Stack stopped and volumes removed (all scan data deleted).'
    : '[kovo] Stack stopped. Data volumes kept (pass --volumes to delete them).')
  return 0
}

/** Parse `docker compose ps --format json` (JSON array or JSON-lines, depending on compose version). */
export function parseComposePs(text) {
  const trimmed = String(text ?? '').trim()
  if (!trimmed) return []
  let rows
  if (trimmed.startsWith('[')) {
    rows = JSON.parse(trimmed)
  } else {
    rows = trimmed.split('\n').filter(Boolean).map(line => JSON.parse(line))
  }
  return rows.map(r => ({
    service: r.Service, name: r.Name, state: r.State, health: r.Health ?? '', status: r.Status ?? '', id: r.ID ?? '',
    exitCode: Number.isInteger(r.ExitCode) ? r.ExitCode : null,
  }))
}

export async function cmdStatus(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  let services = []
  let composeError = null
  if (existsSync(stackPaths(home).compose)) {
    const ps = await compose(ctx, config, ['ps', '--all', '--format', 'json'])
    if (ps.code === 0) {
      try {
        services = parseComposePs(ps.stdout)
      } catch {
        composeError = 'unparseable `docker compose ps` output'
      }
    } else {
      composeError = String(ps.stderr || '').trim().split('\n').at(-1) || `exit ${ps.code}`
    }
  } else {
    composeError = `no stack in ${home} (run \`kovo up\`)`
  }
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }
  const health = await checkHealth(ctx, conn)
  const result = { dir: home, url: conn.origin, tag: config.tag, services, composeError, health }
  if (flags.json) {
    ctx.out(JSON.stringify(result, null, 2))
  } else {
    ctx.out(`Stack dir : ${home}`)
    ctx.out(`Images    : ${config.kovoImage}, ${config.workerImage}`)
    if (composeError) ctx.out(`Compose   : ${composeError}`)
    for (const s of services) ctx.out(`  ${s.service.padEnd(13)} ${s.state}${s.health ? ` (${s.health})` : ''}  ${s.status}`)
    ctx.out(`Health    : ${conn.origin}/health -> ${describeHealth(health)}`)
    await maybePrintUpdateHint(ctx, flags, config.tag)
  }
  return health.ok ? 0 : 1
}

export async function cmdLogs(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  if (flags.service !== undefined && !SERVICES.includes(flags.service)) {
    throw new CliError(`--service must be one of: ${SERVICES.join(', ')}.`)
  }
  const tail = parseIntOption('tail', flags.tail, { min: 0, max: 1_000_000 })
  const args = ['logs']
  if (flags.follow) args.push('--follow')
  if (tail !== undefined) args.push('--tail', String(tail))
  if (flags.service) args.push(flags.service)
  const res = await compose(ctx, config, args, { stdio: 'inherit' })
  return res.code === 0 ? 0 : 1
}

export async function cmdLogin(ctx, flags) {
  if (!flags.json) return loginStack(ctx, flags)
  // `--json`: one `kovo.agent/v1` envelope whose `message` carries the link, like every agent-facing command.
  const started = ctx.now()
  const envelope = (status, data, remediation) => ({
    schemaVersion: AGENT_SCHEMA_VERSION, command: 'login', status, exitCode: AGENT_EXIT_CODES[status], data,
    warnings: [], remediation, telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  })
  let summary
  try {
    summary = await loginStack(ctx, flags)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    const status = error.exitCode === 8 ? 'usage' : error.exitCode === 4 ? 'env_missing' : 'error'
    const fixes = error.hint ? [{ code: 'next_step', message: redactText(error.hint), command: null }] : []
    return emitAgentEnvelope(envelope(status, { message: redactText(error.message) }, fixes), { write: ctx.write })
  }
  const remote = isRemoteSession(ctx.env)
  const forward = remote
    ? ' If you have not yet, first on YOUR OWN COMPUTER, in a new terminal, run ' +
      `\`${remoteDashboardSteps(ctx.env, summary.url).command}\` (or use your usual SSH host) and keep it running; ` +
      'editors with remote support (VS Code Remote-SSH, Cursor, JetBrains Gateway) forward it automatically.'
    : ''
  const message = `Open this one-time sign-in link (it expires in a few minutes): ${summary.pairingUrl}${forward}`
  return emitAgentEnvelope(envelope('ok', { ...summary, remote, message }, []), { write: ctx.write })
}

/** `kovo login`: mint a one-time sign-in link; with `--json` the caller wraps the returned summary in an envelope. */
async function loginStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const explicitToken = flags.token ?? ctx.env.KOVO_TOKEN
  if (explicitToken !== undefined && !TOKEN_RE.test(String(explicitToken).trim())) {
    throw new CliError('The session token is malformed (expected 64 lowercase hex characters).')
  }
  let target = config
  if (flags.url) {
    const origin = normalizeServerUrl(flags.url)
    target = { ...config, url: origin, origin }
  }
  if (flags.url && !explicitToken && !existsSync(stackPaths(home).compose)) {
    throw new CliError(`Cannot read a session for ${target.url} without a local stack.`, { hint: 'Pass --token or set KOVO_TOKEN.' })
  }
  const { pairing, sessionFile } = await loginLocal(ctx, target, {
    save: flags.save !== false,
    token: explicitToken?.trim(),
    bootstrapFallback: !flags.url,
  })
  if (flags.json) return { url: target.origin, pairingUrl: pairing.url, expiresAt: pairing.expiresAt ?? null, sessionFile }
  ctx.out(`Open this one-time sign-in link${pairing.ttlSeconds ? ` (expires in ${Math.round(pairing.ttlSeconds / 60)} min)` : ''}:`)
  ctx.out(`  ${pairing.url}`)
  if (sessionFile) ctx.err(`[kovo] CLI session saved to ${sessionFile} (mode 0600).`)
  return 0
}

// --- `kovo upgrade` + passive update hint ---------------------------------------------------------

export const RELEASES_LATEST_API = 'https://api.github.com/repos/kovo-sh/kovo/releases/latest'
export const UPGRADE_COMMAND = 'npx @kovo-sh/cli@latest upgrade'
const RELEASE_TAG_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

/** `-1 | 0 | 1` with SemVer prerelease ordering at the core-version tie (`0.0.7-rc.1 < 0.0.7`). */
export function compareReleaseTags(a, b) {
  const core = compareVersions(a, b)
  if (core !== 0) return core
  const preA = String(a).includes('-')
  const preB = String(b).includes('-')
  return preA === preB ? 0 : preA ? -1 : 1
}

/**
 * Latest published Kovo release tag (`vX.Y.Z`) from the public GitHub API, or null. One anonymous
 * GET (no tokens, no telemetry), hard `timeoutMs` deadline, never throws.
 */
export async function fetchLatestReleaseTag(ctx, { timeoutMs = 1_500 } = {}) {
  const request = ctx.request ?? httpRequest
  let timer
  const deadline = new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs) })
  const attempt = (async () => {
    try {
      const res = await request(RELEASES_LATEST_API, {
        method: 'GET',
        headers: { accept: 'application/vnd.github+json', 'user-agent': 'kovo' },
        timeoutMs,
      })
      if (res.status !== 200 || String(res.text ?? '').length > 512 * 1024) return null
      const body = JSON.parse(res.text)
      const tag = typeof body?.tag_name === 'string' ? body.tag_name.trim() : ''
      if (body?.draft === true || body?.prerelease === true || !RELEASE_TAG_RE.test(tag)) return null
      return tag.startsWith('v') ? tag : `v${tag}`
    } catch {
      return null
    }
  })()
  try {
    return await Promise.race([attempt, deadline])
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Whether the passive update hint may hit the network. Opt-outs: `--json`, `KOVO_DISABLE_UPDATE_CHECK=1`,
 * `KOVO_OFFLINE=1`. Without an injected `ctx.latestRelease`, the real lookup only runs for interactive
 * terminals (never in CI, pipes, or `node --test`).
 */
function updateHintEnabled(ctx, flags) {
  if (flags.json) return false
  const env = ctx.env ?? {}
  if (env.KOVO_DISABLE_UPDATE_CHECK === '1' || process.env.KOVO_DISABLE_UPDATE_CHECK === '1') return false
  if (env.KOVO_OFFLINE === '1') return false
  if (typeof ctx.latestRelease === 'function') return true
  return Boolean(process.stdout.isTTY) && !process.env.NODE_TEST_CONTEXT && !env.CI
}

/** 1-line non-blocking "newer release available" hint for text-mode `doctor` / `status` / `upgrade`. */
export async function maybePrintUpdateHint(ctx, flags, currentTag) {
  if (!updateHintEnabled(ctx, flags)) return null
  let latest = null
  try {
    latest = typeof ctx.latestRelease === 'function' ? await ctx.latestRelease() : await fetchLatestReleaseTag(ctx)
  } catch {
    return null
  }
  if (typeof latest !== 'string' || !RELEASE_TAG_RE.test(latest)) return null
  const current = RELEASE_TAG_RE.test(String(currentTag ?? '')) ? String(currentTag) : DEFAULT_IMAGE_TAG
  if (compareReleaseTags(latest, current) <= 0) return null
  const tag = latest.startsWith('v') ? latest : `v${latest}`
  ctx.err(`[kovo] Update available: Kovo ${tag} (you have ${current.startsWith('v') ? current : `v${current}`}) — run \`${UPGRADE_COMMAND}\``)
  return tag
}

function activeRuns(workspace) {
  const seen = new Map()
  for (const run of [...workspace.recentRuns, ...workspace.projects.map(p => p?.latestRun)]) {
    if (run && typeof run.id === 'string' && isNonTerminalRunStatus(run.status)) seen.set(run.id, { id: run.id, status: run.status })
  }
  return [...seen.values()]
}

/**
 * Ask the running server whether any scan has not finished (running, queued, waiting, paused, budget-paused).
 * A stopped stack reports `{ reachable: false }`, and an unauthenticated/failed lookup reports
 * `{ checked: false, reason }`. An insecure or malformed session.json throws, as everywhere else in the CLI.
 * Session: KOVO_TOKEN > saved session.json for this URL > the container's local session (local stack).
 */
export async function detectActiveScans(ctx, config, flags = {}) {
  let conn
  try {
    conn = flags.url ? { url: normalizeServerUrl(flags.url), origin: normalizeServerUrl(flags.url) } : { url: config.url, origin: config.origin }
  } catch (error) {
    return { reachable: false, checked: false, reason: redactText(error?.message ?? error, { max: 200 }), active: [] }
  }
  const health = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
  if (!health.ok) return { reachable: false, checked: true, reason: 'not running', active: [] }
  let token = resolveConnection(ctx, { url: conn.url, home: config.home }).token
  if (!token && !flags.url) {
    try {
      token = await readContainerSessionToken(ctx, config)
    } catch {
      token = undefined
    }
  }
  if (!token) return { reachable: true, checked: false, reason: 'not signed in', active: [] }
  try {
    const workspace = await listWorkspace(ctx, { ...conn, token })
    return { reachable: true, checked: true, active: activeRuns(workspace) }
  } catch (error) {
    return { reachable: true, checked: false, reason: redactText(error?.message ?? error, { max: 200 }), active: [] }
  }
}

/**
 * `kovo upgrade`: refuse while scans are active (unless --force), refresh the CLI-managed stack files
 * (compose + seccomp; `.env`, compose.override.yml, and Docker volumes are never touched), always pull
 * the pinned kovo + kovo-worker images, recreate the containers with `docker compose up -d`, and wait
 * for /health. Kovo never updates itself from inside the container.
 */
export async function cmdUpgrade(ctx, flags) {
  if (!flags.json) return upgradeStack(ctx, flags)
  const started = ctx.now()
  const envelope = (status, data, remediation) => ({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'upgrade',
    status,
    exitCode: AGENT_EXIT_CODES[status],
    data,
    warnings: [],
    remediation,
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  })
  let summary
  try {
    summary = await upgradeStack(ctx, flags)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    const status = error.exitCode === 8 ? 'usage' : error.exitCode === 4 ? 'env_missing' : 'error'
    const message = redactText(error.message)
    const fixes = error.hint ? [{ code: 'next_step', message: redactText(error.hint), command: null }] : []
    return emitAgentEnvelope(envelope(status, { message }, fixes), { write: ctx.write })
  }
  const message = `Kovo ${summary.healthy ? 'upgraded' : 'upgrading'} to ${summary.tag}.`
  return emitAgentEnvelope(envelope('ok', { ...summary, message }, []), { write: ctx.write })
}

/** Upgrade in place; with `--json` the caller wraps the returned summary in a `kovo.agent/v1` envelope. */
async function upgradeStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err
  requireStack(config)
  const previousTag = readState(home).tag ?? null

  const version = await runCompose(ctx, config, ['version', '--short'], { cwd: ctx.cwd })
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)
  await assertDockerPreflights(ctx, config)

  const scans = await detectActiveScans(ctx, config, flags)
  // Fail closed: an unchecked running server is treated like one with active scans.
  const unchecked = scans.reachable && !scans.checked
  if (scans.active.length) {
    if (!flags.force) {
      throw new CliError('Active scan(s) in progress — wait until they finish or re-run with --force', {
        hint: `${scans.active.length} run(s) ${scans.active.map(r => `${r.id} (${r.status})`).join(', ')}. Upgrading restarts Kovo and interrupts them.`,
      })
    }
    log(`[kovo] --force: upgrading with ${scans.active.length} active scan(s); they will be interrupted.`)
  } else if (unchecked) {
    if (!flags.force) {
      throw new CliError(`Could not check for active scans (${scans.reason}) — refusing to restart a running Kovo`, {
        hint: 'Run `kovo login` (or set KOVO_TOKEN) so the CLI can check, or re-run with --force to upgrade anyway.',
      })
    }
    log(`[kovo] --force: upgrading without an active-scan check (${scans.reason}); any running scan will be interrupted.`)
  }

  if (!flags.tag) await maybePrintUpdateHint(ctx, flags, DEFAULT_IMAGE_TAG)

  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })

  const pulled = await pullStackImages(ctx, config, { ...flags, pull: true })
  log(`[kovo] Recreating containers in ${home} (data volumes kept) ...`)
  const up = await compose(ctx, config, ['up', '-d', '--no-build', '--remove-orphans'])
  if (up.code !== 0) throw await composeUpFailure(up)

  let healthy = null
  if (flags.wait !== false) {
    log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
    const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec)
    if (!health.ok) {
      const last = describeHealth(health)
      if (health.degraded) {
        throw new CliError(`Kovo ${config.tag} started but its Docker engine is unavailable (${last}).`, {
          hint: `${DEGRADED_DOCKER_HINT} Then run: ${degradedDockerRemediation(flags.dir).command}`,
        })
      }
      throw new CliError(`Kovo did not become healthy within ${timeoutSec}s after upgrading to ${config.tag} (last: ${last}).`, {
        hint: 'Inspect `kovo logs --service kovo`; roll back with `kovo upgrade --tag <previous tag>`.',
      })
    }
    healthy = true
  }

  const summary = {
    dir: home,
    url: config.origin,
    from: previousTag,
    tag: config.tag,
    kovoImage: config.kovoImage,
    workerImage: config.workerImage,
    pulled,
    files,
    healthy,
    activeScans: { checked: scans.checked, count: scans.active.length },
    forced: Boolean(flags.force && (scans.active.length || unchecked)),
  }
  if (flags.json) return summary
  ctx.out('')
  ctx.out(`  ${healthy ? 'Upgraded' : 'Upgrading'} Kovo to ${config.tag}${previousTag && previousTag !== config.tag ? ` (from ${previousTag})` : ''}`)
  ctx.out(`  URL        : ${config.origin}${healthy ? '' : '  (starting — check `kovo status`)'}`)
  ctx.out(`  Images     : ${config.kovoImage}, ${config.workerImage}`)
  ctx.out(`  Stack dir  : ${home} (.env and data volumes kept)`)
  ctx.out('')
  return 0
}
