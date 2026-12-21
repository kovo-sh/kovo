// macOS sandbox runtime for `kovo setup`: reuse a working Docker (Docker Desktop, OrbStack, Colima, DOCKER_HOST,
// the active docker context), else install pinned Colima + Lima + docker CLI + compose plugin into
// `~/.kovo/runtime/mac` (no admin, no Homebrew) and boot a Kovo-owned Colima profile on Apple virtualization.
// Every process, download and file write goes through the injected `ctx`, so tests never touch the real host.
// This path is first exercised on a real Mac by a human, so every step logs verbosely to `~/.kovo/logs/runtime.log`.
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { extractTarGz } from '../extract-tgz.mjs'

/** Colima profile Kovo owns; never the user's `default` profile. */
export const COLIMA_PROFILE = 'kovo'
/** Agent-facing resume command (the setup step machine re-enters at the `runtime` step). */
export const RESUME_COMMAND = 'kovo setup --json'
/** Oldest macOS major with Colima's `vz` (Apple Virtualization.framework) VM type. */
export const MIN_VZ_MACOS_MAJOR = 13
export const COLIMA_START_ARGS = Object.freeze([
  'start', '--profile', COLIMA_PROFILE, '--vm-type', 'vz', '--cpu', '2', '--memory', '4', '--disk', '30',
])

const PROBE_TIMEOUT_MS = 15_000
const COLIMA_START_TIMEOUT_MS = 20 * 60_000
const COLIMA_DELETE_TIMEOUT_MS = 5 * 60_000
/** Exit code of a SIGKILLed process: how macOS kills a binary Gatekeeper / code signing refuses to run. */
const SIGKILL_EXIT = 137

/**
 * @typedef {'arm64' | 'x86_64'} MacArch
 * @typedef {{ kind: 'raw', name: string } | { kind: 'tar', stripComponents: number }} AssetLayout
 * @typedef {{ id: string, version: string, url: string, sha256: string, layout: AssetLayout, dest: (p: MacPaths) => string }} PinnedAsset
 * @typedef {{ root: string, bin: string, dockerConfig: string, plugins: string, downloads: string, colima: string,
 *   limactl: string, docker: string, compose: string, colimaProfileDir: string, kovoSocket: string, logFile: string, colimaLogDir: string }} MacPaths
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env: Record<string, string | undefined>, timeoutMs: number }} ExecOpts
 * @typedef {(cmd: string, args: string[], opts: ExecOpts) => Promise<ExecResult>} Exec
 * @typedef {{
 *   exec: Exec,
 *   fetch: (url: string) => Promise<{ ok: boolean, status: number, arrayBuffer: () => Promise<ArrayBuffer> }>,
 *   fs: { mkdir: Function, writeFile: Function, rm: Function, chmod: Function, rename: Function, access: Function },
 *   homedir: () => string,
 *   log: (line: string) => void,
 *   env: Record<string, string | undefined>,
 *   interactive: boolean,
 * }} RuntimeCtx
 * @typedef {{ kind: 'fresh' } | { kind: 'reused', notice: string }} Reuse
 *   `reused`: setup kept a Kovo Colima VM (and its data disk) left by an earlier install; `notice` says so in plain words.
 * @typedef {{ kind: 'ready', engine: string, dockerHost: string, reuse: Reuse,
 *   composeArgv: (args: string[]) => string[], dockerArgv: (args: string[]) => string[] }} Ready
 * @typedef {{ kind: 'blocked', reason: string, remediation: Remediation[] }} Blocked
 * @typedef {Ready | { kind: 'missing', plan: string } | Blocked} DetectResult
 * @typedef {Ready | { kind: 'needs_human', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'restart_required', resumeCommand: string } | Blocked} InstallResult
 * @typedef {{ kind: 'removed', removed: string[] } | Blocked} CleanupResult
 */

const KOVO_ENGINE_SOURCE = 'Kovo Colima profile'

const COLIMA_VERSION = 'v0.10.3'
const LIMA_VERSION = '2.3.1'
const DOCKER_VERSION = '29.10.2'
const COMPOSE_VERSION = 'v5.8.1'

/**
 * Pinned official release assets per arch. Hashes come from each project's published checksum file (Colima
 * `*.sha256sum`, Lima `SHA256SUMS`, compose `checksums.txt`); download.docker.com publishes none, so the docker
 * CLI tarball hashes were computed from the official download.
 * @type {Record<MacArch, PinnedAsset[]>}
 */
export const PINNED_ASSETS = Object.freeze({
  arm64: [
    colimaAsset('arm64', '980ad8bf61a4ca370243f4cb41401a61276dcd2c2502bee7b9b86f9250169f34'),
    limaAsset('arm64', '79d2b6c357cfd1c4a93ead440d7f545c5b5e159d1c2090c4a2b418cfa4198bc1'),
    dockerAsset('aarch64', 'd014808f55a299eb8f61c8c13c47fc673bf8092a92ff87c48b33dc975fe895f6'),
    composeAsset('aarch64', '775ddf9cfad37b21a29dd83707481d3806c2a83ed2139bc5f19543857d341d81'),
  ],
  x86_64: [
    colimaAsset('x86_64', '3082737fe8a98afda11cba7d9a20b6e56fe80c6153464beda04bec630758770b'),
    limaAsset('x86_64', '56a2c9f6a78267d333ebd48da3e254898dc5dce81eb16757e8908404de909baf'),
    dockerAsset('x86_64', '9c6e016313cca6e838e902a8506e3da2aed0ebcbe0f1d40ca483e65e5523a14d'),
    composeAsset('x86_64', '59ddcb7f6a077b2b11b361fca4c62a1de20fd44054ec6c98188c9bb993db4fbb'),
  ],
})

function colimaAsset(arch, sha256) {
  const url = `https://github.com/abiosoft/colima/releases/download/${COLIMA_VERSION}/colima-Darwin-${arch}`
  return { id: 'colima', version: COLIMA_VERSION, url, sha256, layout: { kind: 'raw', name: 'colima' }, dest: p => p.bin }
}
// The Lima tarball is a `bin/` + `share/lima/` prefix tree; limactl finds its guest agents at `../share/lima`.
function limaAsset(arch, sha256) {
  const url = `https://github.com/lima-vm/lima/releases/download/v${LIMA_VERSION}/lima-${LIMA_VERSION}-Darwin-${arch}.tar.gz`
  return { id: 'lima', version: LIMA_VERSION, url, sha256, layout: { kind: 'tar', stripComponents: 0 }, dest: p => p.root }
}
function dockerAsset(arch, sha256) {
  const url = `https://download.docker.com/mac/static/stable/${arch}/docker-${DOCKER_VERSION}.tgz`
  return { id: 'docker', version: DOCKER_VERSION, url, sha256, layout: { kind: 'tar', stripComponents: 1 }, dest: p => p.bin }
}
function composeAsset(arch, sha256) {
  const url = `https://github.com/docker/compose/releases/download/${COMPOSE_VERSION}/docker-compose-darwin-${arch}`
  return { id: 'compose', version: COMPOSE_VERSION, url, sha256, layout: { kind: 'raw', name: 'docker-compose' }, dest: p => p.plugins }
}

/** @param {RuntimeCtx} ctx @returns {MacPaths} */
export function macPaths(ctx) {
  const home = ctx.homedir()
  const root = join(home, '.kovo', 'runtime', 'mac')
  const bin = join(root, 'bin')
  const dockerConfig = join(root, 'docker-config')
  const plugins = join(dockerConfig, 'cli-plugins')
  return {
    root, bin, dockerConfig, plugins,
    downloads: join(root, 'downloads'),
    colima: join(bin, 'colima'),
    limactl: join(bin, 'limactl'),
    docker: join(bin, 'docker'),
    compose: join(plugins, 'docker-compose'),
    colimaProfileDir: join(home, '.colima', COLIMA_PROFILE),
    kovoSocket: join(home, '.colima', COLIMA_PROFILE, 'docker.sock'),
    logFile: join(home, '.kovo', 'logs', 'runtime.log'),
    colimaLogDir: join(home, '.colima', '_lima', `colima-${COLIMA_PROFILE}`),
  }
}

const log = (ctx, msg) => ctx.log(`[runtime/macos] ${msg}`)
const firstLine = text => String(text ?? '').trim().split('\n')[0] ?? ''
const errText = err => (err instanceof Error ? err.message : String(err))

/** Run a process via ctx.exec, logging argv (never env) and a failure's output; a spawn error becomes code 127. */
async function run(ctx, cmd, args, { env = ctx.env, timeoutMs = PROBE_TIMEOUT_MS } = {}) {
  log(ctx, `exec: ${[cmd, ...args].join(' ')}`)
  let res
  try {
    res = await ctx.exec(cmd, args, { env, timeoutMs })
  } catch (err) {
    log(ctx, `exec failed to spawn ${cmd}: ${errText(err)}`)
    return { code: 127, stdout: '', stderr: errText(err) }
  }
  if (res.code !== 0) {
    log(ctx, `exit ${res.code}: ${cmd}`)
    if (res.stdout?.trim()) log(ctx, `stdout:\n${res.stdout.trim()}`)
    if (res.stderr?.trim()) log(ctx, `stderr:\n${res.stderr.trim()}`)
  }
  return { code: res.code, stdout: String(res.stdout ?? ''), stderr: String(res.stderr ?? '') }
}

async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

/** @returns {Promise<{ kind: 'ok', major: number, version: string } | { kind: 'unknown', detail: string }>} */
async function macosVersion(ctx) {
  const res = await run(ctx, 'sw_vers', ['-productVersion'])
  const version = res.stdout.trim()
  const major = Number.parseInt(version.split('.')[0] ?? '', 10)
  if (res.code !== 0 || !Number.isInteger(major)) return { kind: 'unknown', detail: firstLine(res.stderr) || version }
  log(ctx, `macOS ${version}`)
  return { kind: 'ok', major, version }
}

/** Hardware arch; a Rosetta-translated shell reports x86_64 from `uname -m`, so ask the kernel for arm64 support. */
async function hardwareArch(ctx) {
  const rosettaProbe = await run(ctx, 'sysctl', ['-n', 'hw.optional.arm64'])
  if (rosettaProbe.code === 0 && rosettaProbe.stdout.trim() === '1') return 'arm64'
  const uname = await run(ctx, 'uname', ['-m'])
  return uname.stdout.trim() === 'arm64' ? 'arm64' : 'x86_64'
}

/**
 * A docker CLI + config pair: the user's own `docker` on PATH, or Kovo's pinned CLI with its private config dir
 * (where the compose plugin lives, so the user's `~/.docker` is never touched).
 * @typedef {{ kind: 'system' } | { kind: 'kovo', docker: string, config: string }} DockerCli
 */
const cliArgv = (cli, host) =>
  cli.kind === 'system' ? ['docker', '--host', host] : [cli.docker, '--config', cli.config, '--host', host]

/** Candidate engine endpoints in priority order (deduplicated). */
async function candidateEndpoints(ctx, paths) {
  const home = ctx.homedir()
  const out = []
  const host = ctx.env.DOCKER_HOST?.trim()
  if (host) out.push({ host, source: 'DOCKER_HOST' })
  const context = await run(ctx, 'docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'])
  const contextHost = context.stdout.trim()
  if (context.code === 0 && contextHost) out.push({ host: contextHost, source: 'docker context' })
  for (const [sock, source] of [
    [paths.kovoSocket, KOVO_ENGINE_SOURCE],
    [join(home, '.docker', 'run', 'docker.sock'), 'Docker Desktop'],
    [join(home, '.orbstack', 'run', 'docker.sock'), 'OrbStack'],
    [join(home, '.colima', 'default', 'docker.sock'), 'Colima (default profile)'],
    ['/var/run/docker.sock', '/var/run/docker.sock'],
  ]) {
    if (await exists(ctx, sock)) out.push({ host: `unix://${sock}`, source })
  }
  const seen = new Set()
  return out.filter(c => !seen.has(c.host) && seen.add(c.host))
}

/** First endpoint where `docker info` and `docker compose version` both succeed through one of `clis`. */
async function findWorkingEngine(ctx, paths, clis) {
  const endpoints = await candidateEndpoints(ctx, paths)
  log(ctx, `engine candidates: ${endpoints.map(e => `${e.source}=${e.host}`).join(', ') || 'none'}`)
  for (const endpoint of endpoints) {
    for (const cli of clis) {
      const [cmd, ...base] = cliArgv(cli, endpoint.host)
      const info = await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'])
      if (info.code !== 0) continue
      const composeVersion = await run(ctx, cmd, [...base, 'compose', 'version', '--short'])
      if (composeVersion.code !== 0) {
        log(ctx, `${endpoint.source}: engine ${info.stdout.trim()} answers but docker compose is unavailable via ${cli.kind} CLI`)
        continue
      }
      log(ctx, `using ${endpoint.source} (${endpoint.host}), engine ${info.stdout.trim()}, compose ${composeVersion.stdout.trim()}`)
      const reuse = endpoint.source === KOVO_ENGINE_SOURCE ? reusedVm(paths, 'is already running') : FRESH
      return readyFor(endpoint, cli, reuse)
    }
  }
  return null
}

/** @type {Reuse} */
const FRESH = Object.freeze({ kind: 'fresh' })

/**
 * Plain-words notice for a Kovo VM an earlier install left behind: its data disk (and the old Kovo server database
 * on it) comes back with it, so the user learns how to start clean instead of being surprised later.
 * @param {MacPaths} paths @param {string} state @returns {Reuse}
 */
function reusedVm(paths, state) {
  return {
    kind: 'reused',
    notice:
      `Reusing the Kovo sandbox VM from an earlier install (Colima profile "${COLIMA_PROFILE}" ${state}, VM files in ` +
      `${paths.colimaProfileDir}). Its Docker data, including any earlier Kovo projects and settings, is kept. For a ` +
      'clean start, run `kovo uninstall --purge`, then install again.',
  }
}

/** @param {Reuse} reuse @returns {Ready} */
function readyFor(endpoint, cli, reuse) {
  const prefix = cliArgv(cli, endpoint.host)
  return {
    kind: 'ready',
    engine: endpoint.source,
    dockerHost: endpoint.host,
    reuse,
    dockerArgv: args => [...prefix, ...args],
    composeArgv: args => [...prefix, 'compose', ...args],
  }
}

async function availableClis(ctx, paths) {
  /** @type {DockerCli[]} */
  const clis = [{ kind: 'system' }]
  if ((await exists(ctx, paths.docker)) && (await exists(ctx, paths.compose))) {
    clis.push({ kind: 'kovo', docker: paths.docker, config: paths.dockerConfig })
  }
  return clis
}

/** @returns {Blocked} */
function oldMacosBlocked(version) {
  return {
    kind: 'blocked',
    reason:
      `macOS ${version} is too old for Kovo's built-in sandbox: it needs Apple virtualization (macOS ${MIN_VZ_MACOS_MAJOR} ` +
      'Ventura or newer). On older macOS the VM would need QEMU, which Kovo does not install. Install Docker Desktop ' +
      'or OrbStack (or upgrade macOS), start it, then re-run setup.',
    remediation: [{ title: 'After installing and starting Docker Desktop or OrbStack, re-run setup', command: RESUME_COMMAND }],
  }
}

/**
 * Find a working Docker engine (with compose) to reuse. Never installs or starts anything.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export async function detect(ctx) {
  const paths = macPaths(ctx)
  log(ctx, 'detect: looking for a working Docker engine')
  const ready = await findWorkingEngine(ctx, paths, await availableClis(ctx, paths))
  if (ready) return ready
  const mac = await macosVersion(ctx)
  if (mac.kind === 'ok' && mac.major < MIN_VZ_MACOS_MAJOR) return oldMacosBlocked(mac.version)
  const installed = await exists(ctx, paths.colima)
  return {
    kind: 'missing',
    plan: installed
      ? `Start Kovo's Colima VM (profile "${COLIMA_PROFILE}") from ${paths.root}.`
      : `Download pinned Colima ${COLIMA_VERSION}, Lima ${LIMA_VERSION}, docker CLI ${DOCKER_VERSION} and compose ` +
        `${COMPOSE_VERSION} into ${paths.root} (no admin password), then start a Colima VM (profile ` +
        `"${COLIMA_PROFILE}", Apple virtualization, 2 CPU, 4 GiB RAM, 30 GiB disk).`,
  }
}

/**
 * Bring an already installed Kovo Colima VM back (e.g. after a reboot) without downloading anything: a working
 * engine is reused, a stopped `kovo` profile is started, anything else reports what `detect` reports.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export async function ensureRunning(ctx) {
  const found = await detect(ctx)
  const paths = macPaths(ctx)
  if (found.kind !== 'missing' || !(await exists(ctx, paths.colima))) return found
  log(ctx, `ensureRunning: starting the Kovo Colima profile "${COLIMA_PROFILE}"`)
  const env = kovoEnv(ctx, paths)
  const start = await run(ctx, paths.colima, ['start', '--profile', COLIMA_PROFILE], { env, timeoutMs: COLIMA_START_TIMEOUT_MS })
  if (start.code !== 0) {
    const tail = start.stderr.trim().split('\n').slice(-3).join('\n') || `exit ${start.code}`
    return blocked(paths, `Starting the Kovo Colima VM failed (exit ${start.code}):\n${tail}`)
  }
  return (await findWorkingEngine(ctx, paths, await availableClis(ctx, paths)))
    ?? blocked(paths, `Colima started but Docker at ${paths.kovoSocket} does not answer.`)
}

/** Download, SHA-256 verify, then place one asset. Returns null on success, else a human-readable failure. */
async function installAsset(ctx, paths, asset) {
  log(ctx, `download ${asset.id} ${asset.version}: ${asset.url}`)
  let bytes
  try {
    const res = await ctx.fetch(asset.url)
    if (!res.ok) return `downloading ${asset.id} failed: HTTP ${res.status} from ${asset.url}`
    bytes = Buffer.from(await res.arrayBuffer())
  } catch (err) {
    return `downloading ${asset.id} failed (${errText(err)}) from ${asset.url}`
  }
  const actual = createHash('sha256').update(bytes).digest('hex')
  if (actual !== asset.sha256) {
    return (
      `${asset.id} download from ${asset.url} failed its SHA-256 check (expected ${asset.sha256}, got ${actual}); ` +
      'nothing was installed from it'
    )
  }
  log(ctx, `${asset.id}: sha256 ok (${actual}), ${bytes.length} bytes`)
  const dest = asset.dest(paths)
  await ctx.fs.mkdir(dest, { recursive: true })
  if (asset.layout.kind === 'raw') {
    const staged = join(paths.downloads, `${asset.layout.name}.partial`)
    await ctx.fs.writeFile(staged, bytes)
    await ctx.fs.chmod(staged, 0o755)
    await ctx.fs.rename(staged, join(dest, asset.layout.name))
    return null
  }
  const archive = join(paths.downloads, `${asset.id}.tgz`)
  await ctx.fs.writeFile(archive, bytes)
  const host = { env: ctx.env, exec: (cmd, args, opts) => run(ctx, cmd, args, opts) }
  const res = await extractTarGz(host, archive, dest, { stripComponents: asset.layout.stripComponents, timeoutMs: 5 * 60_000 })
  await ctx.fs.rm(archive, { force: true })
  return res.kind === 'extracted' ? null : `extracting ${asset.id} into ${dest} failed: ${firstLine(res.reason)}`
}

const RETRY_SETUP = { title: 'Retry the macOS sandbox setup (resumes where it stopped)', command: RESUME_COMMAND }

/** @param {MacPaths} paths @param {string} reason @param {Remediation} remediation @returns {Blocked} */
function blocked(paths, reason, remediation = RETRY_SETUP) {
  return { kind: 'blocked', reason: `${reason}\nFull step log: ${paths.logFile}`, remediation: [remediation] }
}

/** Smoke-run each installed binary; a SIGKILL means Gatekeeper / code signing refused it. */
async function verifyBinaries(ctx, paths, env) {
  const checks = [
    [paths.colima, ['version']],
    [paths.limactl, ['--version']],
    [paths.docker, ['--version']],
    [paths.docker, ['--config', paths.dockerConfig, 'compose', 'version', '--short']],
  ]
  for (const [bin, args] of checks) {
    const res = await run(ctx, bin, args, { env })
    if (res.code === 0) {
      log(ctx, `ok: ${bin} ${args.join(' ')} -> ${firstLine(res.stdout)}`)
      continue
    }
    if (res.code === SIGKILL_EXIT) {
      return (
        `macOS refused to run ${bin} (it was killed on launch, which is what Gatekeeper / code-signing enforcement does). ` +
        `Open System Settings > Privacy & Security and choose "Allow Anyway" for it, or run ` +
        `\`xattr -dr com.apple.quarantine ${paths.root}\`, then retry.`
      )
    }
    return `${bin} ${args.join(' ')} failed (exit ${res.code}): ${firstLine(res.stderr) || firstLine(res.stdout) || 'no output'}`
  }
  return null
}

/** PATH with Kovo's bin first (colima shells out to limactl and docker); DOCKER_CONFIG keeps `~/.docker` untouched. */
function kovoEnv(ctx, paths) {
  return { ...ctx.env, PATH: `${paths.bin}:${ctx.env.PATH ?? '/usr/bin:/bin:/usr/sbin:/sbin'}`, DOCKER_CONFIG: paths.dockerConfig }
}

/**
 * Build `install` over an asset table (tests pass fake assets whose bytes they control; production uses the pins).
 * @param {Record<MacArch, PinnedAsset[]>} assets
 * @returns {(ctx: RuntimeCtx) => Promise<InstallResult>}
 */
export function makeInstall(assets) {
  return ctx => installWith(ctx, assets)
}

/**
 * Reuse a working engine, else install pinned binaries into `~/.kovo/runtime/mac` and start the Kovo Colima profile.
 * Idempotent: rerunning after a failure re-verifies and re-downloads only what is missing.
 */
export const install = makeInstall(PINNED_ASSETS)

/** @param {RuntimeCtx} ctx @param {Record<MacArch, PinnedAsset[]>} assets @returns {Promise<InstallResult>} */
async function installWith(ctx, assets) {
  const paths = macPaths(ctx)
  log(ctx, `install: start (log: ${paths.logFile})`)
  const existing = await findWorkingEngine(ctx, paths, await availableClis(ctx, paths))
  if (existing) return existing

  const mac = await macosVersion(ctx)
  if (mac.kind === 'unknown') return blocked(paths, `Could not read the macOS version via \`sw_vers\` (${mac.detail}).`)
  if (mac.major < MIN_VZ_MACOS_MAJOR) return oldMacosBlocked(mac.version)
  const arch = await hardwareArch(ctx)
  log(ctx, `arch: ${arch}`)

  await ctx.fs.mkdir(paths.downloads, { recursive: true })
  for (const asset of assets[arch]) {
    const target = asset.layout.kind === 'raw' ? join(asset.dest(paths), asset.layout.name) : null
    const marker = join(paths.downloads, `${asset.id}-${asset.version}-${asset.sha256.slice(0, 12)}.ok`)
    if ((await exists(ctx, marker)) && (target === null || (await exists(ctx, target)))) {
      log(ctx, `${asset.id} ${asset.version} already installed`)
      continue
    }
    const failure = await installAsset(ctx, paths, asset)
    if (failure) return blocked(paths, failure)
    await ctx.fs.writeFile(marker, `${asset.url}\n`)
  }

  const env = kovoEnv(ctx, paths)
  const binaryFailure = await verifyBinaries(ctx, paths, env)
  if (binaryFailure) return blocked(paths, binaryFailure)

  // `colima start` on an existing profile boots the old VM and reattaches its data disk instead of creating one.
  const reuse = (await exists(ctx, paths.colimaProfileDir)) ? reusedVm(paths, 'was stopped and is started again') : FRESH
  if (reuse.kind === 'reused') log(ctx, reuse.notice)
  log(ctx, `starting Colima (this downloads a VM image the first time; can take several minutes)`)
  const start = await run(ctx, paths.colima, [...COLIMA_START_ARGS], { env, timeoutMs: COLIMA_START_TIMEOUT_MS })
  if (start.stdout.trim()) log(ctx, `colima stdout:\n${start.stdout.trim()}`)
  if (start.stderr.trim()) log(ctx, `colima stderr:\n${start.stderr.trim()}`)
  if (start.code !== 0) {
    const tail = start.stderr.trim().split('\n').slice(-3).join('\n') || `exit ${start.code}`
    return blocked(
      paths,
      `Starting the Kovo Colima VM failed (\`colima ${COLIMA_START_ARGS.join(' ')}\`, exit ${start.code}):\n${tail}\n` +
        `VM logs: ${paths.colimaLogDir}/ha.stderr.log`,
    )
  }

  const kovoCli = { kind: 'kovo', docker: paths.docker, config: paths.dockerConfig }
  const endpoint = { host: `unix://${paths.kovoSocket}`, source: KOVO_ENGINE_SOURCE }
  const [cmd, ...base] = cliArgv(kovoCli, endpoint.host)
  const info = await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], { env })
  if (info.code !== 0) {
    return blocked(
      paths,
      `Colima reported success but Docker at ${paths.kovoSocket} does not answer: ${firstLine(info.stderr) || `exit ${info.code}`}.\n` +
        `VM logs: ${paths.colimaLogDir}/ha.stderr.log`,
    )
  }
  log(ctx, `ready: Docker ${info.stdout.trim()} at ${paths.kovoSocket}`)
  return readyFor(endpoint, kovoCli, reuse)
}

/**
 * Remove only what Kovo installed: the `kovo` Colima profile VM, then `~/.kovo/runtime/mac`. Binaries are kept
 * when the VM delete fails, so the delete can be retried. `purge` also deletes the VM's data disk (`--data`); without
 * it Colima keeps the disk and a reinstall reattaches the old Kovo server database.
 * @param {RuntimeCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<CleanupResult>}
 */
export async function cleanup(ctx, { purge }) {
  const paths = macPaths(ctx)
  log(ctx, 'cleanup: start')
  const removed = []
  if (await exists(ctx, paths.colima)) {
    const args = ['delete', '--profile', COLIMA_PROFILE, '-f', ...(purge ? ['--data'] : [])]
    const del = await run(ctx, paths.colima, args, {
      env: kovoEnv(ctx, paths),
      timeoutMs: COLIMA_DELETE_TIMEOUT_MS,
    })
    if (del.code !== 0) {
      const reason = `Deleting the Kovo Colima VM failed (exit ${del.code}): ${firstLine(del.stderr) || 'no output'}`
      const command = purge ? 'kovo uninstall --purge' : 'kovo uninstall'
      return blocked(paths, reason, { title: 'Retry removing Kovo (the VM and its binaries were kept)', command })
    }
    removed.push(purge ? `colima profile ${COLIMA_PROFILE} and its data disk` : `colima profile ${COLIMA_PROFILE}`)
  }
  await ctx.fs.rm(paths.root, { recursive: true, force: true })
  removed.push(paths.root)
  log(ctx, `cleanup: removed ${removed.join(', ')}`)
  return { kind: 'removed', removed }
}
