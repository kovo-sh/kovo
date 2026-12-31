// What every part of the macOS sandbox runtime (`macos.mjs`) shares: the types, Kovo's Colima profile and paths, and how a
// command runs, is logged and is reported as blocked. Every process and file goes through the injected `ctx`.
import { join } from 'node:path'
import { userDockerConfigDir } from './docker-registry-logins.mjs'

/** Colima profile Kovo owns; never the user's `default` profile. */
export const COLIMA_PROFILE = 'kovo'
/** Agent-facing resume command (the setup step machine re-enters at the `runtime` step). */
export const RESUME_COMMAND = 'kovo setup --json'
/** `Ready.engine` of Kovo's own Colima VM (every other engine is one the user runs). */
export const KOVO_ENGINE_SOURCE = 'Kovo Colima profile'

const PROBE_TIMEOUT_MS = 15_000

/**
 * @typedef {'arm64' | 'x86_64'} MacArch
 * @typedef {{ kind: 'raw', name: string }
 *   | { kind: 'tar', stripComponents: number, program: { path: string, sha256: string } }} AssetLayout
 *   `program`: the file in the tarball that Kovo runs, by its path below `dest`; the SHA-256 of a `raw` asset is the program's own
 * @typedef {{ id: string, version: string, url: string, sha256: string, layout: AssetLayout, dest: (p: MacPaths) => string }} PinnedAsset
 * @typedef {{ root: string, bin: string, dockerConfig: string, plugins: string, downloads: string, colima: string,
 *   limactl: string, docker: string, compose: string, buildx: string, userDockerConfig: string,
 *   startLock: string, colimaProfileDir: string, kovoSocket: string, logFile: string, colimaLogDir: string, dataDisk: string,
 *   colimaRecord: string }} MacPaths
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env: Record<string, string | undefined>, timeoutMs: number }} ExecOpts
 * @typedef {(cmd: string, args: string[], opts: ExecOpts) => Promise<ExecResult>} Exec
 * @typedef {{
 *   exec: Exec,
 *   fetch: (url: string) => Promise<{ ok: boolean, status: number, arrayBuffer: () => Promise<ArrayBuffer> }>,
 *   fs: { mkdir: Function, writeFile: Function, rm: Function, chmod: Function, rename: Function, access: Function,
 *     open: Function, readFile: Function },
 *   homedir: () => string,
 *   log: (line: string) => void,
 *   env: Record<string, string | undefined>,
 *   interactive: boolean,
 *   sleep: (ms: number) => Promise<void>,
 *   interruptedScans: () => Promise<import('./linux.mjs').ScanUse>,
 *   serverReachesDocker: () => Promise<boolean | null>,
 *   beforeRestart: () => Promise<() => void>,
 * }} RuntimeCtx `interruptedScans`: the scans that a stop of the VM interrupts, asked without its engine; `serverReachesDocker`:
 *   the Kovo server, which runs in the VM, says whether Docker answers it; `beforeRestart`: before a VM that is on stops and
 *   starts again. It throws when the user has to answer something first, and answers what to call when the VM did not stop
 * @typedef {{ kind: 'fresh' } | { kind: 'reused' | 'beside_stopped', notice: string }} Reuse
 *   `reused`: setup kept a Kovo Colima VM (and its data disk) left by an earlier install; `notice` says so in plain words.
 *   `beside_stopped` (Linux): Kovo set up its own Docker because the one of this computer is not running.
 * @typedef {{ kind: 'ready', engine: string, dockerHost: string, reuse: Reuse, restart: import('./sick-vm.mjs').Restart,
 *   composeArgv: (args: string[]) => string[], dockerArgv: (args: string[]) => string[] }} Ready
 * @typedef {{ kind: 'blocked', reason: string, remediation: Remediation[] }} Blocked
 * @typedef {Ready | { kind: 'missing', plan: string } | Blocked} DetectResult
 * @typedef {Ready | { kind: 'needs_human', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'restart_required', resumeCommand: string } | Blocked} InstallResult
 * @typedef {{ kind: 'removed', removed: string[], foreignVm: string | null } | Blocked} CleanupResult `foreignVm`: what to tell the
 *   user about a VM with the name of Kovo's that stays, because Kovo is not known to have made it
 */

/** @param {RuntimeCtx} ctx @returns {MacPaths} */
export function macPaths(ctx) {
  const home = ctx.homedir()
  const root = join(home, '.kovo', 'runtime', 'mac')
  const bin = join(root, 'bin')
  const dockerConfig = join(root, 'docker-config')
  const plugins = join(dockerConfig, 'cli-plugins')
  return {
    root, bin, dockerConfig, plugins,
    userDockerConfig: userDockerConfigDir(home, ctx.env),
    downloads: join(root, 'downloads'),
    colima: join(bin, 'colima'),
    limactl: join(bin, 'limactl'),
    docker: join(bin, 'docker'),
    compose: join(plugins, 'docker-compose'),
    buildx: join(plugins, 'docker-buildx'),
    startLock: join(home, '.kovo', 'run', 'vm-start.lock'),
    colimaProfileDir: join(home, '.colima', COLIMA_PROFILE),
    kovoSocket: join(home, '.colima', COLIMA_PROFILE, 'docker.sock'),
    logFile: join(home, '.kovo', 'logs', 'runtime.log'),
    colimaLogDir: join(home, '.colima', '_lima', `colima-${COLIMA_PROFILE}`),
    dataDisk: join(home, '.colima', '_lima', '_disks', `colima-${COLIMA_PROFILE}`, 'datadisk'),
    colimaRecord: join(home, '.colima', '_store', `colima-${COLIMA_PROFILE}.json`),
  }
}

export const log = (ctx, msg) => ctx.log(`[runtime/macos] ${msg}`)
export const firstLine = text => String(text ?? '').trim().split('\n')[0] ?? ''
export const errText = err => (err instanceof Error ? err.message : String(err))

/** Run a process via ctx.exec, logging argv (never env) and a failure's output; a spawn error becomes code 127. */
export async function run(ctx, cmd, args, { env = ctx.env, timeoutMs = PROBE_TIMEOUT_MS } = {}) {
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

export async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

/** Hardware arch; a Rosetta-translated shell reports x86_64 from `uname -m`, so ask the kernel for arm64 support. */
export async function hardwareArch(ctx) {
  const rosettaProbe = await run(ctx, 'sysctl', ['-n', 'hw.optional.arm64'])
  if (rosettaProbe.code === 0 && rosettaProbe.stdout.trim() === '1') return 'arm64'
  const uname = await run(ctx, 'uname', ['-m'])
  return uname.stdout.trim() === 'arm64' ? 'arm64' : 'x86_64'
}

const RETRY_SETUP = { title: 'Retry the macOS sandbox setup (resumes where it stopped)', command: RESUME_COMMAND }

/** @param {MacPaths} paths @param {string} reason @param {Remediation} remediation @returns {Blocked} */
export function blocked(paths, reason, remediation = RETRY_SETUP) {
  return { kind: 'blocked', reason: `${reason}\nFull step log: ${paths.logFile}`, remediation: [remediation] }
}

/** PATH with Kovo's bin first (colima shells out to limactl and docker); DOCKER_CONFIG keeps `~/.docker` untouched. */
export function kovoEnv(ctx, paths) {
  return { ...ctx.env, PATH: `${paths.bin}:${ctx.env.PATH ?? '/usr/bin:/bin:/usr/sbin:/sbin'}`, DOCKER_CONFIG: paths.dockerConfig }
}
