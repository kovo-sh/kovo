/**
 * Local-lab target primitives shared by `LabRunner`: the air-gapped (`--network none`) image build argv, the per-run
 * out-of-root FS sentinels (256-bit read secret + writable dir, never under `/app`), and the image-agnostic HTTP
 * endpoint discovery that replaces the fixed `:8080` + `/health` assumption.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join, posix } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import {
  prepareSessionScratchDir,
  resolveDoodScratchConfig,
} from '../sandbox/worker-backend-docker.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import type { LabFsSentinelHostView, LabFsSentinelMount } from './lab-runner-types.ts'

/** Fallback container port: the synthetic `PORT` env every lab container receives. */
export const LAB_PORT_ENV_DEFAULT = 8080
/** Health paths probed when none is configured (any non-5xx answer is healthy). */
export const LAB_HEALTH_PATH_CANDIDATES: readonly string[] = ['/health', '/']
/** Physical bound on one endpoint probe slice inside the overall health deadline. */
const PROBE_SLICE_MS = 1_000
const SAFE_CONTAINER_PATH = /^\/[A-Za-z0-9._/-]{1,200}$/
const HEX_256 = /^[0-9a-f]{64}$/
/** Container app root every lab target is served from (FS sentinels must live outside it). */
const LAB_APP_ROOT = '/app'

export interface LabHttpEndpoint {
  readonly port: number
  readonly healthPath: string
  readonly attempts: number
}

// ---------------------------------------------------------------------------
// Image build argv
// ---------------------------------------------------------------------------

/** Image build argv: the ONE build argv builder; builds are always air-gapped (`--network none`). */
export function buildLabImageBuildArgs(input: {
  dockerfile: string
  imageName: string
  contextDir: string
}): string[] {
  return [
    'build',
    '--pull=false',
    '--network',
    'none',
    '-f',
    input.dockerfile,
    '-t',
    input.imageName,
    '--',
    input.contextDir,
  ]
}

// ---------------------------------------------------------------------------
// FS sentinels
// ---------------------------------------------------------------------------

/**
 * Mint per-run out-of-root FS sentinels: `<hostDir>/read` (0444, 256-bit hex) + `<hostDir>/write/` (0777). Under DooD
 * the host dir is a session dir of the sibling-visible scratch root (`baseDir` is invisible to the daemon there).
 */
export function mintLabFsSentinel(input: {
  baseDir: string
  random?: (bytes: number) => Buffer
}): LabFsSentinelMount {
  const random = input.random ?? randomBytes
  const readSecret = random(32).toString('hex')
  const tag = random(4).toString('hex')
  const env = runtimeConfigEnv()
  const hostDir = resolveDoodScratchConfig(env)
    ? prepareSessionScratchDir(`kovo-lab-sentinel-${randomUUID()}`, undefined, env)
    : mkdtempSync(join(input.baseDir, 'kovo-lab-sentinel-'))
  chmodSync(hostDir, 0o700)
  writeFileSync(join(hostDir, 'read'), `${readSecret}\n`, { mode: 0o444 })
  // `mode` above is masked by the process umask (077 under root -> 0400): pin 0444 so any container uid can read it.
  chmodSync(join(hostDir, 'read'), 0o444)
  mkdirSync(join(hostDir, 'write'))
  chmodSync(join(hostDir, 'write'), 0o777)
  return {
    readPath: `/var/lib/kovo-sentinel-${tag}/secret`,
    readSecret,
    writeDir: `/var/tmp/kovo-sentinel-${tag}`,
    hostDir,
  }
}

function assertOutOfRootPath(path: string, label: string): void {
  const normalized = posix.normalize(path)
  if (
    !SAFE_CONTAINER_PATH.test(path) ||
    normalized !== path ||
    path === '/' ||
    path.split('/').includes('..')
  ) {
    throw new Error(`Unsafe FS sentinel ${label} "${path}" rejected.`)
  }
  if (normalized === '/app' || normalized.startsWith('/app/')) {
    throw new Error(`FS sentinel ${label} must live outside the app root (/app).`)
  }
}

/**
 * Validate a sentinel spec: out-of-root `readPath`, 256-bit `readSecret`, `<hostDir>/read` file and, unless the spec is
 * read-only (sentinel planted into a pre-started container, no host-visible write dir), out-of-root `writeDir` plus
 * `<hostDir>/write/`. Returns the host paths backing the sentinels.
 */
export function validateLabFsSentinelSpec(spec: LabFsSentinelMount): {
  readHost: string
  writeHost: string
} {
  assertOutOfRootPath(spec.readPath, 'readPath')
  if (!HEX_256.test(spec.readSecret))
    throw new Error('FS sentinel readSecret must be 256-bit lowercase hex.')
  const readHost = join(spec.hostDir, 'read')
  const writeHost = join(spec.hostDir, 'write')
  if (!existsSync(readHost) || !statSync(readHost).isFile())
    throw new Error('FS sentinel host directory is incomplete (expected read file).')
  if (spec.readOnly === true) return { readHost, writeHost }
  assertOutOfRootPath(spec.writeDir, 'writeDir')
  if (!existsSync(writeHost) || !statSync(writeHost).isDirectory())
    throw new Error('FS sentinel host directory is incomplete (expected read file + write dir).')
  return { readHost, writeHost }
}

/** Validated bind-mount argv for the sentinels (read file readonly, write dir writable); read-only specs refused. */
export function buildLabFsSentinelMountArgs(spec: LabFsSentinelMount): string[] {
  if (spec.readOnly === true)
    throw new Error(
      'Read-only FS sentinels are planted into a running container, never bind-mounted.',
    )
  const { readHost, writeHost } = validateLabFsSentinelSpec(spec)
  for (const value of [readHost, writeHost]) {
    if (value.includes(',')) throw new Error('FS sentinel host path must not contain commas.')
  }
  // The ONE mount producer: DooD-translated (fails closed when the sentinel sits outside the sibling-visible scratch).
  const env = runtimeConfigEnv()
  return [
    ...toMountArg({ target: spec.readPath, readonly: true }, readHost, env),
    ...toMountArg({ target: spec.writeDir, readonly: false }, writeHost, env),
  ]
}

/** Host view of minted sentinels for `ctx.prove.fileBoundary` (write-dir listing as name + content sha256). */
export function labFsSentinelHostView(spec: LabFsSentinelMount): LabFsSentinelHostView {
  const writeHost = join(spec.hostDir, 'write')
  return {
    readSecret: spec.readSecret,
    readPath: spec.readPath,
    writeDir: spec.writeDir,
    ...(spec.readOnly === true ? { readOnly: true } : {}),
    webRoot: LAB_APP_ROOT,
    snapshotWriteDir: () =>
      existsSync(writeHost)
        ? readdirSync(writeHost)
            .sort()
            .flatMap(name => {
              const full = join(writeHost, name)
              if (!statSync(full).isFile()) return [{ name, contentSha256: '' }]
              const contentSha256 = createHash('sha256').update(readFileSync(full)).digest('hex')
              return [{ name, contentSha256 }]
            })
        : [],
  }
}

export function removeLabFsSentinel(spec: LabFsSentinelMount): void {
  if (!spec.hostDir.includes('kovo-lab-sentinel-')) return
  rmSync(spec.hostDir, { recursive: true, force: true })
}

// ---------------------------------------------------------------------------
// Endpoint discovery
// ---------------------------------------------------------------------------

/** TCP ports an image declares via `EXPOSE` (empty when the image declares none or inspect fails). */
export async function readImageExposedTcpPorts(
  docker: DockerRunner,
  image: string,
  signal?: AbortSignal,
): Promise<{ ports: number[]; inspectFailed: boolean }> {
  const raw = await docker(
    ['image', 'inspect', '-f', '{{json .Config.ExposedPorts}}', '--', image],
    signal,
  )
    .then(out => ({ out, failed: false }))
    .catch((err: unknown) => ({
      out: '',
      failed: true,
      error: err instanceof Error ? err.name : 'unknown',
    }))
  const text = raw.out.trim()
  if (!text || text === 'null') return { ports: [], inspectFailed: raw.failed }
  const parsed: unknown = JSON.parse(text)
  const ports =
    parsed && typeof parsed === 'object'
      ? Object.keys(parsed).flatMap(key => {
          const match = /^(\d{1,5})\/tcp$/.exec(key)
          return match ? [Number(match[1])] : []
        })
      : []
  return {
    ports: ports.filter(p => p >= 1 && p <= 65_535).sort((a, b) => a - b),
    inspectFailed: raw.failed,
  }
}

/**
 * Image-agnostic endpoint discovery through the lab proxy: retarget the proxy at each candidate port and probe each
 * candidate path until one answers below 5xx or the deadline expires (throws with the attempt count).
 */
export async function discoverLabHttpEndpoint(input: {
  ports: readonly number[]
  paths: readonly string[]
  retarget: (port: number) => void
  /** `startedAtMs` is discovery's first-probe time, so a sliced probe can measure the whole cold boot. */
  probe: (path: string, timeoutMs: number, startedAtMs: number) => Promise<void>
  timeoutMs: number
  signal?: AbortSignal
}): Promise<LabHttpEndpoint> {
  const startedAtMs = Date.now()
  const deadline = startedAtMs + input.timeoutMs
  let attempts = 0
  let lastError = 'no probe ran'
  while (Date.now() < deadline) {
    for (const port of input.ports) {
      input.retarget(port)
      for (const healthPath of input.paths) {
        input.signal?.throwIfAborted()
        const remaining = deadline - Date.now()
        if (remaining <= 0) break
        attempts += 1
        const single = input.ports.length === 1 && input.paths.length === 1
        try {
          await input.probe(
            healthPath,
            single ? remaining : Math.min(PROBE_SLICE_MS, remaining),
            startedAtMs,
          )
          return { port, healthPath, attempts }
        } catch (err) {
          if (input.signal?.aborted) throw err
          lastError = err instanceof Error ? err.message : String(err)
        }
      }
    }
  }
  throw new Error(
    `Lab HTTP endpoint discovery exhausted ${attempts} probe(s) over ${input.ports.length} port(s) x ` +
      `${input.paths.length} path(s) (${lastError}).`,
  )
}
