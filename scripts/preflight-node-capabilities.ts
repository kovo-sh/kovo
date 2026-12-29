#!/usr/bin/env node
/**
 * Per-node container & Playwright capability preflight ($0 LLM, < 10s): run it on a worker node (locally or over SSH,
 * e.g. `sync-warm-farm.sh --preflight`) BEFORE any long benchmark so host-vs-container permission drift and a missing
 * headless browser fail in seconds instead of 20 minutes into a run.
 *
 * Every check drives the production primitives, never a re-implementation:
 *   A shared  — under umask 0077, `prepareRunSharedDir` + `writeRepoTopologyDocs` + `mkdirShared` / `writeFileAtomic`
 *               write `repo-files.txt`, `repo-tree.md`, `bundles/probe.json`; every entry must be readable by the
 *               container uid 10001 (owner / shared group / other bits). With Docker, the plane is mounted read-only
 *               via `resolveScratchMountArgs` into the worker image as `--user 10001:10001` and every file is `cat`-ed.
 *               `--shared-check-dir <dir>` additionally audits (and, with Docker, mounts) an existing host plane.
 *               Failure code: SHARED_MOUNT_UNREADABLE.
 *   B scratch — `prepareStickyScratchDir` scratch; the container (or, with --no-docker, the host standing in for it)
 *               writes `outputs/turn-1.txt` at 0600, the host spills through `spillOversizedOutput` +
 *               `WorkerScratch.shareWithWorker`, and uid 10001 must read the spill back. Failure: SCRATCH_SPILL_EACCES.
 *   C browser — Playwright `chromium_headless_shell` (or `--playwright-exec`) must exist, launch headless and read
 *               `kovo-preflight-ok` from an ephemeral 127.0.0.1 server. Failure: PLAYWRIGHT_MISSING /
 *               PLAYWRIGHT_LAUNCH_FAILED.
 *   D node    — parity metadata: node version, umask, free disk GB; with Docker the worker image ID and rg/jq/curl
 *               presence inside it (reported, not gated: the runtime image ships no curl by design). Failure:
 *               WORKER_IMAGE_MISSING (image absent or cannot start a shell).
 *   E worker deps — `worker/node_modules/just-bash` must exist in this checkout (`worker/bridge.ts` imports it; a
 *               synced node without it fails `tsc` with TS2307). Failure: WORKER_DEPS_MISSING, remediation
 *               `npm run worker:install`.
 *   F root deps (advisory) — `scripts/lib/pool-sync-deps.mts` parity of root `node_modules` with this checkout's
 *               `package-lock.json`: SHA-256 stamp `node_modules/.kovo-pool-join-lock.sha256` plus every declared
 *               root package installed. Reports `pass` or `drift` (+ reason / missing packages); drift never gates
 *               the exit code (kovo-pool-sync repairs it). An unreadable lockfile / package.json: ROOT_DEPS_UNVERIFIED.
 *   H node pin — the running node must be the `mise.toml` pin (`scripts/lib/node-runtime-pin.mts`): pool hosts and the
 *               train host fail closed when off it (NODE_RUNTIME_MISMATCH, pinned install present) or when the pinned
 *               mise install is missing (NODE_RUNTIME_PIN_MISSING); only GitHub Actions (`GITHUB_ACTIONS=true`) reports
 *               it as a non-gating `drift` warning.
 *   G git     — `git --version` must be >= GIT_MIN_VERSION (2.48.0: relative worktree paths; an older git rejects
 *               `extensions.relativeWorktrees` and bounces worktree repair / the merge gate). Failure: GIT_BELOW_FLOOR.
 *   I snapshot host (advisory) — `checkSnapshotHost` (`packages/cli/src/runtime/vm-artifacts.mjs`): /dev/kvm access and
 *               the SHA-256 of the pinned QEMU, musl socat launcher and guest image. Reports `mode: kvm_snapshot` or a
 *               `drift` with `mode: cold_docker_only` + typed reason; never gates (such a node still runs cold Docker).
 *               A check that cannot read the artifacts: SNAPSHOT_HOST_UNVERIFIED.
 *               `--require-kvm` gates it, for a node that must clone: anything but `pass` is SNAPSHOT_HOST_REQUIRED.
 *
 * Usage: node scripts/preflight-node-capabilities.ts [--json] [--no-docker] [--no-browser] [--require-kvm]
 *          [--playwright-exec <path>] [--shared-check-dir <dir>]
 *        node scripts/preflight-node-capabilities.ts --print-headless-shell-dir | --print-git-min
 *   --print-headless-shell-dir  Print the pinned `chromium_headless_shell-<rev>` dir name (sync-warm-farm parity).
 *   --print-git-min             Print GIT_MIN_VERSION (pool-join.sh parity: one floor for both preflights).
 * Env:   KOVO_WORKER_IMAGE (default kovo-worker:v4), KOVO_TMPDIR (probe scratch root, default ~/.cache/kovo/tmp),
 *        PLAYWRIGHT_BROWSERS_PATH (browser cache, default ~/.cache/ms-playwright).
 * Exit:  0 every enabled check passed, 1 any check failed, 2 usage error.
 *
 * Defensive QA tooling: temp dirs only, benign canary contents, loopback-only HTTP, container `--network none`.
 */
import { spawnSync } from 'node:child_process'
import {
  accessSync,
  constants,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statfsSync,
  writeFileSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import type { AddressInfo } from 'node:net'
import type { Browser } from 'playwright-core'
import { dirname, join, relative, resolve } from 'node:path'
import * as fsPromises from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../src/server/core/scratch/shared-plane-files.ts'
import { writeRepoTopologyDocs } from '../src/server/discovery/repo-topology.ts'
import {
  spillOversizedOutput,
  type SpillScratch,
} from '../src/server/engine/coding-swarm/spill-output.ts'
import type { VmArch } from '../src/server/runtime/lab/sandbox-rule-vm.ts'
import { resolveWorkerSharedGid } from '../src/server/runtime/sandbox/worker-backend-docker.ts'
import {
  ensureWorkerReadablePath,
  prepareRunSharedDir,
  prepareStickyScratchDir,
  resolveScratchMountArgs,
  WORKER_SCRATCH_MOUNT_TARGET,
  WORKER_SHARED_MOUNT_TARGET,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { guestImageGaps } from './lib/guest-image-gaps.mts'
import type { SnapshotGap } from './lib/guest-image-gaps.mts'
import { checkNodePin, hostPinVerdict, processRuntime } from './lib/node-runtime-pin.mts'

const SCHEMA = 'kovo.preflight-node-capabilities/v1'
/** The checkout this script ships in: `worker/` deps are checked here (remote runs `cd <repo> && node scripts/...`). */
const CHECKOUT_ROOT = resolve(import.meta.dirname, '..')
/** `worker/bridge.ts` imports it; kovo-pool-sync / pool-join install `worker/node_modules` when it is absent. */
const WORKER_DEPS_SENTINEL = join('worker', 'node_modules', 'just-bash')
const WORKER_UID = 10001
const BROWSER_OK_TEXT = 'kovo-preflight-ok'
const BROWSER_DEADLINE_MS = 8_000
const DOCKER_DEADLINE_MS = 30_000
/** Relative worktree paths (`extensions.relativeWorktrees`) landed in git 2.48; older git refuses such repos. */
const GIT_MIN_VERSION = '2.48.0'
const GIT_DEADLINE_MS = 10_000
const USAGE =
  'usage: node scripts/preflight-node-capabilities.ts [--json] [--no-docker] [--no-browser] [--require-kvm] ' +
  '[--playwright-exec <path>] [--shared-check-dir <dir>] | --print-headless-shell-dir | --print-git-min'

interface Options {
  json: boolean
  docker: boolean
  browser: boolean
  requireKvm: boolean
  printHeadlessShellDir: boolean
  printGitMin: boolean
  playwrightExec: string | null
  sharedCheckDir: string | null
}
type FailCode =
  | 'SHARED_MOUNT_UNREADABLE'
  | 'SCRATCH_SPILL_EACCES'
  | 'PLAYWRIGHT_MISSING'
  | 'PLAYWRIGHT_LAUNCH_FAILED'
  | 'WORKER_IMAGE_MISSING'
  | 'WORKER_DEPS_MISSING'
  | 'ROOT_DEPS_UNVERIFIED'
  | 'GIT_BELOW_FLOOR'
  | 'NODE_RUNTIME_MISMATCH'
  | 'NODE_RUNTIME_PIN_MISSING'
  | 'SNAPSHOT_HOST_UNVERIFIED'
  | 'SNAPSHOT_HOST_REQUIRED'
type Check =
  | ({ readonly status: 'pass' } & Readonly<Record<string, unknown>>)
  | ({ readonly status: 'fail'; readonly code: FailCode; readonly detail: string } & Readonly<
      Record<string, unknown>
    >)
  | { readonly status: 'skipped'; readonly reason: string }
  | ({ readonly status: 'drift'; readonly reason: string; readonly detail: string } & Readonly<
      Record<string, unknown>
    >)
type CheckName =
  | 'shared'
  | 'scratch'
  | 'browser'
  | 'node'
  | 'nodePin'
  | 'git'
  | 'workerDeps'
  | 'rootDeps'
  | 'snapshotHost'
interface Ctx extends Options {
  readonly tmpRoot: string
  readonly image: string
  readonly sharedGid: number | null
  readonly imageId: string | null
  readonly imageDetail: string
  readonly umask: number
  readonly runRoot: string
  readonly cleanups: Array<() => void>
}
interface DockerResult {
  readonly ok: boolean
  readonly status: number | null
  readonly stdout: string
  readonly detail: string
}

function parseArgs(argv: readonly string[]): Options {
  const opts: Options = {
    json: false,
    docker: true,
    browser: true,
    requireKvm: false,
    printHeadlessShellDir: false,
    printGitMin: false,
    playwrightExec: null,
    sharedCheckDir: null,
  }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} requires a value`)
    return v
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--json') opts.json = true
    else if (a === '--no-docker') opts.docker = false
    else if (a === '--no-browser') opts.browser = false
    else if (a === '--require-kvm') opts.requireKvm = true
    else if (a === '--print-headless-shell-dir') opts.printHeadlessShellDir = true
    else if (a === '--print-git-min') opts.printGitMin = true
    else if (a === '--playwright-exec') opts.playwrightExec = value(i++, a)
    else if (a === '--shared-check-dir') opts.sharedCheckDir = resolve(value(i++, a))
    else throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

const pass = (extra: Record<string, unknown> = {}): Check => ({ ...extra, status: 'pass' })
const fail = (code: FailCode, detail: string, extra: Record<string, unknown> = {}): Check => ({
  ...extra,
  status: 'fail',
  code,
  detail,
})
const skipped = (reason: string): Check => ({ status: 'skipped', reason })
const errText = (e: unknown): string => (e instanceof Error ? e.message : String(e))

/** Can container uid 10001 (with `--group-add <sharedGid>`) read this entry (dirs: read + traverse)? */
function workerCanRead(st: Stats, sharedGid: number | null): boolean {
  const need = st.isDirectory() ? 0o5 : 0o4
  const bits =
    st.uid === WORKER_UID
      ? (st.mode >> 6) & 0o7
      : st.gid === WORKER_UID || st.gid === sharedGid
        ? (st.mode >> 3) & 0o7
        : st.mode & 0o7
  return (bits & need) === need
}

/** Every entry at/below `root` uid 10001 cannot read, as `relpath (mode 0NNN uid:gid)`. Symlinks are refused. */
function unreadableEntries(root: string, sharedGid: number | null): string[] {
  const bad: string[] = []
  const visit = (p: string, rel: string): void => {
    const st = lstatSync(p)
    const mode = (st.mode & 0o7777).toString(8).padStart(4, '0')
    if (st.isSymbolicLink()) bad.push(`${rel} (symlink)`)
    else if (!workerCanRead(st, sharedGid)) bad.push(`${rel} (mode ${mode} ${st.uid}:${st.gid})`)
    if (st.isDirectory())
      for (const name of readdirSync(p).sort()) visit(join(p, name), join(rel, name))
  }
  visit(root, '.')
  return bad
}

function docker(args: readonly string[]): DockerResult {
  const r = spawnSync('docker', args, { encoding: 'utf8', timeout: DOCKER_DEADLINE_MS })
  const detail = (r.error ? errText(r.error) : r.stderr || r.stdout || '')
    .trim()
    .split('\n')
    .slice(-3)
    .join(' | ')
  return { ok: r.status === 0 && !r.error, status: r.status, stdout: r.stdout ?? '', detail }
}

/** One throwaway worker-image shell with the production hardening flags (`workerContainerCreateArgs`). */
function workerShell(ctx: Ctx, mountArgs: readonly string[], script: string): DockerResult {
  return docker([
    'run',
    '--rm',
    '--pull',
    'never',
    '--network',
    'none',
    '--user',
    `${WORKER_UID}:${WORKER_UID}`,
    ...(ctx.sharedGid !== null ? ['--group-add', String(ctx.sharedGid)] : []),
    '--read-only',
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    ...mountArgs,
    '--entrypoint',
    'sh',
    ctx.image,
    '-c',
    script,
  ])
}

const CAT_SHARED = `find ${WORKER_SHARED_MOUNT_TARGET} -type f -exec cat {} + >/dev/null`

function checkShared(ctx: Ctx): Check {
  const { sharedDir, cleanup } = prepareRunSharedDir(process.env, ctx.runRoot)
  ctx.cleanups.push(cleanup)
  writeRepoTopologyDocs(
    {
      repoFiles: 'src/index.ts\n',
      repoTree: '# repo tree\n- src/index.ts\n',
    },
    sharedDir,
  )
  mkdirShared(join(sharedDir, 'bundles'))
  writeFileAtomic(
    join(sharedDir, 'bundles', 'probe.json'),
    '{"probe":"kovo-preflight"}\n',
    SHARED_FILE_MODE,
  )
  const planes = [{ label: 'probe', dir: sharedDir }]
  if (ctx.sharedCheckDir !== null) planes.push({ label: 'audit', dir: ctx.sharedCheckDir })
  for (const plane of planes) {
    const bad = unreadableEntries(plane.dir, ctx.sharedGid)
    if (bad.length > 0)
      return fail(
        'SHARED_MOUNT_UNREADABLE',
        `${plane.label}: uid ${WORKER_UID} cannot read ${bad.join(', ')}`,
      )
  }
  if (!ctx.docker) return pass({ container: 'skipped (--no-docker)' })
  if (!ctx.imageId) return skipped('worker image missing')
  for (const plane of planes) {
    let mountArgs: string[]
    try {
      mountArgs = resolveScratchMountArgs({ sharedDir: plane.dir }, process.env, ctx.sharedGid)
    } catch (e) {
      return fail('SHARED_MOUNT_UNREADABLE', `${plane.label}: mount refused: ${errText(e)}`)
    }
    const r = workerShell(ctx, mountArgs, CAT_SHARED)
    if (!r.ok)
      return fail(
        'SHARED_MOUNT_UNREADABLE',
        `${plane.label}: container cat rc=${r.status}: ${r.detail}`,
      )
  }
  return pass({ container: 'read' })
}

async function checkScratch(ctx: Ctx): Promise<Check> {
  const { scratchDir, cleanup } = prepareStickyScratchDir(process.env, ctx.runRoot)
  ctx.cleanups.push(cleanup)
  const outputs = join(scratchDir, 'outputs')
  const mountArgs =
    ctx.docker && ctx.imageId
      ? resolveScratchMountArgs({ scratchDir }, process.env, ctx.sharedGid)
      : []
  const target = `${WORKER_SCRATCH_MOUNT_TARGET}/outputs`
  if (mountArgs.length > 0) {
    const w = workerShell(
      ctx,
      mountArgs,
      `umask 077 && printf turn-1 > ${target}/turn-1.txt && chmod 600 ${target}/turn-1.txt`,
    )
    if (!w.ok)
      return fail(
        'SCRATCH_SPILL_EACCES',
        `container write of outputs/turn-1.txt rc=${w.status}: ${w.detail}`,
      )
  } else {
    writeFileSync(join(outputs, 'turn-1.txt'), 'turn-1', { mode: 0o600, flag: 'wx' })
  }
  // The `WorkerScratch` share seam for a mounted workspace: every spilled path goes through ensureWorkerReadablePath.
  const scratch: SpillScratch = {
    shareWithWorker: (...paths) => paths.forEach(p => ensureWorkerReadablePath(p, scratchDir)),
    shown: p => join(WORKER_SCRATCH_MOUNT_TARGET, relative(scratchDir, p)),
  }
  const spillPath = join(outputs, 'host-spill-1.txt')
  const outcome = await spillOversizedOutput({
    buf: Buffer.from('kovo-preflight-spill\n'.repeat(64)),
    inlineMax: 64,
    path: spillPath,
    shareDirs: [outputs],
    scratch,
  })
  if (outcome.kind === 'failed')
    return fail('SCRATCH_SPILL_EACCES', `host spill failed: ${outcome.code}`)
  const bad = unreadableEntries(scratchDir, ctx.sharedGid).filter(
    e => !e.startsWith('outputs/turn-1.txt'),
  )
  if (bad.length > 0)
    return fail('SCRATCH_SPILL_EACCES', `uid ${WORKER_UID} cannot read ${bad.join(', ')}`)
  if (mountArgs.length === 0)
    return pass({
      container: ctx.docker ? 'skipped (worker image missing)' : 'skipped (--no-docker)',
    })
  const r = workerShell(ctx, mountArgs, `cat ${target}/host-spill-1.txt >/dev/null`)
  if (!r.ok)
    return fail('SCRATCH_SPILL_EACCES', `container read of host spill rc=${r.status}: ${r.detail}`)
  return pass({ container: 'round-trip' })
}

/** `chromium_headless_shell-<rev>` pinned by the installed playwright-core (`browsers.json`). */
function headlessShellDirName(): string {
  const require = createRequire(import.meta.url)
  const pkg = require.resolve('playwright-core/package.json')
  const manifest: unknown = JSON.parse(readFileSync(join(dirname(pkg), 'browsers.json'), 'utf8'))
  const browsers =
    typeof manifest === 'object' && manifest !== null && 'browsers' in manifest
      ? manifest.browsers
      : null
  const entry = Array.isArray(browsers)
    ? browsers.find(
        (b: { name?: unknown; revision?: unknown }) => b.name === 'chromium-headless-shell',
      )
    : undefined
  if (!entry || typeof entry.revision !== 'string')
    throw new Error('playwright-core browsers.json lacks chromium-headless-shell')
  return `chromium_headless_shell-${entry.revision}`
}

function resolveHeadlessShell(override: string | null): string {
  if (override !== null) return resolve(override)
  const root =
    process.env.PLAYWRIGHT_BROWSERS_PATH?.trim() || join(homedir(), '.cache', 'ms-playwright')
  const dir = join(root, headlessShellDirName())
  const hit = existsSync(dir)
    ? readdirSync(dir)
        .map(n => join(dir, n, 'chrome-headless-shell'))
        .find(p => existsSync(p))
    : undefined
  return hit ?? join(dir, '<platform>', 'chrome-headless-shell')
}

async function checkBrowser(ctx: Ctx): Promise<Check> {
  let exec: string | undefined
  try {
    exec = resolveHeadlessShell(ctx.playwrightExec)
    accessSync(exec, constants.X_OK)
  } catch (e) {
    return fail('PLAYWRIGHT_MISSING', `${exec ?? 'chromium_headless_shell'}: ${errText(e)}`)
  }
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<html><body>${BROWSER_OK_TEXT}</body></html>`)
  })
  let browser: Browser | undefined
  try {
    await new Promise<void>((ok, ko) => server.once('error', ko).listen(0, '127.0.0.1', ok))
    const { chromium } = await import('playwright-core')
    browser = await chromium.launch({
      headless: true,
      executablePath: exec,
      timeout: BROWSER_DEADLINE_MS,
    })
    const page = await browser.newPage()
    await page.goto(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`, {
      timeout: BROWSER_DEADLINE_MS,
    })
    const text = (await page.textContent('body', { timeout: BROWSER_DEADLINE_MS }))?.trim()
    if (text !== BROWSER_OK_TEXT)
      return fail('PLAYWRIGHT_LAUNCH_FAILED', `unexpected body text: ${JSON.stringify(text)}`)
    return pass({ executable: exec })
  } catch (e) {
    return fail('PLAYWRIGHT_LAUNCH_FAILED', errText(e).split('\n')[0] ?? '')
  } finally {
    await browser?.close()
    server.close()
  }
}

function checkNode(ctx: Ctx): Check {
  const fs = statfsSync(ctx.tmpRoot)
  const meta = {
    node: process.version,
    umask: ctx.umask.toString(8).padStart(4, '0'),
    uid: process.getuid?.() ?? null,
    sharedGid: ctx.sharedGid,
    freeDiskGb: Math.round(((fs.bavail * fs.bsize) / 1e9) * 10) / 10,
  }
  if (!ctx.docker) return pass(meta)
  if (!ctx.imageId) return fail('WORKER_IMAGE_MISSING', `${ctx.image}: ${ctx.imageDetail}`, meta)
  const r = workerShell(
    ctx,
    [],
    'for t in rg jq curl; do command -v "$t" >/dev/null && echo "$t"; done; true',
  )
  if (!r.ok)
    return fail('WORKER_IMAGE_MISSING', `${ctx.image} tool probe rc=${r.status}: ${r.detail}`, meta)
  const found = new Set(r.stdout.split('\n').filter(Boolean))
  const tools = {
    image: ctx.image,
    imageId: ctx.imageId,
    ...meta,
    tools: Object.fromEntries(['rg', 'jq', 'curl'].map(t => [t, found.has(t)])),
  }
  return pass(tools)
}

/** Numeric `a.b.c` comparison (missing parts are 0); negative when `a` sorts below `b`. */
function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map(Number)
  const pb = b.split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0)
    if (d !== 0) return d
  }
  return 0
}

/** `git --version` >= GIT_MIN_VERSION; a missing or unparseable git fails closed (never a silent pass). */
function checkGit(): Check {
  const r = spawnSync('git', ['--version'], { encoding: 'utf8', timeout: GIT_DEADLINE_MS })
  const fix = `remediation: upgrade git to >= ${GIT_MIN_VERSION} (relative worktree paths)`
  if (r.error || r.status !== 0) {
    const why = r.error ? errText(r.error) : `rc=${r.status} ${(r.stderr ?? '').trim()}`
    return fail('GIT_BELOW_FLOOR', `git --version failed: ${why}; ${fix}`, { min: GIT_MIN_VERSION })
  }
  const version = /^git version (\d+\.\d+(?:\.\d+)?)/.exec(r.stdout.trim())?.[1] ?? null
  const meta = { git: version, min: GIT_MIN_VERSION }
  if (version === null)
    return fail('GIT_BELOW_FLOOR', `unparseable git --version: ${r.stdout.trim()}; ${fix}`, meta)
  if (compareVersions(version, GIT_MIN_VERSION) < 0)
    return fail('GIT_BELOW_FLOOR', `git ${version} < ${GIT_MIN_VERSION}; ${fix}`, meta)
  return pass(meta)
}

/** The running node against the `mise.toml` pin: fail closed off it, except a warning-only GitHub Actions runner. */
function checkNodeRuntimePin(): Check {
  const runtime = processRuntime()
  const v = hostPinVerdict(checkNodePin(runtime), process.env)
  const meta = {
    node: runtime.version,
    execPath: runtime.execPath,
    miseDataDir: runtime.miseDataDir,
  }
  switch (v.kind) {
    case 'pinned':
      return pass(meta)
    case 'warn':
      return {
        status: 'drift',
        reason: 'pin_unenforced',
        detail: `${v.line} (GITHUB_ACTIONS)`,
        ...meta,
      }
    case 'fail':
      return v.reason === 'mismatch'
        ? fail(
            'NODE_RUNTIME_MISMATCH',
            `${v.line}; remediation: run under the pinned mise node`,
            meta,
          )
        : fail('NODE_RUNTIME_PIN_MISSING', `${v.line}; remediation: mise install node`, meta)
    default:
      return v satisfies never
  }
}

/** Fast (one stat): the checkout's `worker/node_modules` must hold the deps `worker/bridge.ts` compiles against. */
function checkWorkerDeps(): Check {
  const sentinel = join(CHECKOUT_ROOT, WORKER_DEPS_SENTINEL)
  if (existsSync(sentinel)) return pass({ path: WORKER_DEPS_SENTINEL })
  return fail(
    'WORKER_DEPS_MISSING',
    `${WORKER_DEPS_SENTINEL} missing in ${CHECKOUT_ROOT} (worker/bridge.ts fails tsc TS2307); ` +
      'remediation: npm run worker:install',
  )
}

/** Advisory root `node_modules` parity (never gates the exit code; kovo-pool-sync / `npm ci` repair drift). */
async function checkRootDeps(): Promise<Check> {
  // Lazy import: a checkout (or fixture) without the helper skips this advisory check, naming why; others still run.
  const helper = './lib/pool-sync-deps.mts'
  if (!existsSync(join(import.meta.dirname, helper)))
    return skipped(`${helper} absent in this checkout`)
  const deps = await import('./lib/pool-sync-deps.mts')
  const requiredSentinels = deps.declaredRootPackages(CHECKOUT_ROOT)
  const parity = deps.checkRootDepsParity({
    repoDir: CHECKOUT_ROOT,
    expectedHash: null,
    requiredSentinels,
  })
  if (parity.status === 'pass') return pass({ hash: parity.hash, sentinels: parity.sentinels })
  const missing = parity.missing.length ? ` (missing: ${parity.missing.join(', ')})` : ''
  const fix = deps.isRepairableDrift(parity.reason)
    ? 'remediation: node scripts/kovo-pool-sync.mjs (pool nodes) or npm ci --ignore-scripts'
    : 'remediation: sync the checkout (lockfile drift)'
  return {
    status: 'drift',
    reason: parity.reason,
    detail: `${parity.reason}${missing} in ${CHECKOUT_ROOT}; ${fix}`,
    hash: parity.hash,
    missing: parity.missing,
  }
}

/** The `packages/cli` surface used here (plain JS outside this project's `tsc` scope). */
type SnapshotHostReadiness =
  | { readonly kind: 'kvm_snapshot'; readonly host: { readonly arch: VmArch } }
  | {
      readonly kind: 'cold_docker_only'
      readonly reason: string
      readonly gaps: readonly SnapshotGap[]
    }
interface VmArtifactsModule {
  checkSnapshotHost(
    ctx: { readonly fs: typeof fsPromises },
    opts: { readonly kovoHome: string },
  ): Promise<SnapshotHostReadiness>
}

/** Advisory: can this node fork KVM snapshots from the pinned artifacts, or only start cold Docker containers? */
async function checkSnapshotHostReadiness(): Promise<Check> {
  const rel = join('packages', 'cli', 'src', 'runtime', 'vm-artifacts.mjs')
  const path = join(CHECKOUT_ROOT, rel)
  if (!existsSync(path)) return skipped(`${rel} absent in this checkout`)
  const vm = (await import(pathToFileURL(path).href)) as VmArtifactsModule
  const kovoHome = join(homedir(), '.kovo')
  const r = await vm.checkSnapshotHost({ fs: fsPromises }, { kovoHome })
  switch (r.kind) {
    case 'kvm_snapshot': {
      const gaps = await guestImageGaps(kovoHome, r.host.arch)
      const [gap] = gaps
      if (gap === undefined) return pass({ mode: r.kind })
      return { status: 'drift', mode: 'cold_docker_only', ...gap, gaps }
    }
    case 'cold_docker_only':
      return {
        status: 'drift',
        mode: r.kind,
        reason: r.reason,
        detail:
          `${r.kind}: ${r.gaps.map(g => `${g.reason} (${g.detail})`).join(', ')}; ` +
          'remediation: bash scripts/pool-join.sh --unpack-snapshot-host (bundle), kvm group membership (/dev/kvm)',
        gaps: r.gaps,
      }
    default:
      return r satisfies never
  }
}

/** `check` on a node that must clone: no advisory drift or skip stands in for a cloning host. */
function requiredSnapshotHost(check: Check): Check {
  switch (check.status) {
    case 'pass':
    case 'fail':
      return check
    case 'drift':
      return fail('SNAPSHOT_HOST_REQUIRED', check.detail, { reason: check.reason })
    case 'skipped':
      return fail('SNAPSHOT_HOST_REQUIRED', check.reason)
    default:
      return check satisfies never
  }
}

/** A check that throws fails closed under its own code (never an uncaught crash, never a silent pass). */
const THROW_CODE: Readonly<Record<CheckName, FailCode>> = {
  shared: 'SHARED_MOUNT_UNREADABLE',
  scratch: 'SCRATCH_SPILL_EACCES',
  browser: 'PLAYWRIGHT_LAUNCH_FAILED',
  node: 'WORKER_IMAGE_MISSING',
  nodePin: 'NODE_RUNTIME_PIN_MISSING',
  git: 'GIT_BELOW_FLOOR',
  workerDeps: 'WORKER_DEPS_MISSING',
  rootDeps: 'ROOT_DEPS_UNVERIFIED',
  snapshotHost: 'SNAPSHOT_HOST_UNVERIFIED',
}
async function guarded(name: CheckName, fn: () => Check | Promise<Check>): Promise<Check> {
  try {
    return await fn()
  } catch (e) {
    return fail(THROW_CODE[name], errText(e))
  }
}

async function main(argv: readonly string[]): Promise<number> {
  let opts: Options
  try {
    opts = parseArgs(argv)
  } catch (e) {
    process.stderr.write(`preflight-node-capabilities: ${errText(e)}\n${USAGE}\n`)
    return 2
  }
  if (opts.printHeadlessShellDir) {
    process.stdout.write(`${headlessShellDirName()}\n`)
    return 0
  }
  if (opts.printGitMin) {
    process.stdout.write(`${GIT_MIN_VERSION}\n`)
    return 0
  }
  const started = Date.now()
  const tmpRoot = resolve(
    process.env.KOVO_TMPDIR?.trim() || join(homedir(), '.cache', 'kovo', 'tmp'),
  )
  mkdirSync(tmpRoot, { recursive: true })
  const image = process.env.KOVO_WORKER_IMAGE?.trim() || 'kovo-worker:v4'
  const inspect = opts.docker ? docker(['image', 'inspect', '--format', '{{.Id}}', image]) : null
  const runRoot = mkdtempSync(join(tmpRoot, 'kovo-preflight-'))
  const umask = process.umask(0o077)
  const ctx: Ctx = {
    ...opts,
    tmpRoot,
    image,
    sharedGid: resolveWorkerSharedGid(process.env),
    imageId: inspect?.ok ? inspect.stdout.trim() : null,
    imageDetail: inspect?.detail ?? '',
    umask,
    runRoot,
    cleanups: [],
  }
  const checks: Partial<Record<CheckName, Check>> = {}
  let cleanupError: string | null = null
  try {
    checks.shared = await guarded('shared', () => checkShared(ctx))
    checks.scratch = await guarded('scratch', () => checkScratch(ctx))
  } finally {
    process.umask(ctx.umask)
    try {
      for (const cleanup of ctx.cleanups) cleanup()
      rmSync(ctx.runRoot, { recursive: true, force: true })
    } catch (e) {
      cleanupError = `${relative(tmpRoot, ctx.runRoot)}: ${errText(e)}`
    }
  }
  checks.browser = opts.browser
    ? await guarded('browser', () => checkBrowser(ctx))
    : skipped('--no-browser')
  checks.node = await guarded('node', () => checkNode(ctx))
  checks.nodePin = await guarded('nodePin', checkNodeRuntimePin)
  checks.git = await guarded('git', checkGit)
  checks.workerDeps = await guarded('workerDeps', checkWorkerDeps)
  checks.rootDeps = await guarded('rootDeps', checkRootDeps)
  const snapshotHost = await guarded('snapshotHost', checkSnapshotHostReadiness)
  checks.snapshotHost = opts.requireKvm ? requiredSnapshotHost(snapshotHost) : snapshotHost
  const codes = Object.values(checks).flatMap(c => (c.status === 'fail' ? [c.code] : []))
  const ok = codes.length === 0
  const report = {
    schema: SCHEMA,
    ok,
    codes,
    checks,
    cleanupError,
    elapsedMs: Date.now() - started,
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report)}\n`)
  else {
    for (const [name, c] of Object.entries(checks)) {
      const why =
        c.status === 'fail'
          ? ` ${c.code}: ${c.detail}`
          : c.status === 'skipped'
            ? ` (${c.reason})`
            : c.status === 'drift'
              ? ` ${c.detail}`
              : ''
      process.stdout.write(`preflight-node-capabilities: ${name} ${c.status.toUpperCase()}${why}\n`)
    }
    if (cleanupError)
      process.stdout.write(`preflight-node-capabilities: cleanup WARN ${cleanupError}\n`)
    process.stdout.write(
      `preflight-node-capabilities: ${ok ? 'PASS' : `FAIL ${codes.join(',')}`} ${report.elapsedMs}ms\n`,
    )
  }
  return ok ? 0 : 1
}

process.exitCode = await main(process.argv.slice(2))
