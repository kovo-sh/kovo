/**
 * R2-22 regression & invariant guard suite:
 *   1. PR-22a — Single authoritative `src/server/chromium-launch.ts`, duplicate exported-name
 *      static guard, and Playwright loader non-MODULE_NOT_FOUND rethrow contract.
 *   2. PR-22b — Worker RPC & IPC mount permission hardening (M-8 / L-7): zero world-readable
 *      (`0o444`) or world-writable (`0o666`/`0o777`) worker token/context/socket/IPC modes,
 *      group-scoped `0o750`/`0o770`/`0o640`/`0o660` paired with `--group-add <hostGid>` (never 0),
 *      and strictly owner-only `0o700`/`0o600` under UID `10001`.
 *   3. PR-22c — Warn-only function-length & file-growth ratchet (`scripts/check-function-growth.ts`).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_MAX_FN_LINES, runFunctionGrowthCheck } from '../scripts/check-function-growth.ts'
import { expandPathAliases, loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import * as browserSessionAuth from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  buildChromiumLaunchArgs,
  buildPlaywrightChromiumLaunchOptions,
  formatChromiumSandboxError,
  isInsecureNoSandboxEnabled,
  loadPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import * as personaAuth from '../src/server/boundary/auth/persona-auth.ts'
import * as scopedBrowser from '../src/server/boundary/browser/scoped-browser.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  LinuxWorkerBackend,
  ensureRpcMountReadable,
  resolveWorkerSharedGid,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SERVER_DIR = join(REPO_ROOT, 'src', 'server')
// W1-A: source-text guards follow `scripts/path-moves.json` to each module's canonical location.
const MOVE_LEDGER = loadRepoMoveLedger(REPO_ROOT)
/** `src/server`-relative canonical path of a legacy flat `src/server/<name>` module. */
function canonicalServerRel(name: string): string {
  return resolveCanonicalPath(`src/server/${name}`, MOVE_LEDGER).slice('src/server/'.length)
}
/** Every `src/server/**` `.ts` file (recursive, `src/server`-relative POSIX paths, sorted). */
function walkServerTsRel(dir = SERVER_DIR, prefix = ''): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) out.push(...walkServerTsRel(join(dir, entry.name), `${prefix}${entry.name}/`))
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) out.push(`${prefix}${entry.name}`)
  }
  return out.sort()
}
const CHROMIUM_LAUNCH_REL = canonicalServerRel('chromium-launch.ts')

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
}

// ---------------------------------------------------------------------------
// 1. PR-22a: Single Chromium launch module + duplicate exported-name guard
// ---------------------------------------------------------------------------

test('PR-22a static guard: single authoritative chromium-launch.ts with zero duplicate definitions across src/server', () => {
  const serverFiles = walkServerTsRel()

  const insecureDefFiles: string[] = []
  const webrtcFlagFiles: string[] = []
  const chromiumLaunchCallFiles: string[] = []
  const dynamicPlaywrightLoaderFiles: string[] = []

  // Also enforce zero duplicate exported function declarations of shared chromium/sandbox primitives.
  const exportedFnLocations = new Map<string, string[]>()
  const WATCHED_SHARED_EXPORTS = new Set([
    'isInsecureNoSandboxEnabled',
    'isChromiumSandboxFailure',
    'formatChromiumSandboxError',
    'loadPlaywrightChromium',
    'launchPlaywrightChromium',
    'buildChromiumLaunchArgs',
    'buildChromiumResolverRules',
    'buildPlaywrightChromiumLaunchOptions',
  ])

  for (const name of serverFiles) {
    const src = stripComments(readFileSync(join(SERVER_DIR, name), 'utf8'))
    if (/export\s+(?:async\s+)?function\s+isInsecureNoSandboxEnabled\b/.test(src)) {
      insecureDefFiles.push(name)
    }
    if (src.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp')) {
      webrtcFlagFiles.push(name)
    }
    if (/\bchromium\.launch\s*\(/.test(src)) {
      chromiumLaunchCallFiles.push(name)
    }
    if (src.includes("'playwright-core'") || src.includes('"playwright-core"')) {
      dynamicPlaywrightLoaderFiles.push(name)
    }
    for (const m of src.matchAll(/^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/gm)) {
      const fnName = m[1]!
      if (WATCHED_SHARED_EXPORTS.has(fnName)) {
        const list = exportedFnLocations.get(fnName) ?? []
        list.push(name)
        exportedFnLocations.set(fnName, list)
      }
    }
  }

  assert.deepEqual(insecureDefFiles, [CHROMIUM_LAUNCH_REL], 'isInsecureNoSandboxEnabled must be defined ONLY in chromium-launch.ts')
  assert.deepEqual(webrtcFlagFiles, [CHROMIUM_LAUNCH_REL], 'Chromium launch flags must be assembled ONLY in chromium-launch.ts')
  assert.deepEqual(chromiumLaunchCallFiles, [CHROMIUM_LAUNCH_REL], 'chromium.launch() must be called ONLY in chromium-launch.ts')
  assert.deepEqual(dynamicPlaywrightLoaderFiles, [CHROMIUM_LAUNCH_REL], 'Dynamic playwright-core loading must live ONLY in chromium-launch.ts')

  for (const [fnName, files] of exportedFnLocations) {
    assert.deepEqual(files, [CHROMIUM_LAUNCH_REL], `Exported function ${fnName} must not be duplicated (found in: ${files.join(', ')})`)
  }

  // Ensure the three browser entrypoints all import from the single chromium launch module and have zero bare catch around Playwright.
  // (W1-A + W1-D: from each caller's canonical location in scripts/path-moves.json, the specifier may name the canonical launch module or its D3=A shim.)
  const launchAliases = expandPathAliases(`src/server/${CHROMIUM_LAUNCH_REL}`, MOVE_LEDGER)
  for (const caller of ['persona-auth.ts', 'browser-session-auth.ts', 'scoped-browser.ts']) {
    const callerRel = canonicalServerRel(caller)
    const src = readFileSync(join(SERVER_DIR, callerRel), 'utf8')
    const specifiers = launchAliases.map(alias => {
      const rel = relative(dirname(join(REPO_ROOT, 'src', 'server', callerRel)), join(REPO_ROOT, alias)).replace(/\\/g, '/')
      return (rel.startsWith('.') ? rel : `./${rel}`).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    })
    const launchImportRe = new RegExp(`from\\s+['"](?:${specifiers.join('|')})['"]`)
    assert.match(src, launchImportRe, `${caller} (${callerRel}) must import from the single chromium-launch module`)
  }

  const chromiumLaunchSrc = readFileSync(join(SERVER_DIR, CHROMIUM_LAUNCH_REL), 'utf8')
  assert.equal(/catch\s*\{/.test(chromiumLaunchSrc), false, 'chromium-launch.ts must never use a bare catch {}')
  assert.match(chromiumLaunchSrc, /ERR_MODULE_NOT_FOUND/, 'loadPlaywrightChromium must filter strictly on MODULE_NOT_FOUND')
})

test('PR-22a: loadPlaywrightChromium falls back ONLY on MODULE_NOT_FOUND and rethrows real errors', async () => {
  const coreLauncher = { launch: async () => ({ id: 'core' }) }
  const testLauncher = { launch: async () => ({ id: 'test' }) }

  // 1. Prefers playwright-core when present.
  const calls1: string[] = []
  const res1 = await loadPlaywrightChromium({
    importModule: async specifier => {
      calls1.push(specifier)
      if (specifier === 'playwright-core') return { chromium: coreLauncher }
      return { chromium: testLauncher }
    },
  })
  assert.equal(res1, coreLauncher)
  assert.deepEqual(calls1, ['playwright-core'])

  // 2. Falls back to @playwright/test on ERR_MODULE_NOT_FOUND and MODULE_NOT_FOUND.
  for (const code of ['ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND']) {
    const calls: string[] = []
    const res = await loadPlaywrightChromium({
      importModule: async specifier => {
        calls.push(specifier)
        if (specifier === 'playwright-core') {
          const err = Object.assign(new Error(`Cannot find package '${specifier}'`), { code })
          throw err
        }
        return { chromium: testLauncher }
      },
    })
    assert.equal(res, testLauncher)
    assert.deepEqual(calls, ['playwright-core', '@playwright/test'])
  }

  // 3. Rethrows real runtime / permission / syntax errors without falling back.
  for (const err of [
    Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' }),
    new SyntaxError('Unexpected token in playwright-core'),
    new Error('Native dependency failed to load'),
  ]) {
    const calls: string[] = []
    await assert.rejects(
      () =>
        loadPlaywrightChromium({
          importModule: async specifier => {
            calls.push(specifier)
            if (specifier === 'playwright-core') throw err
            return { chromium: testLauncher }
          },
        }),
      thrown => thrown === err,
    )
    assert.deepEqual(calls, ['playwright-core'], 'must NOT fall back to @playwright/test on non-MODULE_NOT_FOUND errors')
  }
})

test('PR-22a: browser entrypoints share the single launch.ts builder (no per-entrypoint wrapper copies)', () => {
  const baseArgs = buildChromiumLaunchArgs()
  assert.equal(baseArgs.includes('--no-sandbox'), false)
  const baseOpts = buildPlaywrightChromiumLaunchOptions({ env: {} })
  assert.equal(baseOpts.chromiumSandbox, true)
  const retiredWrappers: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    ['chromiumLaunchArgs', scopedBrowser],
    ['buildChromiumLaunchOptions', scopedBrowser],
    ['formChromiumLaunchArgs', personaAuth],
    ['buildFormChromiumLaunchOptions', personaAuth],
    ['browserSessionChromiumArgs', browserSessionAuth],
    ['buildBrowserSessionChromiumLaunchOptions', browserSessionAuth],
  ]
  for (const [name, mod] of retiredWrappers) {
    assert.equal(name in mod, false, `${name} must not be re-introduced; call launch.ts builders directly`)
  }

  assert.equal(isInsecureNoSandboxEnabled({}), false)
  assert.equal(isInsecureNoSandboxEnabled({ KOVO_INSECURE_NO_SANDBOX: 'true' }), false)
  assert.equal(isInsecureNoSandboxEnabled({ KOVO_INSECURE_NO_SANDBOX: '1' }), true)

  const errA = formatChromiumSandboxError(new Error('No usable sandbox'))
  const errB = browserSessionAuth.formatChromiumSandboxLaunchError(new Error('No usable sandbox'))
  assert.equal(errA.message, errB.message)
  assert.ok(errA.cause instanceof Error)
})

test('PR-22b: ensureRpcMountReadable strips world bits, workerContainerCreateArgs emits --group-add (never 0), and one-shot IPC is 0o770/0o700', async t => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-r2-22-ipc-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))

  // 1. ensureRpcMountReadable strips world-readable/writable 0o755/0o444/0o666 down to 0o750/0o640/0o660.
  const rpcDir = join(scratch, 'rpc-world')
  mkdirSync(rpcDir, { mode: 0o755 })
  chmodSync(rpcDir, 0o755)
  const tokenPath = join(rpcDir, VERIFY_RPC_TOKEN_NAME)
  const contextPath = join(rpcDir, VERIFY_RPC_CONTEXT_NAME)
  const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
  writeFileSync(tokenPath, 'tok\n', { mode: 0o444 })
  chmodSync(tokenPath, 0o444)
  writeFileSync(contextPath, '{}\n', { mode: 0o444 })
  chmodSync(contextPath, 0o444)
  const sockServer = createServer()
  await new Promise<void>((resolveListen, rejectListen) => {
    sockServer.once('error', rejectListen)
    sockServer.listen(socketPath, () => {
      sockServer.off('error', rejectListen)
      resolveListen()
    })
  })
  t.after(() => new Promise<void>(resolveClose => sockServer.close(() => resolveClose())))
  chmodSync(socketPath, 0o666)

  ensureRpcMountReadable(rpcDir)
  assert.equal(statSync(rpcDir).mode & 0o777, 0o750)
  assert.equal(statSync(tokenPath).mode & 0o777, 0o640)
  assert.equal(statSync(contextPath).mode & 0o777, 0o640)
  assert.equal(lstatSync(socketPath).mode & 0o777, 0o660)

  // 2. resolveWorkerSharedGid + workerContainerCreateArgs --group-add contract.
  const origGetuid = process.getuid
  const origGetgid = process.getgid
  try {
    process.getuid = () => 1000
    process.getgid = () => 1042
    assert.equal(resolveWorkerSharedGid({}), 1042)
    assert.equal(resolveWorkerSharedGid({ KOVO_WORKER_SHARED_GID: '2050' }), 2050)
    assert.equal(resolveWorkerSharedGid({ KOVO_WORKER_SHARED_GID: '0' }), 1042, 'GID 0 override must be ignored')

    const nonRootArgs = workerContainerCreateArgs({
      image: 'kovo-worker:v4',
      name: 'kovo-00000000-0000-0000-0000-000000000010',
      assignmentId: 'asgn-gid',
      runLabel: 'run-gid',
      env: {},
    })
    const idx = nonRootArgs.indexOf('--group-add')
    assert.ok(idx >= 0 && nonRootArgs[idx + 1] === '1042')

    // Never emit --group-add 0 when host GID is 0.
    process.getgid = () => 0
    assert.equal(resolveWorkerSharedGid({}), null)
    const zeroGidArgs = workerContainerCreateArgs({
      image: 'kovo-worker:v4',
      name: 'kovo-00000000-0000-0000-0000-000000000011',
      assignmentId: 'asgn-gid0',
      runLabel: 'run-gid0',
      env: {},
    })
    assert.equal(zeroGidArgs.includes('--group-add'), false, 'must NEVER pass --group-add 0')

    // UID 10001 uses owner-only modes and omits --group-add.
    process.getuid = () => 10001
    process.getgid = () => 10001
    assert.equal(resolveWorkerSharedGid({}), null)
    const uid10001Args = workerContainerCreateArgs({
      image: 'kovo-worker:v4',
      name: 'kovo-00000000-0000-0000-0000-000000000012',
      assignmentId: 'asgn-10001',
      runLabel: 'run-10001',
      env: {},
    })
    assert.equal(uid10001Args.includes('--group-add'), false)
  } finally {
    process.getuid = origGetuid
    process.getgid = origGetgid
  }

  // 3. LinuxWorkerBackend.run() creates one-shot /kovo-ipc dir as 0o770 (non-10001) with zero world bits.
  const prevUmask = process.umask(0o077)
  t.after(() => { process.umask(prevUmask) })
  let observedIpcMode = -1
  let observedGroupAdd: string | undefined
  const backend = new LinuxWorkerBackend({
    dockerRunner: async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        const ipcMount = args.find(a => a.includes('target=/kovo-ipc')) ?? ''
        const m = /^type=bind,source=([^,]+),target=\/kovo-ipc$/.exec(ipcMount)
        assert.ok(m && m[1], `expected /kovo-ipc mount, got: ${ipcMount}`)
        observedIpcMode = statSync(m[1]).mode & 0o777
        const gIdx = args.indexOf('--group-add')
        observedGroupAdd = gIdx >= 0 ? args[gIdx + 1] : undefined
        return 'created'
      }
      if (args[0] === 'container' && args[1] === 'start') {
        return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
      }
      return ''
    },
  })
  const runResult = await backend.run(
    { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] },
    AbortSignal.timeout(5_000),
  )
  assert.equal(runResult.exitCode, 0)
  assert.equal(observedIpcMode, 0o770, 'one-shot /kovo-ipc must be group-writable 0o770 (never 0o777)')
  assert.equal(observedIpcMode & 0o007, 0, 'one-shot /kovo-ipc must have zero world bits')
  if (typeof process.getgid === 'function' && process.getgid() > 0) {
    assert.equal(observedGroupAdd, String(process.getgid()))
  }
})

// ---------------------------------------------------------------------------
// 3. PR-22c: Warn-only function-length & file-growth ratchet
// ---------------------------------------------------------------------------

test(
  'PR-22c: check-function-growth.ts is a parser-only (fast) scan in warn-only mode and fails only under --strict',
  { timeout: process.env.CI ? 45_000 : 25_000 },
  t => {
    // 1. Parser-only invariant + warn-only contract.
    // Speed is pinned STRUCTURALLY, not by a live wall-clock/CPU budget: a timing assertion under the
    // 24-way parallel worker-gate run was the #1 recurring flake. The scan stays fast because it is
    // parser-only (`ts.createSourceFile`) and never builds a type-checker Program / LanguageService;
    // that invariant is deterministic and is what actually regresses when the analyzer gets slow.
    // The live src/server walk is NOT repeated here: `scripts/worker-gate.sh` runs
    // `check-function-growth.ts --baseline` over HEAD as a dedicated static-check phase.
    const analyzerSrc = readFileSync(join(REPO_ROOT, 'scripts/check-function-growth.ts'), 'utf8')
    assert.ok(analyzerSrc.includes('ts.createSourceFile('), 'analyzer must parse with parser-only ts.createSourceFile')
    for (const slowApi of ['createProgram(', 'getTypeChecker(', 'createLanguageService(', 'createWatchProgram(']) {
      assert.equal(analyzerSrc.includes(slowApi), false, `analyzer must stay parser-only (found ${slowApi})`)
    }

    // 2. Deterministic synthetic fixture: default-cap warn-only scan; warn-only exits 0; --strict exits 1 on oversized and 0 on clean.
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fn-growth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const bodyLines = Array.from({ length: 25 }, (_, i) => `  const v${i} = ${i}`).join('\n')
    writeFileSync(
      join(dir, 'sample.ts'),
      `export function giantHelper(): number {\n${bodyLines}\n  return v0\n}\n`,
    )
    const hugeLines = Array.from({ length: DEFAULT_MAX_FN_LINES + 5 }, (_, i) => `  const h${i} = ${i}`).join('\n')
    writeFileSync(join(dir, 'huge.ts'), `export function hugeHelper(): number {\n${hugeLines}\n  return h0\n}\n`)

    const defaults = runFunctionGrowthCheck({ rootDir: dir, dir: '.' })
    assert.equal(defaults.ok, true, 'warn-only mode must always return ok=true')
    assert.equal(defaults.strict, false)
    assert.ok(
      Number.isFinite(defaults.durationMs) && defaults.durationMs >= 0,
      `scan must report its durationMs, got ${defaults.durationMs}`,
    )
    assert.equal(defaults.filesScanned, 2)
    assert.equal(defaults.maxFnLines, DEFAULT_MAX_FN_LINES, 'warn-only scan must default to DEFAULT_MAX_FN_LINES')
    assert.deepEqual(defaults.oversizedFunctions.map(fn => fn.name), ['hugeHelper'], 'only the over-default function is flagged')
    assert.ok(
      defaults.oversizedFunctions.every(fn => fn.lines > DEFAULT_MAX_FN_LINES),
      `every oversized function must exceed the ${DEFAULT_MAX_FN_LINES}L default cap`,
    )
    rmSync(join(dir, 'huge.ts'))

    const warnReport = runFunctionGrowthCheck({ rootDir: dir, dir: '.', maxFnLines: 10, maxFileLines: 100, strict: false })
    assert.equal(warnReport.ok, true)
    assert.equal(warnReport.oversizedFunctions.length, 1)
    assert.equal(warnReport.oversizedFunctions[0]!.name, 'giantHelper')
  const strictFail = runFunctionGrowthCheck({ rootDir: dir, dir: '.', maxFnLines: 10, maxFileLines: 100, strict: true })
  assert.equal(strictFail.ok, false)

  const strictPass = runFunctionGrowthCheck({ rootDir: dir, dir: '.', maxFnLines: 50, maxFileLines: 100, strict: true })
  assert.equal(strictPass.ok, true)

  // 3. CLI smoke test (warn-only exit 0) over the synthetic fixture; the live src/server scan is a worker-gate phase.
  const cliOut = execFileSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'check-function-growth.ts'), '--root', dir, '--dir', '.'],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  )
  assert.match(cliOut, /check-function-growth \[WARN-ONLY\] PASS/)
})
