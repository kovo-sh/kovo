/**
 * W0-B kernel governance (R3-05 soundness gap; locked decisions D1=A, D5=B, D6=B):
 *  1. Explicit confirmation-entry roots (`src/server/kernel/support/boolean-pair.ts`) are kernel files whose
 *     edits require the independent kernel review lane; the zero-caller `kernel/receipts/composite-host.ts`
 *     (DJ-BL6-S3B) stays deleted and out of the manifest; the deleted `verifyScript` runner (D3=A shim
 *     `src/server/verify-runner.ts` -> `src/server/verify/script/verify-runner.ts`) and its prod-dead
 *     `kernel/receipts/script-replay.ts` verdict core (BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR) stay out.
 *  2. `scripts/kernel-manifest.json` is the single fail-closed membership source for
 *     `check-kernel-review.ts`, `check-contract-change.ts`, and `check-kernel-purity.ts`.
 *  3. Verdict tripwires (KERNEL_EXPORT_RE + `{ confirmed: true }` + exported `*Verdict` returns)
 *     are clean on the repo and catch synthetic non-kernel verdict producers.
 *  5. `check-kernel-purity.ts` ratchet: repo passes vs baseline, new `node:fs` / module `let` fail,
 *     async categories split verdict-core vs runner, `node:crypto` / `zod` / `import type` allowed.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CONFIRMATION_ENTRY_ROOTS,
  KernelManifestError,
  NON_KERNEL_INFRA_BOUNDARY_FILES,
  VERDICT_TRIPWIRE_ALLOWLIST,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  parseKernelManifestText,
  runVerdictTripwire,
  scanSourceForVerdictTripwires,
} from '../scripts/gen-kernel-manifest.ts'
import {
  checkKernelReviewRepo,
  evaluateKernelReview,
  loadConfirmationKernelManifest,
} from '../scripts/check-kernel-review.ts'
import {
  checkGitRepo,
} from '../scripts/check-contract-change.ts'
import {
  KERNEL_RUNNER_FILES,
  classifyKernelFile,
  runKernelPurity,
  scanKernelFilePurity,
} from '../scripts/check-kernel-purity.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const VERIFY_RUNNER = 'src/server/verify-runner.ts'
const VERIFY_RUNNER_SHELL = 'src/server/verify/script/verify-runner.ts'
const ENTRY_ROOT_KERNEL = 'src/server/kernel/support/boolean-pair.ts'
const ENTRY_ROOT_SYMBOLS = ['mintHostBooleanPair', 'verifyBooleanArmBaseParity']
// Zero-caller entry root deleted by DJ-BL6-S3B; it must never re-enter the kernel.
const DELETED_COMPOSITE_HOST = 'src/server/kernel/receipts/composite-host.ts'
// Prod-dead verdict core deleted by BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR; it must never re-enter the kernel.
const DELETED_SCRIPT_REPLAY = 'src/server/kernel/receipts/script-replay.ts'

type Cleanup = { after: (fn: () => void) => void }

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'W0B Tester',
  GIT_AUTHOR_EMAIL: 'w0b-test@example.invalid',
  GIT_COMMITTER_NAME: 'W0B Tester',
  GIT_COMMITTER_EMAIL: 'w0b-test@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
}
// Scratch dirs used by CLI subprocesses that outlive their starting test (awaited in W0-B.6).
const SCRATCH = mkdtempSync(join(tmpdir(), 'w0b-scratch-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
let pendingClis: Promise<Array<[string, { status: number | null; stdout: string; stderr: string }]>> | null = null

function tempDir(t: Cleanup, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function manifestJson(files: string[]): string {
  return `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files, entries: [] }, null, 2)}\n`
}

function initRepo(t: Cleanup, prefix: string, files: Record<string, string>): { repo: string; git: (...args: string[]) => string } {
  const repo = tempDir(t, prefix)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], { cwd: repo, env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
  git('init', '-q', '-b', 'main')
  writeFiles(repo, files)
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  return { repo, git }
}

function runCli(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise(res => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => { stdout += String(d) })
    child.stderr.on('data', d => { stderr += String(d) })
    child.on('close', status => res({ status, stdout, stderr }))
  })
}

// Virtual kernel fixtures (src/server files) for the manifest-union regression (W0-B.9).
const A = 'src/server/a.ts'
const B = 'src/server/b.ts'
const BASE_A = [
  "import { threshold } from './limits.ts'",
  '/** Helper that decides the boundary. */',
  'export function isOverThreshold(score: number): boolean {',
  '  return score >= threshold && true',
  '}',
  "export const MODE_LABEL = 'strict'",
  'export function verifySampleReceipt(score: number): boolean {',
  '  return isOverThreshold(score)',
  '}',
  '',
].join('\n')
const BASE_B = 'export const unrelated = 7\n'

// ============================================================================
// 1. Explicit entry roots are kernel; the deleted verifyScript runner and its verdict core stay out
// ============================================================================

test('W0-B.1: boolean-pair.ts is a confirmation-entry root, the deleted composite-host/verify-runner/script-replay files stay out, and kernel edits require review', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(manifest.origin, 'root')
  assert.equal(manifest.files.has(ENTRY_ROOT_KERNEL), true, 'scripts/kernel-manifest.json must include kernel/support/boolean-pair.ts')
  assert.equal(manifest.files.has(DELETED_COMPOSITE_HOST), false, 'the deleted composite-host module must not re-enter the manifest')
  assert.equal(existsSync(join(REPO_ROOT, DELETED_COMPOSITE_HOST)), false, 'DJ-BL6-S3B: the zero-caller composite-host module is deleted')
  assert.equal(manifest.files.has(DELETED_SCRIPT_REPLAY), false, 'the deleted script-replay verdict core must not re-enter the manifest')
  assert.equal(manifest.files.has(VERIFY_RUNNER), false, 'W4-A3: the verify-runner.ts shim left the kernel')
  assert.equal(manifest.files.has(VERIFY_RUNNER_SHELL), false, 'W4-A3: the demoted verify-runner I/O shell is outside R3-05')
  assert.equal(NON_KERNEL_INFRA_BOUNDARY_FILES.has(ENTRY_ROOT_KERNEL), false)
  assert.deepEqual(CONFIRMATION_ENTRY_ROOTS.find(r => r.file === ENTRY_ROOT_KERNEL)?.symbols, ENTRY_ROOT_SYMBOLS)
  assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === DELETED_COMPOSITE_HOST), false)
  assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === DELETED_SCRIPT_REPLAY), false)
  assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === VERIFY_RUNNER || r.file === VERIFY_RUNNER_SHELL), false)
  // DEL-LEGACY: the demoted verify-runner I/O shell is deleted; coding-prove is the only live script-verify path.
  assert.equal(existsSync(join(REPO_ROOT, VERIFY_RUNNER)), false, 'W4-D: the flat verify-runner.ts D3=A shim is retired')
  assert.equal(existsSync(join(REPO_ROOT, VERIFY_RUNNER_SHELL)), false, 'DEL-LEGACY: the verify/script runner shell is deleted')
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [], 'every CONFIRMATION_ENTRY_ROOTS file/symbol must exist')
  const raw = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
    files: string[]
    entries: Array<{ file: string; reasons: string[]; matchedExports: string[] }>
  }
  assert.equal(manifest.files.size >= 32, true, 'scripts/kernel-manifest.json must not shrink below baseline 32')
  assert.equal(manifest.files.size, raw.files.length)
  const entry = raw.entries.find(e => e.file === ENTRY_ROOT_KERNEL)
  assert.ok(entry?.reasons.includes('confirmation_entrypoint'))
  for (const sym of ENTRY_ROOT_SYMBOLS) assert.ok(entry?.matchedExports.includes(sym))

  assert.equal(manifest.files.has('src/server/kernel/support/boolean-pair.test.ts'), false)
  const unreviewed = evaluateKernelReview({
    changedFiles: [ENTRY_ROOT_KERNEL],
    commitMessages: 'fix(verify): tweak fresh-run comparison\n\nAuthor-model: gemini-2.5-pro\n',
  })
  assert.equal(unreviewed.required, true)
  assert.equal(unreviewed.ok, false)
  assert.deepEqual(unreviewed.kernelFilesTouched, [ENTRY_ROOT_KERNEL])
  assert.ok(unreviewed.violations[0]?.includes('Reviewed-by'))
})

test('W0-B.1b (W4-A2): the demoted inline verification shell and its deleted D3=A shim stay outside the kernel', () => {
  const execVerifyShim = 'src/server/exec-verify.ts'
  const execVerifyShell = 'src/server/verify/inline/exec-verify.ts'
  const manifest = loadKernelManifestStrict(REPO_ROOT).files
  assert.equal(manifest.has(execVerifyShim), false)
  assert.equal(manifest.has(execVerifyShell), false)
  assert.deepEqual([...manifest].filter(f => f.startsWith('src/server/verify/')), [], 'no src/server/verify/** shell may join the kernel')
  assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === execVerifyShim || r.file === execVerifyShell), false)
  assert.equal(existsSync(join(REPO_ROOT, execVerifyShim)), false, `${execVerifyShim}: D3=A shim must be deleted after W4-D`)
  const shellSrc = readFileSync(join(REPO_ROOT, execVerifyShell), 'utf8')
  assert.deepEqual(scanSourceForVerdictTripwires(execVerifyShell, shellSrc), [], `${execVerifyShell} must not produce verdicts`)
})

// ============================================================================
// 2. Fail-closed single membership source
// ============================================================================

test('W0-B.2: missing/corrupt/empty/invalid manifest fails closed in check-kernel-review, check-contract-change, and check-kernel-purity', (t) => {
  const bad: Record<string, string | null> = {
    missing: null,
    corrupt: '{ "version": 1, "files": [',
    empty: manifestJson([]),
    wrongVersion: JSON.stringify({ version: 2, files: ['src/server/x.ts'] }),
    traversal: JSON.stringify({ version: 1, files: ['../outside.ts'] }),
    nonObject: '["src/server/x.ts"]',
  }
  // A Kovo checkout (has the generator) never inherits another tree's manifest.
  const roots: Record<string, string> = {}
  for (const [label, content] of Object.entries(bad)) {
    const root = mkdtempSync(join(SCRATCH, `${label}-`))
    writeFiles(root, { 'scripts/gen-kernel-manifest.ts': '// stub marks a Kovo checkout\n', 'src/server/x.ts': 'export const x = 1\n' })
    if (content !== null) writeFiles(root, { 'scripts/kernel-manifest.json': content })
    roots[label] = root
  }
  const cli = (name: string, args: string[]) => runCli(args).then(r => [name, r] as [string, typeof r])
  pendingClis = Promise.all([
    cli('check-kernel-review', [join(REPO_ROOT, 'scripts/check-kernel-review.ts'), '--root', roots.corrupt!, '--base', 'HEAD~1']),
    cli('check-contract-change', [join(REPO_ROOT, 'scripts/check-contract-change.ts'), '--root', roots.missing!]),
    cli('check-kernel-purity', [join(REPO_ROOT, 'scripts/check-kernel-purity.ts'), '--root', roots.empty!]),
    cli('check-kernel-purity --manifest', [join(REPO_ROOT, 'scripts/check-kernel-purity.ts'), '--manifest', join(roots.missing!, 'nope.json')]),
  ])

  for (const [label, root] of Object.entries(roots)) {
    assert.throws(() => loadKernelManifestStrict(root), KernelManifestError, `${label}: strict loader must throw`)
    assert.throws(() => loadConfirmationKernelManifest(root), KernelManifestError)
    assert.throws(
      () => checkGitRepo({ rootDir: root }),
      KernelManifestError,
      `${label}: parity gate must fail closed even for an empty range`,
    )
    const review = evaluateKernelReview({ rootDir: root, changedFiles: ['README.md'], commitMessages: 'docs: x\n' })
    assert.equal(review.ok, false, `${label}: kernel review must fail closed`)
    assert.ok(review.manifestError?.includes('FAIL-CLOSED'))
    const purity = runKernelPurity({ rootDir: root })
    assert.equal(purity.ok, false)
    assert.ok(purity.error?.includes('FAIL-CLOSED'))
  }
  assert.throws(() => parseKernelManifestText('{"version":1,"files":["src/a.ts",""]}', 'inline'), KernelManifestError)
  assert.equal(parseKernelManifestText('{"version":1,"files":["src/a.ts"]}', 'inline').has('src/a.ts'), true)

  // Explicit --manifest paths are strict too; hermetic non-Kovo fixture roots inherit the tooling manifest.
  assert.throws(() => loadKernelManifestStrict(REPO_ROOT, { manifestPath: join(roots.missing!, 'nope.json') }), KernelManifestError)
  const fixture = tempDir(t, 'w0b-fixture-')
  const inherited = loadKernelManifestStrict(fixture)
  assert.equal(inherited.origin, 'tooling')
  assert.equal(inherited.files.has(ENTRY_ROOT_KERNEL), true)
})

// ============================================================================
// 3. Verdict tripwires
// ============================================================================

test('W0-B.3: verdict tripwire is clean on the repo and catches synthetic non-kernel verdict producers', (t) => {
  const live = runVerdictTripwire(REPO_ROOT)
  assert.deepEqual(live.violations, [], `unexpected non-kernel verdict producers: ${JSON.stringify(live.violations)}`)
  assert.deepEqual(live.staleAllowlist, [])
  assert.ok(live.scannedFiles > 100)
  assert.deepEqual(live.hits.filter(h => h.file === VERIFY_RUNNER_SHELL), [], 'DEL-LEGACY: deleted runner shell has no hits')
  for (const entry of VERDICT_TRIPWIRE_ALLOWLIST) assert.ok(entry.justification.length > 40 && entry.maxHits >= 1)

  const producer = [
    "import type { ConfirmationVerdict, OracleVerdict } from './types.ts'",
    'export function judgeThing(): ConfirmationVerdict { return { confirmed: true } as never }',
    'export async function judgeLater(): Promise<OracleVerdict | null> { return null }',
    'export const judgeArrow = (): Array<OracleVerdict> => []',
    'export function assessSneakyBoundary() { return 1 }',
    'function local() { return { confirmed: false, other: { confirmed: true } } }',
    'export function notAVerdict(): string { return "ok" }',
    '',
  ].join('\n')
  const hits = scanSourceForVerdictTripwires('src/server/sneaky.ts', producer)
  const summary = hits.map(h => `${h.rule}:${h.context}`).sort()
  assert.deepEqual(summary, [
    'confirmed-true-literal:judgeThing',
    'confirmed-true-literal:local>other',
    'kernel-export-name:assessSneakyBoundary',
    'verdict-return-type:judgeArrow',
    'verdict-return-type:judgeLater',
    'verdict-return-type:judgeThing',
  ])

  const root = tempDir(t, 'w0b-tripwire-')
  writeFiles(root, {
    'scripts/kernel-manifest.json': manifestJson(['src/server/kernel.ts']),
    'src/server/kernel.ts': 'export function verifyThingReceipt(): { confirmed: boolean } { return { confirmed: true } }\n',
    'src/server/sneaky.ts': producer,
    'src/server/sneaky.test.ts': 'export const fixture = { confirmed: true }\n',
  })
  const synthetic = runVerdictTripwire(root, { allowlist: [] })
  assert.equal(synthetic.ok, false)
  assert.equal(synthetic.violations.length, 6)
  assert.ok(synthetic.violations.every(v => v.file === 'src/server/sneaky.ts'), 'kernel files and tests are out of tripwire scope')
  // A tight allowlist entry admits exactly maxHits at that site and nothing else.
  const partial = runVerdictTripwire(root, {
    allowlist: [{ file: 'src/server/sneaky.ts', rule: 'confirmed-true-literal', context: 'local>other', maxHits: 1, justification: 'test' }],
  })
  assert.equal(partial.violations.length, 5)
  assert.equal(partial.allowlisted.length, 1)
})

// ============================================================================
// 5. Kernel purity ratchet (D1=A, D6=B)
// ============================================================================

test('W0-B.5: kernel purity passes vs baseline and catches new node:fs imports, module lets, and async in verdict-core', () => {
  const live = runKernelPurity({ rootDir: REPO_ROOT })
  assert.equal(live.error, null)
  assert.equal(live.ok, true, `purity regressions: ${JSON.stringify(live.regressions)}`)
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(live.kernelFileCount >= 32, true)
  assert.equal(live.kernelFileCount, manifest.files.size)
  assert.equal(live.totals['async-in-verdict-core'], 0, 'D6=B: verdict-core is async-free')
  assert.equal(live.totals['async-in-runner'], 0, 'Cut C2: all async runners ejected from confirmation kernel')
  assert.equal(live.total, 0, 'Cut C2: confirmation kernel reaches strict zero purity violations')
  // `live` already ran in strict mode (the default), so it doubles as the --strict pass.
  assert.equal(live.mode, 'strict')
  assert.equal(live.ok, true, 'Cut C2: --strict kernel purity passes')
  assert.equal(classifyKernelFile(VERIFY_RUNNER), 'verdict-core', 'W4-A3: verify-runner.ts left KERNEL_RUNNER_FILES')
  assert.equal(classifyKernelFile(ENTRY_ROOT_KERNEL), 'verdict-core')
  assert.equal(classifyKernelFile('src/server/composite-receipt.ts'), 'verdict-core')
  assert.equal(classifyKernelFile('src/server/some-new-kernel-file.ts'), 'verdict-core', 'unclassified files default to the strict role')
  for (const f of KERNEL_RUNNER_FILES) assert.equal(live.roles[f], 'runner', `${f} must be a manifest runner file`)

  // Every manifest file has a zero baseline in Cut C2: any new violation is a regression.
  const target = 'src/server/composite-terminal.ts'
  assert.equal(runKernelPurity({ rootDir: REPO_ROOT, kernelFiles: manifest.files, mode: 'strict' }).ok, true)
  const injected = (src: string) =>
    runKernelPurity({ rootDir: REPO_ROOT, kernelFiles: new Set([target]), sourceOverrides: new Map([[target, src]]) })
  const fsImport = injected("import { readFileSync } from 'node:fs'\nexport const read = () => readFileSync('/x', 'utf8')\n")
  assert.equal(fsImport.ok, false)
  assert.deepEqual(fsImport.regressions.map(r => [r.file, r.category, r.current]), [[target, 'disallowed-node-import', 1]])
  const moduleLet = injected('let counter = 0\nexport function bump(): number { return counter }\n')
  assert.deepEqual(moduleLet.regressions.map(r => r.category), ['module-level-mutable-state'])
  const asyncCore = injected('export async function evaluateLater(): Promise<boolean> { return true }\n')
  assert.deepEqual(asyncCore.regressions.map(r => r.category), ['async-in-verdict-core'])

  const kernel = new Set(['src/server/k.ts', 'src/server/other-kernel.ts'])
  const sample = [
    "import { createHash } from 'node:crypto'",
    "import { z } from 'zod'",
    "import type { Stats } from 'node:fs'",
    "import { type Store } from './store.ts'",
    "import { helper } from './other-kernel.ts'",
    "import { persist } from './store-findings.ts'",
    "import { spawn } from 'node:child_process'",
    'export const FROZEN: ReadonlySet<string> = new Set(["a"])',
    'const cache = new Map<string, number>()',
    'const list: string[] = []',
    'export function record(k: string) { list.push(k); const local = new Map(); local.set(k, 1) }',
    'export function stamp() { return [Date.now(), Math.random(), new Date(), new Date(0), process.env.HOME] }',
    'export async function later() { return createHash("sha256") }',
    'export const schema = z.object({})',
    'export function useAll(s?: Stats, st?: Store) { return [s, st, helper, persist, spawn, cache] }',
    '',
  ].join('\n')
  const core = scanKernelFilePurity('src/server/k.ts', sample, kernel, 'verdict-core')
  const byCat = (vs: typeof core) => vs.map(v => `${v.category}:${v.detail.split(' (')[0]}`).sort()
  assert.deepEqual(byCat(core), [
    'async-in-verdict-core:async function later',
    'disallowed-node-import:value import of Node built-in "node:child_process"',
    'external-value-import:value import of non-kernel module "./store-findings.ts"',
    'module-level-mutable-state:module-level binding "list" is mutated',
    'module-level-mutable-state:module-level mutable collection "cache"',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Math.random',
    'nondeterministic-call:new Date()',
    'nondeterministic-call:process.env',
  ])
  const runner = scanKernelFilePurity('src/server/k.ts', sample, kernel, 'runner')
  assert.equal(runner.filter(v => v.category === 'async-in-runner').length, 1)
  assert.equal(runner.filter(v => v.category === 'async-in-verdict-core').length, 0)
})

test('W0-B.6: CLIs exit non-zero with a FAIL-CLOSED message on a bad manifest', async () => {
  assert.ok(pendingClis, 'W0-B.2 must have started the CLI subprocesses')
  for (const [name, res] of await pendingClis) {
    assert.equal(res.status, 1, `${name} must exit 1 on a bad manifest: ${res.stdout}${res.stderr}`)
    assert.ok(`${res.stdout}${res.stderr}`.includes('FAIL-CLOSED'), `${name} must explain the fail-closed manifest error`)
  }
})

// ============================================================================
// 6. Independent cross-family adversarial bypass regression suite (R3-05)
// ============================================================================

test('W0-B.8: broken Kovo checkout fails closed and verdict tripwire catches obfuscated confirmed:true, shorthand, and Verdict type aliases', (t) => {
  // Dual-deletion: deleting BOTH kernel-manifest.json and gen-kernel-manifest.ts in a Kovo checkout
  // (where package.json or worker-gate.sh still exists) MUST fail closed instead of inheriting tooling.
  for (const sentinel of ['package.json', 'scripts/worker-gate.sh', 'scripts/check-kernel-review.ts', 'AGENTS.md']) {
    const broken = tempDir(t, 'w0b-broken-kovo-')
    writeFiles(broken, { [sentinel]: '{}\n', 'src/server/x.ts': 'export const x = 1\n' })
    assert.throws(
      () => loadKernelManifestStrict(broken),
      KernelManifestError,
      `broken Kovo checkout with ${sentinel} must fail closed when manifest is missing`,
    )
  }

  // Obfuscated confirmed: true forms, shorthand, computed keys, and aliased *Verdict return types.
  const evasive = [
    "import type { OracleVerdict as OV, VerifyVerdict } from './types.ts'",
    'type HiddenResult = VerifyVerdict',
    'type HiddenAsync = Promise<HiddenResult>',
    'export function aliasFn(): HiddenResult { return null as never }',
    'export async function asyncAliasFn(): HiddenAsync { return null as never }',
    'export async function importAliasFn(): Promise<OV> { return null as never }',
    'export function boolCall() { return { confirmed: Boolean(1) } }',
    'export function bangZero() { return { confirmed: !0 } }',
    'export function bangFalse() { return { confirmed: !false } }',
    'export function parenAs() { return { confirmed: (true) as const } }',
    "export function computedKey() { return { ['confirmed']: true } }",
    'export function shorthandTrue() { const confirmed = true; return { confirmed } }',
    'export function shorthandBool() { const confirmed = Boolean(1); return { confirmed } }',
    // Safe non-hits:
    "export const labels = { confirmed: 'Confirmed by replay', pending: 'Pending' }",
    'export function dynamicPassThrough(confirmed: boolean) { return { confirmed } }',
    'export function explicitFalse() { const confirmed = false; return { confirmed } }',
    '',
  ].join('\n')
  const hits = scanSourceForVerdictTripwires('src/server/evasive.ts', evasive)
  const summary = hits.map(h => `${h.rule}:${h.context}`).sort()
  assert.deepEqual(summary, [
    'confirmed-true-literal:bangFalse',
    'confirmed-true-literal:bangZero',
    'confirmed-true-literal:boolCall',
    'confirmed-true-literal:computedKey',
    'confirmed-true-literal:parenAs',
    'confirmed-true-literal:shorthandBool',
    'confirmed-true-literal:shorthandTrue',
    'verdict-return-type:aliasFn',
    'verdict-return-type:asyncAliasFn',
    'verdict-return-type:importAliasFn',
  ])

  // Verify prefilter does not drop a file whose only signal is shorthand `{ confirmed }` with `const confirmed = true`.
  const root = tempDir(t, 'w0b-shorthand-tripwire-')
  writeFiles(root, {
    'scripts/kernel-manifest.json': manifestJson(['src/server/kernel.ts']),
    'src/server/kernel.ts': 'export const ok = 1\n',
    'src/server/shorthand.ts': 'export function sneaky() { const confirmed = Boolean(1); return { confirmed } }\n',
  })
  const res = runVerdictTripwire(root, { allowlist: [] })
  assert.equal(res.ok, false, 'prefilter must not skip shorthand/Boolean(1) verdict producers')
  assert.equal(res.violations.length, 1)
  assert.equal(res.violations[0]?.rule, 'confirmed-true-literal')
})

test('W0-B.9: check-contract-change parity gate unions base-ref manifest so dropping a file from the manifest cannot evade review', (t) => {
  const { repo, git } = initRepo(t, 'w0b-drop-manifest-', {
    'scripts/kernel-manifest.json': manifestJson([A, B]),
    [A]: BASE_A,
    [B]: BASE_B,
  })
  git('checkout', '-q', '-b', 'sneak-drop', 'main')
  writeFiles(repo, {
    'scripts/kernel-manifest.json': manifestJson([B]),
    [A]: BASE_A.replace('score >= threshold', 'score > threshold'),
  })
  git('add', '-A')
  git('commit', '-q', '-m', 'chore: tweak a without review\n')

  const review = checkKernelReviewRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(review.ok, false, 'check-kernel-review must protect base-ref manifest files')
  assert.deepEqual(review.kernelFilesTouched, [A])

  const contract = checkGitRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(contract.ok, false, 'check-contract-change parity gate must protect base-ref manifest files')
  assert.deepEqual(contract.committed.parity.kernelFilesTouched, [A])
})

test('W0-B.10: check-kernel-purity blocks process.getBuiltinModule, globalThis/bracket nondeterminism, implicit Promises, destructured/static collections, Object.assign, and syntax errors', () => {
  const kernel = new Set(['src/server/k.ts'])
  const evasive = [
    "const fsMod = process.getBuiltinModule('node:fs')",
    "const cryptoMod = process.getBuiltinModule('node:crypto')",
    'const { cache } = { cache: new Map<string, number>() }',
    'const shared = { a: 1 }',
    'class Holder { static readonly bag = new Set<string>() }',
    'export function sneakyPromise() { return Promise.resolve(true) }',
    'export function sneakyNewPromise() { return new Promise(r => r(1)) }',
    "export function sneakyClock() { return [globalThis.Date.now(), Date['now'](), Math['random'](), process['env']] }",
    'export function mutateShared() { Object.assign(shared, { b: 2 }); return [fsMod, cryptoMod, cache, Holder.bag] }',
    '',
  ].join('\n')
  const vs = scanKernelFilePurity('src/server/k.ts', evasive, kernel, 'verdict-core')
  const cats = vs.map(v => `${v.category}:${v.detail.split(' (')[0]}`).sort()
  assert.deepEqual(cats, [
    'async-in-verdict-core:implicit Promise.resolve() outside async/Promise-typed function',
    'async-in-verdict-core:implicit new Promise() outside async/Promise-typed function',
    'disallowed-node-import:process.getBuiltinModule("node:fs")',
    'module-level-mutable-state:destructured module-level mutable collection "{ cache }"',
    'module-level-mutable-state:module-level binding "shared" is mutated',
    'module-level-mutable-state:mutable static readonly collection "bag"',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Math.random',
    'nondeterministic-call:process.env',
  ])

  // Syntax error in a manifest file must fail closed.
  const broken = runKernelPurity({
    rootDir: REPO_ROOT,
    kernelFiles: new Set(['src/server/k.ts']),
    sourceOverrides: new Map([['src/server/k.ts', 'export function ((( {']]),
    mode: 'strict-verdict-core',
  })
  assert.equal(broken.ok, false)
  assert.ok(broken.error?.includes('FAIL-CLOSED'))
})
