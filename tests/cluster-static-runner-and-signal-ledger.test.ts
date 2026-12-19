// @isolated: subprocess-heavy static-check runner and bug-museum mutation canary (~6s combined)
/**
 * Static-check runner, parse cache, fast-test warm admission, and test-signal ledger suite.
 *
 * Consolidates former Test-Suite v2 files (single-process static-check runner and shared parse cache, fast-test
 * warm admission, bug-museum canary and unwired-reachability signal ledger guards).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import {
  ACTIVE_WAVE_TICKET_PREFIXES,
  analyzeTestFileShape,
  BASELINE_SOURCE_TEXT_PROBES,
  scanTestShape,
  ticketPrefixOf,
} from '../scripts/check-test-shape.ts'
import { BUG_MUSEUM_FAULTS, classifyFaultRun, runTestSignalCanary } from '../scripts/check-test-signal.ts'
import type { BugMuseumFault } from '../scripts/check-test-signal.ts'
import {
  ACTIVE_ENGINE_UNREACHABLE_BASELINE,
  ACTIVE_ENGINE_ZONES,
  LEGACY_ENGINE_MODULES,
  runUnwiredCheck,
} from '../scripts/check-unwired.ts'
import type { UnwiredBaseline } from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { createSourceFileCache } from '../scripts/run-static-checks.ts'
import { parseStaticCheckSpecs, specId, supportsInProcess } from '../scripts/lib/static-check-specs.mts'
import type * as CheckTestShape from '../scripts/check-test-shape.ts'
import { main as adtBoundaryBansMain } from '../scripts/check-adt-boundary-bans.mts'
import { warmEligibility, type WarmAdmissionFacts } from '../scripts/lib/fast-test-worker-pool.mts'
import { main as kernelEvidenceFirewallMain } from '../scripts/check-kernel-evidence-firewall.ts'
import { main as proseCoachingMain } from '../scripts/check-prose-coaching-ratchet.mts'
import {
  createPerTreeProgramCache,
  type ProgramCacheEviction,
  STATIC_PROGRAM_CACHE_MAX_BYTES,
  type StaticCheckContext,
} from '../scripts/lib/static-program-cache.mts'
import { runExportInWorker } from './helpers/run-export-in-worker.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { LEDGER_ROWS } from './scenarios/ledger.ts'

// Consolidated from tests/t2-ast-and-batch.test.ts.
// Cases are independent (own temp dirs, no process-global writes): concurrent, so the real-process runner/gate/fast-test
// children overlap each other and the test-shape worker walk instead of blocking the event loop one spawnSync at a time.
describe('static-check runner, parse cache, and fast-test warm admission', { concurrency: true }, async () => {
  /**
   * Test-Suite v2 Phase 0c + 1a (`t2-p1-ast-and-batch`):
   *
   *  1. `scripts/run-static-checks.ts` — single-process static-check runner: spec parsing, the shared
   *     single-parse `ts.createSourceFile` cache (cross-label hits, budget, doorkeeper, staleness), and
   *     faithful in-process CLI emulation (first `process.exit` wins, `exitCode`, return codes, throws,
   *     subprocess fallback, argv) driven end-to-end through the CLI + `--log-dir` contract the gate uses.
   *  2. `scripts/worker-gate.sh --print-static-checks` — the gate's check registry is the runner's input.
   *  3. `scripts/check-test-shape.ts` — `.includes()` / regex source-text probe ratchet + ticket-prefixed
   *     filename ratchet (new files fail, baselines hold, the active wave prefix is exempt).
   *  4. `scripts/lib/fast-test-batches.mjs` `warmSourceFacts` + `warmEligibility` — `KOVO_ALLOW_LOCAL_LAB=1`
   *     env-profile affinity, kernel purity, repo-guard affinity, explicit isolated-header opt-in.
   *  5. `scripts/run-fast-tests.sh` — warm files with quarantined failing cases pass with exact counts, the
   *     flag profile is preset in the file env, and a first-run failure is NEVER silently retried green.
   */

  type SourceFacts = Pick<WarmAdmissionFacts, 'file' | 'isolatedHeader' | 'isolatePath' | 'env' | 'repoGuard'>
  interface BatchesModule {
    warmSourceFacts(input: { file: string; source: string | null; repoGuardMember: boolean }): SourceFacts
    parseIsolatedHeader(source: string): { reason: string } | null
  }

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const RUNNER = join(REPO_ROOT, 'scripts/run-static-checks.ts')
  const B = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')).href)) as BatchesModule
  // The real-repo test-shape walk (~3s of sync TS parsing) starts now on a worker so it overlaps the cases before it.
  const liveRepoShape = runExportInWorker<typeof CheckTestShape, 'scanTestShape'>(
    new URL('../scripts/check-test-shape.ts', import.meta.url),
    'scanTestShape',
    { rootDir: REPO_ROOT },
  )

  // Built by concatenation so this file's own source never matches the batch classifier's
  // process-global mutation patterns (it stays batchable).
  const PENV = ['process', 'env'].join('.')
  const PEXIT = ['process', 'exit'].join('.')
  const PEXITCODE = ['process', 'exitCode'].join('.')
  const HDR = ['@', 'isolated'].join('')
  const PURE_SRC = "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('x', () => { assert.equal(1, 1) })\n"

  function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  // ============================================================================
  // 1. run-static-checks.ts
  // ============================================================================

  test('runner: spec TSV parsing, ids, and in-process capability detection', () => {
    const specs = parseStaticCheckSpecs('lint a\tnode\tscripts/check-a.ts\n\nlint b\tnode\tscripts/check-b.ts\t--base\tmain\n')
    assert.deepEqual(specs, [
      { label: 'lint a', script: 'scripts/check-a.ts', args: [] },
      { label: 'lint b', script: 'scripts/check-b.ts', args: ['--base', 'main'] },
    ])
    assert.equal(specId(specs[1]!), 'check-b')
    assert.throws(() => parseStaticCheckSpecs('label only\n'), /spec line 1/)
    assert.throws(() => parseStaticCheckSpecs('x\tbash\tscripts/a.sh\n'), /spec line 1/)
    assert.equal(supportsInProcess('export function main(): void {}'), true)
    assert.equal(supportsInProcess('export async function main(argv: string[]) {}'), true)
    assert.equal(supportsInProcess('function main() {}\nmain()'), false)
  })

  test('parse cache: one parse per path across label styles; text change, parent upgrade, doorkeeper, and budget', () => {
    let realParses = 0
    const real: typeof ts.createSourceFile = (...args) => {
      realParses += 1
      return ts.createSourceFile(...args)
    }
    const cwd = '/repo'
    const text = 'export const a = 1\n'
    const noDoor = createSourceFileCache(real, cwd, { admitOnRepeat: false })
    const first = noDoor.createSourceFile('src/a.ts', text, ts.ScriptTarget.Latest, true)
    const second = noDoor.createSourceFile('/repo/src/a.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    assert.equal(second, first, 'relative and absolute labels for the same path share one tree')
    assert.equal(second.fileName, '/repo/src/a.ts', 'a hit is relabeled to the requesting caller')
    // setParentNodes:false is served from a parent-linked tree.
    assert.equal(noDoor.createSourceFile('src/a.ts', text, ts.ScriptTarget.Latest, false), first)
    assert.equal(realParses, 1)
    assert.deepEqual(
      { requests: noDoor.stats.requests, parses: noDoor.stats.parses, hits: noDoor.stats.hits },
      { requests: 3, parses: 1, hits: 2 },
    )
    // Changed text never returns a stale tree.
    const changed = noDoor.createSourceFile('src/a.ts', 'export const a = 2\n', ts.ScriptTarget.Latest, true)
    assert.notEqual(changed, first)
    assert.equal(changed.text, 'export const a = 2\n')
    // A parent-less cached tree is upgraded (re-parsed) when parents are requested.
    noDoor.createSourceFile('src/b.ts', text, ts.ScriptTarget.Latest, false)
    const upgraded = noDoor.createSourceFile('src/b.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(upgraded.statements[0]!.parent, upgraded)
    // Different script kinds never share a tree.
    assert.notEqual(noDoor.createSourceFile('src/a.ts', 'export const a = 2\n', ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX), changed)

    // Doorkeeper: first sighting is not retained; the second request is parsed and retained; third hits.
    realParses = 0
    const door = createSourceFileCache(real, cwd)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(door.stats.retainedFiles, 0)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    door.createSourceFile('src/c.ts', text, ts.ScriptTarget.Latest, true)
    assert.deepEqual({ parses: realParses, hits: door.stats.hits, retained: door.stats.retainedFiles }, { parses: 2, hits: 1, retained: 1 })

    // Budget: nothing beyond maxRetainedChars is retained, and nothing is evicted.
    const tiny = createSourceFileCache(real, cwd, { admitOnRepeat: false, maxRetainedChars: text.length })
    tiny.createSourceFile('src/d.ts', text, ts.ScriptTarget.Latest, true)
    tiny.createSourceFile('src/e.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(tiny.stats.retainedFiles, 1)
    assert.equal(tiny.stats.retainedChars, text.length)
    const hitsBefore = tiny.stats.hits
    tiny.createSourceFile('src/d.ts', text, ts.ScriptTarget.Latest, true)
    tiny.createSourceFile('src/e.ts', text, ts.ScriptTarget.Latest, true)
    assert.equal(tiny.stats.hits, hitsBefore + 1, 'only the admitted file hits')
  })

  const runnerCliCase =
    'runner CLI: in-process emulation is faithful (first exit wins, exitCode, return code, throw, argv) ' +
    'and no-main scripts run as subprocesses'
  test(runnerCliCase, async t => {
    const dir = makeTempDir(t, 't2-rsc-')
    mkdirSync(join(dir, 'scripts'))
    const write = (name: string, body: string) => writeFileSync(join(dir, 'scripts', name), body)
    // Exit inside try: the surrounding catch must never run (its output and its exit(1) are discarded).
    write('check-exit.mjs', [
      'export function main() {',
      "  try { console.log('before'); " + PEXIT + "(3) } catch (err) { console.log('catch-ran'); " + PEXIT + '(1) }',
      '}',
    ].join('\n'))
    write('check-exitcode.mjs', 'export function main() { console.error("warn"); ' + PEXITCODE + ' = 4 }\n')
    write('check-return.mjs', 'export function main(argv) { console.log("args=" + argv.join(",") + " argv=" + process.argv.slice(2).join(",")); return 0 }\n')
    write('check-throw.mjs', 'export function main() { throw new Error("boom-in-check") }\n')
    write('check-async.mjs', 'export async function main() { await new Promise(r => setTimeout(r, 5)); return 5 }\n')
    write('check-nomain.mjs', 'console.log("standalone " + process.argv.slice(2).join(" "))\n' + PEXIT + '(6)\n')
    // Two checks importing `typescript-v6` and parsing the same file share one parse via the shim.
    const parseCheck = (label: string) =>
      "import ts from 'typescript-v6'\nimport { readFileSync } from 'node:fs'\n" +
      `export function main() { const sf = ts.createSourceFile('scripts/shared.ts', readFileSync('scripts/shared.ts', 'utf8'), ts.ScriptTarget.Latest, true); console.log('${label}', sf.statements.length); return 0 }\n`
    write('shared.ts', 'export const one = 1\nexport const two = 2\n')
    write('check-parse-a.mjs', parseCheck('a'))
    write('check-parse-b.mjs', parseCheck('b'))
    write('check-parse-c.mjs', parseCheck('c'))
    const specs = [
      ['exit', 'scripts/check-exit.mjs'],
      ['exitcode', 'scripts/check-exitcode.mjs'],
      ['return', 'scripts/check-return.mjs', '--base', 'main'],
      ['throw', 'scripts/check-throw.mjs'],
      ['async', 'scripts/check-async.mjs'],
      ['nomain', 'scripts/check-nomain.mjs', '--flag'],
      ['parse a', 'scripts/check-parse-a.mjs'],
      ['parse b', 'scripts/check-parse-b.mjs'],
      ['parse c', 'scripts/check-parse-c.mjs'],
    ]
    writeFileSync(join(dir, 'specs.tsv'), specs.map(([label, ...rest]) => [label, 'node', ...rest].join('\t')).join('\n') + '\n')
    const logDir = join(dir, 'logs')
    // The harness case budget is the only clock (`t.signal`): a fixed child timeout killed still-progressing runs under load.
    const runner = (args: string[]) =>
      spawnAsync(t, process.execPath, [RUNNER, '--specs', 'specs.tsv', ...args], { cwd: dir, signal: t.signal })
    const res = await runner(['--log-dir', logDir])
    assert.equal(res.status, 1, `runner must fail when any check fails:\n${res.stdout}\n${res.stderr}`)
    const log = (i: number) => readFileSync(join(logDir, `static-${i}.log`), 'utf8')
    const rc = (i: number) => Number(readFileSync(join(logDir, `static-${i}.rc`), 'utf8').trim())
    assert.equal(rc(0), 3)
    assert.equal(log(0), 'before\n', 'output after the first exit must be discarded')
    assert.equal(rc(1), 4)
    assert.equal(log(1), 'warn\n')
    assert.equal(rc(2), 0)
    assert.equal(log(2), 'args=--base,main argv=--base,main\n')
    assert.equal(rc(3), 1)
    assert.match(log(3), /boom-in-check/)
    assert.equal(rc(4), 5)
    assert.equal(rc(5), 6)
    assert.equal(log(5), 'standalone --flag\n')
    for (const i of [6, 7, 8]) assert.equal(rc(i), 0)
    assert.equal(readFileSync(join(logDir, 'static-firstfail'), 'utf8'), 'exit', 'fail-fast sentinel names the first failing check')
    assert.match(res.stdout, /in-proc {2}exit\n/)
    assert.match(res.stdout, /subproc {2}nomain\n/)
    // parse-a (first sighting, not retained) + parse-b (retained) parse; parse-c hits the shared tree.
    assert.match(res.stdout, /parsed 2\/3 source-file requests \(1 shared, 1 trees retained\)/)

    // --only selects by script id and still enforces exit codes; unknown ids are a config error.
    const only = await runner(['--only', 'check-return,check-parse-a', '--json'])
    assert.equal(only.status, 0, only.stderr)
    const json = JSON.parse(only.stdout) as { ok: boolean; checks: number; inProcess: number }
    assert.deepEqual({ ok: json.ok, checks: json.checks, inProcess: json.inProcess }, { ok: true, checks: 2, inProcess: 2 })
    const bad = await runner(['--only', 'check-nope'])
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /unknown check id/)
  })

  // ============================================================================
  // 2. worker-gate.sh registry -> runner
  // ============================================================================

  test('worker-gate --print-static-checks is the runner registry: every in-process check exports main()', async t => {
    const res = await spawnAsync(t, 'bash', [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    assert.equal(res.status, 0, res.stderr)
    const specs = parseStaticCheckSpecs(res.stdout)
    const ids = specs.map(specId)
    for (const required of [
      'check-v8-contamination', 'check-test-shape', 'check-kernel-purity', 'check-layer-boundaries',
      'check-boundaries-fast', 'check-prod-deps', 'check-contract-change', 'check-verdict-flip', 'check-fix-provenance',
    ]) {
      assert.ok(ids.includes(required), `${required} must stay registered`)
    }
    assert.equal(new Set(ids).size, ids.length, 'no duplicate checks')
    assert.deepEqual(specs.find(s => specId(s) === 'check-kernel-purity')!.args, ['--strict-verdict-core'])
    for (const spec of specs) {
      assert.ok(
        supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')),
        `${spec.script} must export main() so the single-process runner never forks it`,
      )
    }
  })

  // ============================================================================
  // 3. check-test-shape.ts probe + ticket ratchets
  // ============================================================================

  test('test-shape: .includes()/indexOf/regex probes on src/** text are detected through vars, helpers, and transforms', () => {
    const src = [
      "import assert from 'node:assert/strict'",
      "import { readFileSync } from 'node:fs'",
      "const text = readFileSync('src/server/a.ts', 'utf8')",
      'const lowered = text.toLowerCase().trim()',
      "const readRel = (rel: string) => readFileSync(rel, 'utf8')",
      "function readServer(name: string) { return readFileSync(`src/server/${name}`, 'utf8') }",
      "assert.ok(text.includes('needle'))",
      "assert.ok(lowered.indexOf('x') >= 0)",
      "assert.ok(readServer('b.ts').includes('y'))",
      "assert.ok(readRel('src/server/c.ts').startsWith('//'))",
      'assert.ok(/pattern/.test(text))',
      "assert.match(text, /counted-as-regex-assert-not-probe/)",
      "const fixture = readFileSync('tests/fixtures/x.json', 'utf8')",
      "assert.ok(fixture.includes('not-src'))",
      "assert.ok(['a'].includes('a'))",
    ].join('\n')
    const report = analyzeTestFileShape(src, 'tests/probe.test.ts')
    assert.deepEqual(report.sourceTextProbeHits.map(h => h.method), ['includes', 'indexOf', 'includes', 'startsWith', 'test'])
    assert.equal(report.sourceTextProbeCount, 5)
    assert.equal(report.sourceRegexAssertCount, 1)
    const behavioral = analyzeTestFileShape("import { x } from '../src/server/a.ts'\nif (!String(x).includes('y')) throw new Error()\n", 'tests/b.test.ts')
    assert.equal(behavioral.sourceTextProbeCount, 0)
  })

  // ============================================================================
  // 4. fast-test-batches.mjs warmSourceFacts + fast-test-worker-pool.mts warmEligibility
  // ============================================================================

  const admit = (file: string, source: string, extra: Partial<WarmAdmissionFacts> & { repoGuardMember?: boolean } = {}) => {
    const { repoGuardMember = false, ...facts } = extra
    return warmEligibility({
      ...B.warmSourceFacts({ file, source, repoGuardMember }),
      uiTier: false,
      kernelOrCritical: false,
      learnedIsolate: false,
      ...facts,
    })
  }

  test('warm admission: scoped KOVO_ALLOW_LOCAL_LAB set/restore and the module constant share one env-profile affinity', () => {
    const scoped = [
      `const prev = ${PENV}.KOVO_ALLOW_LOCAL_LAB`,
      "test('x', () => {",
      `  ${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'`,
      `  try { } finally { if (prev === undefined) delete ${PENV}.KOVO_ALLOW_LOCAL_LAB; else ${PENV}.KOVO_ALLOW_LOCAL_LAB = prev }`,
      '})',
    ].join('\n')
    const lab = { kind: 'warm', affinity: { kind: 'env-profile', env: { KOVO_ALLOW_LOCAL_LAB: '1' } } }
    assert.deepEqual(admit('tests/lab.test.ts', scoped), lab)
    // Same affinity as the module-scope constant profile, so they may share one warm process.
    assert.deepEqual(admit('tests/mod.test.ts', `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${PURE_SRC}`), lab)
    assert.deepEqual(admit('tests/p.test.ts', PURE_SRC), { kind: 'warm', affinity: { kind: 'plain' } })

    const indented = (line: string) => `test('x', () => {\n  ${line}\n})\n`
    assert.deepEqual(admit('tests/a.test.ts', indented(`${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'`)), {
      kind: 'isolated',
      reason: 'global:env-flag-value',
    })
    assert.deepEqual(admit('tests/a.test.ts', `${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'\n${scoped}`), {
      kind: 'isolated',
      reason: 'global:env-profile-conflict',
    })
    // Other env writes are contained per file by the driver (diffed, flagged, restored): still warm in the profile.
    assert.deepEqual(admit('tests/a.test.ts', `${scoped}\n${indented(`${PENV}.KOVO_DATA_DIR = '/x'`)}`), lab)
    // State the driver cannot restore stays isolated.
    const consoleWrite = `${['console', 'log'].join('.')} = () => {}`
    assert.deepEqual(admit('tests/a.test.ts', indented(consoleWrite)), { kind: 'isolated', reason: 'global:console-assign' })
  })

  test('warm admission: kernel suites run warm only when statically pure; read-only repo guards share the guard affinity', () => {
    const rootHook = `before(() => {})\n${PURE_SRC}`
    assert.deepEqual(admit('tests/kernel-x.test.ts', PURE_SRC), { kind: 'warm', affinity: { kind: 'plain' } })
    assert.deepEqual(admit('tests/kernel-x.test.ts', rootHook), { kind: 'isolated', reason: 'kernel-or-critical' })
    assert.deepEqual(admit('tests/k.test.ts', rootHook, { kernelOrCritical: true }), { kind: 'isolated', reason: 'kernel-or-critical' })
    assert.deepEqual(admit('tests/x.test.ts', rootHook), { kind: 'warm', affinity: { kind: 'plain' } })
    assert.deepEqual(admit('tests/g.test.ts', PURE_SRC, { repoGuardMember: true }), { kind: 'warm', affinity: { kind: 'repo-guard' } })
    const scopedEnv = `import { withEnv } from './helpers/with-env.ts'\n${PURE_SRC}`
    assert.deepEqual(admit('tests/g.test.ts', scopedEnv, { repoGuardMember: true }), { kind: 'warm', affinity: { kind: 'plain' } })
    assert.deepEqual(admit('tests/g.test.ts', PURE_SRC, { learnedIsolate: true }), { kind: 'isolated', reason: 'learned-interference' })
    assert.deepEqual(admit('tests/sim/s.test.ts', PURE_SRC), { kind: 'isolated', reason: 'path:/sim/' })
  })

  test('warm admission: explicit isolated header isolates the file', () => {
    assert.deepEqual(admit('tests/h.test.ts', `// ${HDR}: binds a fixed port\n${PURE_SRC}`), { kind: 'isolated', reason: 'header:@isolated' })
    assert.deepEqual(admit('tests/h.test.ts', `/**\n * Suite.\n * ${HDR}\n */\n${PURE_SRC}`), { kind: 'isolated', reason: 'header:@isolated' })
    assert.deepEqual(B.parseIsolatedHeader(`/* ${HDR} */\n`), { reason: '' })
    assert.deepEqual(B.parseIsolatedHeader(`// ${HDR}: binds a fixed port\n`), { reason: 'binds a fixed port' })
    // Only the header counts: a mention deep in a test body or inside a string is not an opt-in.
    assert.equal(B.parseIsolatedHeader(`${'// filler\n'.repeat(500)}// ${HDR}\n`), null)
    assert.equal(admit('tests/h.test.ts', `const s = '${HDR}'\n${PURE_SRC}`).kind, 'warm')
  })

  // ============================================================================
  // 5. run-fast-tests.sh: case-level quarantine on the warm pool, flag env, no silent retry
  // ============================================================================

  // The runner treats its own checkout root (`cd "$(dirname BASH_SOURCE)/.."`, logical path) as `repoRoot` and fails `ok`
  // on ANY `benchmarks/results` drift there. Under the parallel gate a sibling suite deliberately leaks a ledger file into
  // the real checkout's `benchmarks/results/runs/`, which flipped these fixture runs to `ok: false`. Run the real script
  // through a per-test shadow root (symlinked `scripts/` + `node_modules`) so the drift snapshot only sees this sandbox.
  // The case's own `t.signal` bounds the child, never a fixed kill: under gate load a killed child reads as a failing exit
  // (`status ?? 1`) with partial stdout, and the no-retry case then crashed on `parsed!` with no runner output to triage.
  // The child must share no host-wide state with concurrent gates (each was a 25s-timeout source under load):
  // - `KOVO_FAST_TEST_COMPILE_CACHE=0`: it otherwise inherits the gate's shared host NODE_COMPILE_CACHE and, when it
  //   wins the non-blocking prune flock, synchronously `du`s + evicts that ~200k-file cache before running any fixture
  //   (12-16s on a loaded host): whichever runner case won the race timed out, the loser finished in ~0.7s.
  // - a per-test `KOVO_CACHE_DIR`: its fixture children otherwise queue for `${KOVO_CACHE_DIR:-~/.cache/kovo}/test-slots`
  //   behind every other gate's weighted children on the host (run directly, outside the hermetic gate sandbox).
  async function runFastRunner(t: TestContext, dir: string, args: string[]) {
    const root = join(dir, 'shadow-root')
    mkdirSync(root)
    symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    const res = await spawnAsync(t, 'bash', [join(root, 'scripts/run-fast-tests.sh'), '--suites-only', '--json', '--jobs', '2', ...args], {
      cwd: root,
      env: { ...process.env, KOVO_FAST_TEST_TIMINGS: '0', KOVO_FAST_TEST_COMPILE_CACHE: '0', KOVO_CACHE_DIR: join(dir, 'kovo-cache') },
      signal: t.signal,
    })
    assert.equal(res.signal, null, `run-fast-tests.sh was killed by ${String(res.signal)}:\n${res.stdout}\n${res.stderr}`)
    let parsed: Record<string, unknown> | null = null
    try {
      parsed = JSON.parse(res.stdout) as Record<string, unknown>
    } catch {
      parsed = null
    }
    return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr, parsed }
  }

  test('runner e2e: a quarantined failing case runs warm with exact counts; LOCAL_LAB flag is preset for its profile', async t => {
    const dir = makeTempDir(t, 't2-warm-')
    const testsDir = join(dir, 'tests')
    // AUTO-QUARANTINE: b: only pure tooling suites are quarantinable, so seed the policy facts the classifier reads.
    for (const sub of ['tests', 'scripts', '.agents/rules']) mkdirSync(join(dir, sub), { recursive: true })
    writeFileSync(join(dir, 'AGENTS.md'), '# agents\n')
    writeFileSync(join(dir, '.agents/rules/r3-05-kernel-review.md'), '# r3-05\n')
    writeFileSync(join(dir, 'scripts/kernel-manifest.json'), '{"files":[]}\n')
    writeFileSync(join(dir, 'scripts/tool.mts'), 'export const tool = 1\n')
    const head = "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n"
    const qHead = `${head}import { tool } from '../scripts/tool.mts'\n`
    writeFileSync(join(testsDir, 'q-cases.test.ts'), `${qHead}test('known quarantined failure', () => { assert.equal(1, 2) })\ntest('passes', () => { assert.equal(tool, 1) })\n`)
    writeFileSync(join(testsDir, 'pure-a.test.ts'), `${head}test('a', () => { assert.equal(1, 1) })\n`)
    // Scoped flag writer: sees the pinned flag BEFORE its own write (preset in its env-profile file env).
    writeFileSync(join(testsDir, 'flag-scoped.test.ts'), [
      head.trimEnd(),
      "test('flag preset for the env profile', () => {",
      `  const prev = ${PENV}.KOVO_ALLOW_LOCAL_LAB`,
      "  assert.equal(prev, '1')",
      `  ${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'`,
      `  if (prev === undefined) delete ${PENV}.KOVO_ALLOW_LOCAL_LAB; else ${PENV}.KOVO_ALLOW_LOCAL_LAB = prev`,
      '})',
    ].join('\n') + '\n')
    writeFileSync(join(testsDir, 'flag-module.test.ts'), `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${head}test('m', () => { assert.equal(${PENV}.KOVO_ALLOW_LOCAL_LAB, '1') })\n`)
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({
      version: 2,
      maxQuarantinedCases: 1,
      entries: [{ file: 'tests/q-cases.test.ts', testName: 'known quarantined failure', ownerStream: 'triage-t2', reason: 'tracked', expires: '2026-12-10' }],
    }))
    const res = await runFastRunner(t, dir, ['--tests-dir', testsDir, '--quarantine', qPath, '--now', '2026-12-03'])
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    assert.ok(res.parsed, `run-fast-tests.sh --json printed no JSON report:\n${res.stdout}\n${res.stderr}`)
    const p = res.parsed
    assert.equal(p.ok, true)
    assert.equal(p.totalQuarantinedFail, 1)
    assert.equal(p.totalFail, 0)
    assert.equal(p.totalPass, 4)
    const modes = Object.fromEntries((p.files as Array<{ file: string; mode: string }>).map(f => [f.file, f.mode]))
    assert.deepEqual(modes, {
      'tests/flag-module.test.ts': 'warm',
      'tests/flag-scoped.test.ts': 'warm',
      'tests/pure-a.test.ts': 'warm',
      'tests/q-cases.test.ts': 'warm',
    })
    const scheduling = p.scheduling as { interference: unknown[]; warmPool: Record<string, number> }
    assert.deepEqual(scheduling.interference, [], 'no warm file may fall back to an isolated re-run')
    assert.equal(scheduling.warmPool['fast_tests.warm_fallbacks'], 0)
    assert.equal(scheduling.warmPool['fast_tests.isolation_required'], 0)
  })

  test('runner e2e: a first-run failure is never silently retried green (flake masker removed)', async t => {
    const dir = makeTempDir(t, 't2-noretry-')
    const testsDir = join(dir, 'tests')
    mkdirSync(testsDir)
    const marker = join(dir, 'ran-once')
    // Fails on its first execution and passes on any re-run: the old masker reported this green.
    writeFileSync(join(testsDir, 'flaky-once.test.ts'), [
      `// ${HDR}: deliberately order-dependent fixture`,
      "import assert from 'node:assert/strict'",
      "import { existsSync, writeFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      "test('fails first, passes on retry', () => {",
      `  const seen = existsSync(${JSON.stringify(marker)})`,
      `  writeFileSync(${JSON.stringify(marker)}, 'x')`,
      '  assert.equal(seen, true)',
      '})',
    ].join('\n') + '\n')
    writeFileSync(join(testsDir, 'ok.test.ts'), PURE_SRC)
    const qPath = join(dir, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    // The contention-flake retry is visible (FLAKY_PASS + flake ledger, tests/ci-flake-resilience.test.ts);
    // with it opted out, a first-run failure must still fail the run.
    const res = await runFastRunner(t, dir, ['--tests-dir', testsDir, '--quarantine', qPath, '--no-flake-retry'])
    assert.notEqual(res.status, 0, `a failing file must fail the run:\n${res.stdout}`)
    assert.ok(res.parsed, `run-fast-tests.sh --json printed no JSON report:\n${res.stdout}\n${res.stderr}`)
    const p = res.parsed
    assert.equal(p.ok, false)
    assert.deepEqual((p.failedFiles as Array<{ file: string }>).map(f => f.file), ['tests/flaky-once.test.ts'])
    assert.equal('recoveredInIsolation' in p, false)
    const files = p.files as Array<{ file: string; mode: string }>
    assert.equal(files.find(f => f.file === 'tests/flaky-once.test.ts')?.mode, 'isolated', 'header opt-in isolates the file')
  })

  // ============================================================================
  // 3b. check-test-shape.ts ratchets on the real repo (last: its walk runs on the worker started at suite load)
  // ============================================================================

  const probeRatchetCase =
    'test-shape: probe ratchet fails new files and growth; ticket-prefix ratchet fails new/grown prefixes; active wave exempt'
  test(probeRatchetCase, async t => {
    const dir = makeTempDir(t, 't2-shape-')
    mkdirSync(join(dir, 'tests'))
    const probeSrc =
      "import { readFileSync } from 'node:fs'\nconst s = readFileSync('src/a.ts', 'utf8')\nif (!s.includes('x')) throw new Error('x')\n"
    writeFileSync(join(dir, 'tests/domain.test.ts'), probeSrc)
    writeFileSync(join(dir, 'tests/v8-legacy.test.ts'), PURE_SRC)
    writeFileSync(join(dir, `tests/${ACTIVE_WAVE_TICKET_PREFIXES[0]}-wave.test.ts`), PURE_SRC)
    writeFileSync(join(dir, 'tests/e2e-flow.test.ts'), PURE_SRC)
    const base = { rootDir: dir, baselineByFile: {} }
    const kinds = (r: ReturnType<typeof scanTestShape>) => r.regressions.map(x => x.kind).sort()

    const ok = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 1 }, ticketPrefixBaseline: { v8: 1 } })
    assert.equal(ok.ok, true, ok.regressions.map(r => r.detail).join('; '))
    assert.deepEqual(ok.ticketPrefixes.countsByPrefix, { v8: 1 }, 'e2e is not a ticket prefix; the active wave is exempt')

    const newProbe = scanTestShape({ ...base, probeBaselineByFile: {}, ticketPrefixBaseline: { v8: 1 } })
    assert.deepEqual(kinds(newProbe), ['probe_file_count_exceeded', 'probe_new_file', 'probe_total_exceeded'])

    writeFileSync(join(dir, 'tests/domain.test.ts'), `${probeSrc}if (s.indexOf('y') < 0) throw new Error('y')\n`)
    const grown = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 1 }, ticketPrefixBaseline: { v8: 1 } })
    assert.ok(kinds(grown).includes('probe_count_increased'))

    const newPrefix = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: {} })
    assert.deepEqual(kinds(newPrefix), ['ticket_prefix_new'])
    writeFileSync(join(dir, 'tests/v8-another.test.ts'), PURE_SRC)
    const grewPrefix = scanTestShape({ ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: { v8: 1 } })
    assert.deepEqual(kinds(grewPrefix), ['ticket_prefix_increased'])
    const exemptAll = scanTestShape({
      ...base, probeBaselineByFile: { 'tests/domain.test.ts': 2 }, ticketPrefixBaseline: {},
      exemptTicketPrefixes: ['v8', ...ACTIVE_WAVE_TICKET_PREFIXES],
    })
    assert.equal(exemptAll.ok, true)

    assert.equal(ticketPrefixOf('tests/r10-x.test.ts'), 'r10')
    assert.equal(ticketPrefixOf('tests/move3-x.test.ts'), 'move3')
    assert.equal(ticketPrefixOf('tests/e2e-x.test.ts'), null)
    assert.equal(ticketPrefixOf('tests/arch-w1a-x.test.ts'), null)

    // Real repo: at baseline, and the probe baseline is non-trivial (the loophole is actually closed).
    const repo = await liveRepoShape
    assert.equal(repo.ok, true, repo.regressions.map(r => r.detail).join('; '))
    assert.ok(Object.keys(BASELINE_SOURCE_TEXT_PROBES).length > 0)
    assert.ok(repo.sourceTextProbes.total <= repo.sourceTextProbes.baselineTotal)
  })
})

// c89 W0-S4b: the v6 TypeChecker ratchets build their programs on the shared per-tree cache when a runner hands them
// `ctx`, with output byte-identical to the cold standalone CLI (the evidence firewall stays on native TS 7).
describe('per-tree static program cache: in-process ratchet mains', () => {
  const ADT = 'scripts/check-adt-boundary-bans.mts'
  const PROSE = 'scripts/check-prose-coaching-ratchet.mts'
  const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const BODY_READER = "const capture = { body: 'prefix', bodyTruncated: true }\nexport const raw = capture.body\n"
  const FILES: Record<string, string> = {
    [ADT]: 'export const fixtureChecker = true\n\n/* ADT boundary bans baseline\n{"version":1,"files":{}}\n*/\n',
    'scripts/prose-coaching-baseline.json': JSON.stringify({
      schema: 'kovo.prose-coaching-baseline/v1',
      rules: Object.fromEntries(['reject-code-prose-map', 'open-prose-dictionary', 'reject-code-prose-branch',
        'duplicate-catalog-owner', 'kernel-reason-only-emitter'].map(rule => [rule, []])),
      freeze: { lines: 0, prose: [] },
    }),
    // Typed by both ratchets (ADT body reader + prose inventory), so its parse is shared across them.
    'src/server/verify/coding-prove/maps.ts': `${BODY_READER}const original: Record<string, string> = { first: 'a b' }\n`,
    'src/server/new-brackets.ts': "export const host = '::1'.replace(/^\\[|\\]$/g, '')\n",
  }

  function capture(run: () => number): { status: number; stdout: string; stderr: string } {
    const out = { stdout: '', stderr: '' }
    const saved = { stdout: process.stdout.write, stderr: process.stderr.write }
    const sink = (key: 'stdout' | 'stderr') => ((chunk: string | Uint8Array) => {
      out[key] += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
      return true
    }) as typeof process.stdout.write
    process.stdout.write = sink('stdout')
    process.stderr.write = sink('stderr')
    try {
      return { status: run(), ...out }
    } finally {
      process.stdout.write = saved.stdout
      process.stderr.write = saved.stderr
    }
  }

  test('ADT bans + prose ratchet share one per-tree cache with findings byte-identical to the cold CLIs', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-static-program-cache-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [file, text] of Object.entries(FILES)) {
      mkdirSync(dirname(join(root, file)), { recursive: true })
      writeFileSync(join(root, file), text)
    }
    const cold = await Promise.all([ADT, PROSE].map(script =>
      spawnAsync(t, process.execPath, [join(REPO, script), '--root', root], { cwd: root, signal: t.signal })))
    const evictions: ProgramCacheEviction[] = []
    const programs = createPerTreeProgramCache({
      lockfileSha: 'f'.repeat(64),
      maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
      onEvict: eviction => evictions.push(eviction),
    })
    const ctx: StaticCheckContext = { tree: { root, treeOid: '1'.repeat(40), checkerTreeOid: 'c'.repeat(40) }, programs }
    const plain = ({ status, stdout, stderr }: { status: number | null; stdout: string; stderr: string }) =>
      ({ status, stdout, stderr })

    const adt = capture(() => adtBoundaryBansMain([], ctx))
    assert.deepEqual(adt, plain(cold[0]!))
    assert.equal(adt.status, 1)
    assert.match(adt.stderr, /maps\.ts:2 \[raw-body-truncated-bypass\]/)
    assert.match(adt.stderr, /new-brackets\.ts:1 \[raw-bracket-strip\]/)
    const afterAdt = programs.stats()

    const prose = capture(() => proseCoachingMain([], ctx))
    assert.deepEqual(prose, plain(cold[1]!))
    assert.equal(prose.status, 1)
    assert.match(prose.stderr, /open-prose-dictionary .*maps\.ts#original\/first@/)
    const afterProse = programs.stats()
    // lib.es5.d.ts and the coding-prove file were parsed once, for the ADT program, and reused by the prose program.
    const sharedProgramHits = afterProse.parse.hits - afterAdt.parse.hits
    assert.ok(sharedProgramHits >= 2, `shared_program_hits=${sharedProgramHits}`)

    // A second in-process round reuses the tree's program as-is or rebuilds it from cached parses only.
    assert.deepEqual(capture(() => proseCoachingMain([], ctx)), prose)
    assert.deepEqual(capture(() => adtBoundaryBansMain([], ctx)), adt)
    const final = programs.stats()
    assert.equal(final.programs.reused, afterProse.programs.reused + 1)
    assert.equal(final.parse.misses, afterProse.parse.misses)
    assert.deepEqual([final.parse.bypassed, final.programs.live, evictions.length], [0, 1, 0])

    // A `--root` other than the ctx checkout fails closed (exit 2) without touching the cache or exiting the process.
    const foreign = ['--root', REPO]
    for (const main of [adtBoundaryBansMain, proseCoachingMain, kernelEvidenceFirewallMain]) {
      const run = capture(() => main(foreign, ctx))
      assert.equal(run.status, 2)
      assert.match(run.stderr, /is not the ctx checkout/)
    }
    assert.equal(capture(() => kernelEvidenceFirewallMain(['--bogus'], ctx)).status, 2)
    assert.deepEqual(programs.stats(), final)
  })
})

// Consolidated from tests/t2-signal-ledger.test.ts.
describe('test-signal ledger guards', () => {
  /**
   * T2 signal ledger guards (Test-Suite v2 Move 4):
   *   1. the Bug Museum canary (`scripts/check-test-signal.ts`) catches 100% of its injected faults across >= 6 museum
   *      exhibits spanning all four escaped v9 bug classes, never mutates the working tree, and fails closed on stale
   *      anchors (`not_applied`) and inert mutations (`escaped`) so the kill rate can never be vacuous;
   *   2. `scripts/check-unwired.ts` active-engine reachability flags a synthetic active-zone module that is only imported
   *      by a legacy module, a test, a script, or nothing — while product-reachable (static + dynamic import) modules and
   *      type-only modules pass — and honors its shrink-only baseline.
   * Hermetic: temp repos + loopback-only child processes; $0 LLM.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ESCAPED_V9_CLASSES = [
    'graphql-200-errors-typed-denial', 'monorepo-packages-traversal-false-reject', 'orm-unguarded-pk-lookup',
    'multiplexed-nk-isolation',
  ] as const

  const sha = (rel: string): string => createHash('sha256').update(readFileSync(join(REPO_ROOT, rel))).digest('hex')

  const staleAnchorFault: BugMuseumFault = {
    id: 'synthetic-stale-anchor', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
    find: 'this anchor does not exist in the module', replace: 'x', expectedRows: ['graphql-idor-vulnerable'],
  }
  const inertFault: BugMuseumFault = {
    id: 'synthetic-inert-comment', bugClass: 'synthetic', file: 'src/server/protocol/operation-ir.ts',
    find: 'Pure, synchronous, zero I/O, zero external dependencies', replace: 'Pure, synchronous, zero I/O, zero external deps (inert)',
    expectedRows: ['graphql-idor-vulnerable', 'graphql-idor-clean'],
  }
  const museumTargets = [...new Set(BUG_MUSEUM_FAULTS.map(f => f.file))]
  const museumTargetShas = new Map(museumTargets.map(f => [f, sha(f)] as const))
  // The canary's ledger children start now so they overlap the in-process cases of the first describe. Pre-handled:
  // a failure before its case awaits it never surfaces as an unhandled rejection.
  const museumRun = runTestSignalCanary({ faults: [...BUG_MUSEUM_FAULTS, staleAnchorFault, inertFault] }).then(
    summary => ({ ok: true as const, summary }),
    (error: unknown) => ({ ok: false as const, error }),
  )

  // ---- 1. Bug Museum canary -------------------------------------------------------------------------------------

  test('bug museum: >= 6 exhibits covering all four escaped classes; every exhibit names real ledger rows', () => {
    assert.ok(BUG_MUSEUM_FAULTS.length >= 6, `need >= 6 exhibits, have ${BUG_MUSEUM_FAULTS.length}`)
    assert.equal(new Set(BUG_MUSEUM_FAULTS.map(f => f.id)).size, BUG_MUSEUM_FAULTS.length, 'duplicate exhibit id')
    const classes = new Set(BUG_MUSEUM_FAULTS.map(f => f.bugClass))
    for (const c of ESCAPED_V9_CLASSES) assert.ok(classes.has(c), `no museum exhibit for escaped class ${c}`)
    const rowIds = new Set(LEDGER_ROWS.map(r => r.id))
    for (const f of BUG_MUSEUM_FAULTS) {
      assert.ok(f.file.startsWith('src/server/'), `${f.id}: exhibits target engine source, got ${f.file}`)
      assert.ok(f.expectedRows.length > 0 && f.expectedRows.every(r => rowIds.has(r)), `${f.id}: unknown expected ledger row`)
      assert.notEqual(f.find, f.replace)
    }
  })

  test('bug museum: 100% kill rate, tree untouched, stale anchors and inert mutations fail closed', async () => {
    const stale = staleAnchorFault
    const inert = inertFault
    const run = await museumRun
    if (!run.ok) throw run.error
    const { summary } = run

    for (const f of museumTargets) {
      assert.equal(sha(f), museumTargetShas.get(f), `${f} was mutated on disk; faults must stay in memory`)
    }
    assert.equal(summary.baseline.ok, true, `un-faulted ledger baseline must be green: ${summary.baseline.failedRows.join(', ')}`)
    const museum = summary.faults.filter(f => BUG_MUSEUM_FAULTS.some(m => m.id === f.id))
    const escapedOrBroken = museum.filter(f => f.verdict !== 'caught').map(f => `${f.id}=${f.verdict}${f.error ? `(${f.error})` : ''}`)
    assert.deepEqual(escapedOrBroken, [], 'every museum exhibit must be caught by one of its expected ledger rows')
    assert.equal(museum.length, BUG_MUSEUM_FAULTS.length)
    assert.equal(summary.faults.find(f => f.id === stale.id)?.verdict, 'not_applied', 'a missing anchor is never counted as caught')
    assert.equal(summary.faults.find(f => f.id === stale.id)?.anchorMatches, 0)
    assert.equal(summary.faults.find(f => f.id === inert.id)?.verdict, 'escaped', 'a behavior-preserving mutation must surface as an escape')
    assert.equal(summary.ok, false, 'any non-caught exhibit fails the canary')
    assert.equal(summary.caught, BUG_MUSEUM_FAULTS.length)
    assert.equal(summary.killRate, `${BUG_MUSEUM_FAULTS.length}/${BUG_MUSEUM_FAULTS.length + 2}`)
  })

  test('bug museum: classification only credits failures in the exhibit\'s expected rows', () => {
    const fault = BUG_MUSEUM_FAULTS[0]!
    const run = (applied: boolean, failed: string[]) => ({
      ok: failed.length === 0, elapsedMs: 1, fixtureErrors: {},
      fault: { id: fault.id, applied, anchorMatches: applied ? 1 : 0, loaded: true },
      rows: LEDGER_ROWS.map(r => ({ id: r.id, ok: !failed.includes(r.id), missing: [], unexpected: [] })),
    })
    assert.equal(classifyFaultRun(fault, run(true, [fault.expectedRows[0]!])).verdict, 'caught')
    assert.equal(classifyFaultRun(fault, run(true, ['orm-py-vulnerable'])).verdict, 'escaped', 'an unrelated row failing is not a catch')
    assert.equal(classifyFaultRun(fault, run(true, [])).verdict, 'escaped')
    assert.equal(classifyFaultRun(fault, run(false, [fault.expectedRows[0]!])).verdict, 'not_applied')
  })

  // ---- 2. check-unwired active-engine reachability --------------------------------------------------------------

  const EMPTY_BASELINE: UnwiredBaseline = { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [] }

  function withSyntheticRepo(fn: (root: string) => void): void {
    const root = mkdtempSync(join(tmpdir(), 'kovo-t2-unwired-'))
    const put = (rel: string, text: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text) }
    try {
      put('src/server.ts', "import { Execution } from './server/execution.ts'\nexport const server = new Execution()\n")
      put('src/actions.ts', "export async function lazyAction() { const m = await import('./server/protocol/lazy-codec.ts'); return m.lazyCodec() }\n")
      put('src/server/execution.ts', [
        "import { liveHelper } from './engine/live-helper.ts'",
        "import { runRecon } from './discovery/providers/phase0-recon.ts'",
        'export class Execution { run() { return [liveHelper(), runRecon()] } }',
      ].join('\n'))
      put('src/server/discovery/providers/phase0-recon.ts', "import { legacyOnly } from '../../engine/legacy-only.ts'\nexport function runRecon() { return legacyOnly() }\n")
      put('src/server/engine/live-helper.ts', 'export function liveHelper() { return 1 }\n')
      put('src/server/engine/legacy-only.ts', 'export function legacyOnly() { return 2 }\n')
      put('src/server/engine/test-only.ts', 'export function testOnly() { return 3 }\n')
      put('src/server/discovery/audit/bench-only.ts', 'export function benchOnly() { return 4 }\n')
      put('src/server/engine/orphan.ts', 'export function orphan() { return 5 }\n')
      put('src/server/engine/shapes.ts', 'export interface Shape { readonly id: string }\n')
      put('src/server/protocol/lazy-codec.ts', 'export function lazyCodec() { return 6 }\n')
      put('tests/test-only.test.ts', "import { testOnly } from '../src/server/engine/test-only.ts'\ntestOnly()\n")
      put('scripts/bench.ts', "import { benchOnly } from '../src/server/discovery/audit/bench-only.ts'\nbenchOnly()\n")
      fn(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  test('check-unwired: active-engine module reached only via legacy / tests / scripts / nothing is flagged', () => {
    withSyntheticRepo(root => {
      const res = runUnwiredCheck({ rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false, activeEngineBaseline: [] })
      const ae = res.activeEngine
      const byFile = new Map(ae.unreachable.map(u => [u.file, u] as const))
      assert.equal(byFile.get('src/server/engine/legacy-only.ts')?.reason, 'legacy_only', 'imported only by phase0-recon: legacy transit confers no reachability')
      assert.deepEqual(byFile.get('src/server/engine/legacy-only.ts')?.importers, ['src/server/discovery/providers/phase0-recon.ts'])
      assert.equal(byFile.get('src/server/engine/test-only.ts')?.reason, 'test_only')
      assert.equal(byFile.get('src/server/discovery/audit/bench-only.ts')?.reason, 'scripts_only', 'benchmark scripts never make a module live')
      assert.equal(byFile.get('src/server/engine/orphan.ts')?.reason, 'orphan')
      for (const live of ['src/server/execution.ts', 'src/server/engine/live-helper.ts', 'src/server/protocol/lazy-codec.ts']) {
        assert.equal(byFile.has(live), false, `${live} is product-reachable (static or dynamic import) and must pass`)
      }
      assert.equal(byFile.has('src/server/engine/shapes.ts'), false, 'type-only modules are not wiring candidates')
      assert.deepEqual(ae.newUnreachable.map(u => u.file).sort(), [...byFile.keys()].sort(), 'empty baseline: every unreachable module is new')
      assert.equal(ae.unreachable.length, 4)
      assert.equal(res.ok, false, 'new unreachable active-engine modules fail the check')
    })
  })

  test('check-unwired: active-engine baseline ratchet absorbs known modules and reports stale entries', () => {
    withSyntheticRepo(root => {
      const known = ['src/server/discovery/audit/bench-only.ts', 'src/server/engine/legacy-only.ts', 'src/server/engine/orphan.ts', 'src/server/engine/test-only.ts']
      const res = runUnwiredCheck({
        rootDir: root, baseline: EMPTY_BASELINE, moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: false,
        activeEngineBaseline: [...known, 'src/server/engine/live-helper.ts'],
      })
      assert.deepEqual(res.activeEngine.newUnreachable, [])
      assert.deepEqual(res.activeEngine.staleBaseline, ['src/server/engine/live-helper.ts'], 'a baselined module that is now wired is a prune NOTE')
    })
  })

  test('check-unwired: active-engine constants are coherent (baseline entries live inside active zones; legacy outside)', () => {
    const inZone = (f: string): boolean => ACTIVE_ENGINE_ZONES.some(z => (z.endsWith('/') ? f.startsWith(z) : f === z))
    for (const b of ACTIVE_ENGINE_UNREACHABLE_BASELINE) assert.ok(inZone(b), `${b}: baseline entry outside active zones`)
    assert.equal(new Set(ACTIVE_ENGINE_UNREACHABLE_BASELINE).size, ACTIVE_ENGINE_UNREACHABLE_BASELINE.length)
    for (const l of LEGACY_ENGINE_MODULES) assert.equal(inZone(l), false, `${l}: a legacy module cannot also be an active zone`)
  })
})
