/**
 * Rung-1 (<5s) guard: R3-05 parity corpus / pin-signature DATA (`tests/parity/corpus/*.json`,
 * `tests/parity/pin-signatures/*.json`) is routed by the one `dataFileRoute` lookup to the parity/kernel-pin guard
 * suites plus the import-graph closure — in the merge gate's lane decision (real `worker-gate.sh --print-plan`; a
 * confirmation-kernel src file in the diff keeps it full), the pre-enqueue/merge-gate graph selector, and the worker
 * preflight selector. Parity runner code
 * (`tests/parity/harness.ts`) stays hard-protected (full lane), and `FAST_LANE=full` names that exact path even when
 * an earlier-sorted non-hard code path is in the diff.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectPreflightTests } from '../scripts/lib/preflight-test-select.ts'
import { computeImpactedTests, dataFileRoute } from '../scripts/lib/test-impact.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KERNEL_SRC = 'src/server/kernel/oracle.ts'
const PENDING = 'scripts/evidence-view-pending.json'
const CORPUS = 'tests/parity/corpus/r305-foo.json'
const SIGNATURE = 'tests/parity/pin-signatures/r305-foo.json'
const RUNNER = 'tests/parity/harness.ts'
const TIMINGS = 'scripts/fast-test-timings.json'
const BOUNDARY = 'src/server/boundary/b.ts'
const FILLER = ['gamma', 'delta', 'eps', 'zeta', 'eta', 'theta', 'iota', 'kappa']

function routeTests(file: string): readonly string[] {
  const route = dataFileRoute(file)
  assert.ok(route && route.mode !== 'full', `${file} has a scoped route`)
  return route.tests
}

function fixtureRepo(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const scratch = realpathSync(mkdtempSync(join(base, 'gate-speed-parity-')))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const repo = join(scratch, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put(KERNEL_SRC, 'export const k = 1\n')
  put('src/other.ts', 'export const other = 2\n')
  put('tests/alpha.test.ts', "import { k } from '../src/server/kernel/oracle.ts'\nvoid k\n")
  put('tests/beta.test.ts', "import { other } from '../src/other.ts'\nvoid other\n")
  for (const name of FILLER) put(`tests/${name}.test.ts`, 'export {}\n')
  for (const file of new Set([...routeTests(PENDING), ...routeTests(CORPUS)]))
    put(file, 'export {}\n')
  put(PENDING, '{"pending":[]}\n')
  put(CORPUS, '{"id":"r305-foo"}\n')
  put(SIGNATURE, '{"id":"r305-foo"}\n')
  put(RUNNER, 'export const runner = 1\n')
  for (const file of routeTests(TIMINGS)) put(file, 'export {}\n')
  put(TIMINGS, '{"files":{}}\n')
  put(BOUNDARY, 'export const b = 1\n')
  put('scripts/sync.sh', '#!/usr/bin/env bash\n')
  put('scripts/kernel-manifest.json', `{"version":1,"files":["${KERNEL_SRC}"]}\n`)
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  for (const name of [
    'lib/gate-graph-select.mts',
    'lib/gate-lane-plan.mts',
    'lib/test-impact.ts',
    'gen-kernel-manifest.ts',
    'test-tiers.ts',
  ])
    symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'batch')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  // The cap bounds a hang, never latency: a cold `--print-plan` (node start + TS import + import graph) measured
  // 0.7-3.6 s on a loaded host, so a tighter wall clock SIGTERMs a healthy plan under gate concurrency (status null).
  const gate = (flags: string[], extra: NodeJS.ProcessEnv = {}) =>
    spawnSync('bash', ['scripts/worker-gate.sh', ...flags], {
      cwd: repo,
      env: { ...env, ...extra },
      timeout: 30_000,
      encoding: 'utf8',
    })
  const plan = () => {
    const r = gate(['--print-plan'])
    assert.equal(r.status, 0, `signal=${r.signal} ${r.stdout}${r.stderr}`)
    return JSON.parse(r.stdout) as { mode: string; reason: string; scopedTestFiles?: string[] }
  }
  return { repo, scratch, put, gate, plan }
}

test('kernel oracle + corpus + pin-signature + scripts JSON -> scoped parity/kernel-pin + import-graph suites', t => {
  const { repo, put, plan } = fixtureRepo(t)
  put(CORPUS, '{"id":"r305-foo","v":2}\n')
  put(SIGNATURE, '{"id":"r305-foo","v":2}\n')
  put(PENDING, '{"pending":["x"]}\n')

  const merge = plan()
  assert.equal(merge.mode, 'graph', merge.reason)
  for (const file of [...routeTests(CORPUS), ...routeTests(PENDING)])
    assert.ok(merge.scopedTestFiles?.includes(file), `${file} selected: ${merge.scopedTestFiles}`)
  assert.ok(
    !merge.scopedTestFiles?.includes('tests/beta.test.ts'),
    'unrelated suite stays unselected',
  )
  assert.match(merge.reason, /\+ 3 kernel-metadata file\(s\)/)

  // The merge gate keeps a confirmation-kernel src file on the full lane; pre-enqueue traces its closure.
  put(KERNEL_SRC, 'export const k = 10\n')
  const kernelMerge = plan()
  assert.equal(kernelMerge.mode, 'full')
  assert.match(
    kernelMerge.reason,
    /touches confirmation-kernel file: src\/server\/kernel\/oracle\.ts$/,
  )
  const changed = [KERNEL_SRC, CORPUS, SIGNATURE, PENDING]
  const expected = [...routeTests(CORPUS), ...routeTests(PENDING), 'tests/alpha.test.ts']

  // Pre-enqueue (same selector, same table) agrees; its CLI default (no closure scope) stays fail-closed FULL.
  const impact = computeImpactedTests(repo, changed, { kernelScope: 'pre-enqueue-closure' })
  assert.equal(impact.mode, 'scoped', impact.reason)
  for (const file of expected) assert.ok(impact.selectedTests.includes(file), `${file} pre-enqueue`)
  assert.equal(computeImpactedTests(repo, [CORPUS]).mode, 'full')

  // Worker preflight ranks the parity guard suites at hop 1 (nothing imports them).
  const pf = selectPreflightTests(repo, changed, {
    budgetMs: 60_000,
    jobs: 4,
    expectedMs: () => 100,
  })
  assert.equal(pf.mode, 'scoped', pf.reason)
  for (const file of routeTests(CORPUS)) assert.equal(pf.hopsByTest[file], 1, `${file} hop 1`)
})

test('parity runner code (tests/parity/harness.ts) stays fail-closed on the full lane everywhere', t => {
  const { repo, put, plan } = fixtureRepo(t)
  put(CORPUS, '{"id":"r305-foo","v":2}\n')
  put(RUNNER, 'export const runner = 2\n')
  const merge = plan()
  assert.equal(merge.mode, 'full')
  assert.equal(merge.reason, `touches code/config path: ${RUNNER} (hard-protected)`)
  const impact = computeImpactedTests(repo, [CORPUS, RUNNER], {
    kernelScope: 'pre-enqueue-closure',
  })
  assert.equal(impact.mode, 'full')
  assert.match(impact.reason, /tests\/parity\/harness\.ts/)
  // A nested (non-flat) corpus path is not routed data either.
  assert.equal(dataFileRoute('tests/parity/corpus/nested/case.json'), undefined)
})

test('FAST_LANE=full names the exact hard-protected path, not an earlier-sorted code path', t => {
  const { scratch, put, gate } = fixtureRepo(t)
  put(KERNEL_SRC, 'export const k = 10\n')
  put(RUNNER, 'export const runner = 2\n')
  // Stop the real gate right after its scope banner: a scratch root inside a foreign work tree exits 75 (no verdict).
  const foreign = join(scratch, 'foreign')
  mkdirSync(foreign)
  execFileSync('git', ['init', '-q'], { cwd: foreign })
  const r = gate([], { KOVO_TMPDIR: foreign })
  assert.equal(r.status, 75, `signal=${r.signal} ${r.stdout}${r.stderr}`)
  assert.ok(
    r.stdout.includes(
      `worker-gate: FAST_LANE=full (touches code/config path: ${RUNNER} (hard-protected))`,
    ),
    r.stdout,
  )
  assert.ok(!r.stdout.includes(`code/config path: ${KERNEL_SRC}`), r.stdout)
})

test('timing seed: scoped merge-gate lane alone; a co-changed full trigger is named, never the seed', t => {
  const { put, plan } = fixtureRepo(t)
  put(TIMINGS, '{"files":{"tests/alpha.test.ts":1}}\n')
  const seed = plan()
  assert.equal(seed.mode, 'graph', seed.reason)
  assert.ok(seed.scopedTestFiles?.includes('tests/fast-test-timings-coverage.test.ts'), seed.reason)
  assert.ok(
    !seed.scopedTestFiles?.includes('tests/beta.test.ts'),
    'unrelated suite stays unselected',
  )

  // An unreferenced shell script forces FULL through the graph selector: the reason names it, not the seed.
  put('scripts/sync.sh', '#!/usr/bin/env bash\necho 2\n')
  const sh = plan()
  assert.equal(sh.mode, 'full')
  assert.match(sh.reason, /^graph selector: .*: scripts\/sync\.sh /)
  assert.ok(!sh.reason.startsWith(`touches code/config path: ${TIMINGS}`), sh.reason)

  // A co-changed boundary-layer file is graph-scoped (no whole-layer FULL rule): the seed stays scoped beside it.
  put('scripts/sync.sh', '#!/usr/bin/env bash\n')
  put(BOUNDARY, 'export const b = 2\n')
  const boundary = plan()
  assert.equal(boundary.mode, 'graph', boundary.reason)
  assert.ok(
    boundary.scopedTestFiles?.includes('tests/fast-test-timings-coverage.test.ts'),
    boundary.reason,
  )
})
