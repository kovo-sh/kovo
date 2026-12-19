/**
 * GATE_TREE_CACHE hit rate (SPEED-UP-PIPELINE c): the real producer entry (`recordPreEnqueuePass`) writes a receipt
 * the merge gate's consumer (`resolveAttestedGate`) finds in the same state dir, and every gate line names the fast
 * tests it saved. Pins: (a) an exact merged-tree hit; (b) a delta hit when main moved only on files the selection
 * cannot reach; (c) an impacted file on main is never credited, and a selection-machinery edit misses; the gate
 * fingerprint is a pure function of the tree (no host checkout copy); the row-count ceiling evicts expired, then
 * static-only, then the oldest rows, and an aged-out ticket misses as `expired`, never `missing`. Real git + worktrees.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { retainReceiptRows } from '../scripts/lib/pre-enqueue-receipt-retention.mts'
import {
  ownSelectionMiss,
  readTreeVerificationReceipts,
  recordPreEnqueuePass,
  TREE_ATTESTATION_VERSION,
  resolveAttestedGate,
  treeAttestationPath,
  treeGateFingerprint,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const CANARY = 'tests/sys-contract-canary.test.ts'
/** The gate fingerprint's in-tree files (pre-enqueue-tree-attestation.mts `TREE_FILES`, in order). */
const SELECTION_FILES = [
  'scripts/worker-gate.sh',
  'scripts/lib/preflight-test-select.ts',
  'scripts/lib/test-impact.ts',
  'scripts/lib/gate-graph-select.mts',
  'scripts/run-fast-tests.sh',
  'scripts/test-tiers.ts',
  'scripts/lib/gate-lane-plan.mts',
  'scripts/lib/test-impact-routes.mts',
]
const REQUIRED = ['tests/a.test.ts', 'tests/b.test.ts', CANARY]
const RAN = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', CANARY]
/** Noon UTC: a +61 minute lookup never crosses the toolchain's UTC day bucket. */
const T0 = Date.UTC(2026, 11, 17, 12, 0, 0)
const MIN = 60_000
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const git: TreeGit = (cwd, args) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
}
function sh(cwd: string, ...args: string[]): string {
  const r = git(cwd, args)
  assert.ok(r.ok, `git ${args.join(' ')}`)
  return r.out
}

/** Capture the producer's stderr telemetry line(s). */
function stderrOf(fn: () => void): string {
  const write = process.stderr.write.bind(process.stderr)
  let out = ''
  process.stderr.write = ((chunk: string | Uint8Array) => {
    out += String(chunk)
    return true
  }) as typeof process.stderr.write
  try {
    fn()
  } finally {
    process.stderr.write = write
  }
  return out
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-receipt-reuse-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const files: Record<string, string> = {
    'scripts/worker-gate.sh':
      '#!/usr/bin/env bash\n[[ "$1" == "--print-plan" ]] && { cat scripts/plan.json; exit 0; }\nexit 3\n',
    'scripts/plan.json': JSON.stringify({
      mode: 'graph',
      fastTestMode: 'scoped',
      scopedTestFiles: REQUIRED,
    }),
    'scripts/test-tiers.ts': 'export const tiers = 1\n',
    'scripts/lib/gate-lane-plan.mts': 'export const lane = 1\n',
    'scripts/lib/test-impact-routes.mts': 'export const routes = 1\n',
    'scripts/kernel-manifest.json': '{"version":1,"files":["src/kernel.ts"]}\n',
    'src/lib.ts': 'export const lib = 1\n',
    'src/other.ts': 'export const other = 1\n',
    'src/unrelated.ts': 'export const unrelated = 1\n',
    'tests/a.test.ts': "import { lib } from '../src/lib.ts'\nvoid lib\n",
    'tests/b.test.ts': "import { other } from '../src/other.ts'\nvoid other\n",
    'tests/c.test.ts': 'export {}\n',
    [CANARY]: 'export {}\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  chmodSync(join(repo, 'scripts/worker-gate.sh'), 0o755)
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  const base = sh(repo, 'rev-parse', 'main')
  const commitOn = (branch: string, from: string, edits: Record<string, string>) => {
    sh(repo, 'checkout', '-q', '-B', branch, from)
    for (const [rel, text] of Object.entries(edits)) writeFileSync(join(repo, rel), text)
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', branch)
    const sha = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'checkout', '-q', '--detach')
    return sha
  }
  const merge = (onto: string, tip: string) => {
    const tree = sh(repo, 'merge-tree', '--write-tree', onto, tip).split('\n')[0]!
    return sh(repo, 'commit-tree', tree, '-p', onto, '-p', tip, '-m', 'm')
  }
  const env: Record<string, string> = { KOVO_STATE_DIR: join(dir, 'state') }
  /** The real producer entry (pre-enqueue-check.mts `runPrepared`'s clean-pass call): returns its stderr line. */
  const produce = (name: string, at: number, selection = 'scoped: graph') => {
    const head = commitOn(name, base, { 'src/other.ts': `export const other = '${name}'\n` })
    const mergedSha = merge(base, head)
    const pgit = (cwd: string, args: string[]) => {
      const r = git(cwd, args)
      return { code: r.ok ? 0 : 1, stdout: r.out }
    }
    const input = {
      git: pgit,
      repoRoot: repo,
      baseSha: base,
      mergedSha,
      branch: name,
      headSha: head,
    }
    const realNow = Date.now
    Date.now = () => at
    try {
      const line = stderrOf(() =>
        recordPreEnqueuePass({ ...input, selection, ran: RAN, checks: ['tsc', 'static'] }, env),
      )
      return { head, mergedSha, line }
    } finally {
      Date.now = realNow
    }
  }
  const resolveOn = (baseSha: string, tipSha: string, now = T0 + MIN) =>
    resolveAttestedGate(
      { repo, baseSha, tipSha, baseRef: 'main', git },
      { env: { ...process.env, ...env }, now },
    )
  return { repo, env, base, commitOn, merge, produce, resolveOn }
}

test('(a) a clean pass writes the receipt the gate consumer reads; an exact merged tree hits', async t => {
  const s = setup(t)
  const b1 = s.produce('b1', T0)
  const file = treeAttestationPath(s.env)
  assert.match(b1.line, /^PRE_ENQUEUE_RECEIPT branch=b1 head=[0-9a-f]{12} tree=[0-9a-f]{12} /)
  assert.ok(b1.line.includes(' coverage=suites lane=scoped ran=4 checks=tsc+static '), b1.line)
  assert.ok(b1.line.trimEnd().endsWith(` file=${file}`), b1.line)
  const r = await s.resolveOn(s.base, b1.mergedSha)
  assert.equal(r.hit, true, r.line)
  // 3 required, all attested: the canary re-runs, 2 saved.
  assert.match(
    r.line,
    /^GATE_TREE_CACHE_HIT tree=\S+ lane=scoped saved_tests=2 required_lane=scoped /,
  )
  // A pass that verified nothing names why it left no receipt (never a silent drop).
  const skipped = s.produce('b9', T0, 'docs-only')
  assert.equal(readTreeVerificationReceipts(file).length, 2)
  const none = stderrOf(() =>
    recordPreEnqueuePass(
      {
        git: () => ({ code: 0, stdout: '' }),
        repoRoot: s.repo,
        baseSha: s.base,
        mergedSha: skipped.mergedSha,
        branch: 'b8',
        headSha: skipped.head,
        selection: 'docs-only',
        ran: [],
      },
      s.env,
    ),
  )
  assert.equal(
    none,
    `PRE_ENQUEUE_RECEIPT_SKIPPED branch=b8 head=${skipped.head.slice(0, 12)} reason=no_check_verified\n`,
  )
})

test('(b) main moved only on a file no selected suite reaches: delta hit credits every unreached suite', async t => {
  const s = setup(t)
  const b1 = s.produce('b1', T0)
  const main2 = s.commitOn('main', s.base, { 'src/unrelated.ts': 'export const unrelated = 2\n' })
  const r = await s.resolveOn(main2, s.merge(main2, b1.head))
  assert.equal(r.hit, true, r.line)
  assert.ok(r.line.startsWith('GATE_TREE_CACHE_DELTA files=1 '), r.line)
  if (r.hit) assert.ok(!r.files.includes('tests/a.test.ts') && !r.files.includes('tests/b.test.ts'))
  assert.match(r.line, / saved_tests=2 branch=b1 /)
})

test('(c) an impacted file on main is never credited; a selection-machinery edit misses', async t => {
  const s = setup(t)
  const b1 = s.produce('b1', T0)
  const main2 = s.commitOn('main', s.base, { 'src/lib.ts': 'export const lib = 2\n' })
  const r = await s.resolveOn(main2, s.merge(main2, b1.head))
  assert.equal(r.hit, true, r.line)
  if (r.hit) assert.ok(r.files.includes('tests/a.test.ts'), `impacted suite credited: ${r.line}`)
  assert.match(r.line, / saved_tests=1 branch=b1 /)
  for (const file of [
    'scripts/test-tiers.ts',
    'scripts/lib/gate-lane-plan.mts',
    'scripts/lib/test-impact-routes.mts',
  ]) {
    const changedBase = s.commitOn('main', s.base, { [file]: 'export const changed = 2\n' })
    const moved = await s.resolveOn(changedBase, s.merge(changedBase, b1.head))
    assert.equal(moved.hit, false, `${file}: ${moved.line}`)
    assert.ok(
      moved.line.endsWith(
        ' saved_tests=0 delta=no_ticket_attestation:fingerprint_changed reason=no_attestation',
      ),
      `${file}: ${moved.line}`,
    )
  }
})

test('the gate fingerprint is tree-bound: unrelated files keep it, any in-tree selection file moves it', t => {
  const s = setup(t)
  const fp = (sha: string) => treeGateFingerprint(git, s.repo, sha)
  const helper = s.commitOn('h', s.base, { 'scripts/lib-helper.mts': 'export const h = 1\n' })
  assert.equal(fp(helper), fp(s.base))
  const tiers = s.commitOn('t', s.base, { 'scripts/test-tiers.ts': 'export const tiers = 3\n' })
  assert.notEqual(fp(tiers), fp(s.base))
  // Exactly version + the tree's selection-file blob ids: no host checkout copy enters it.
  const blob = (p: string) =>
    git(s.repo, ['rev-parse', '--verify', '--quiet', `${s.base}:${p}`]).out || 'absent'
  const parts = [TREE_ATTESTATION_VERSION, ...SELECTION_FILES.map(p => `${p}=${blob(p)}`)]
  assert.equal(fp(s.base), createHash('sha256').update(parts.join('\n')).digest('hex'))
})

test('an aged-out ticket receipt survives the next write and misses as expired, not missing', async t => {
  const s = setup(t)
  const b1 = s.produce('b1', T0)
  s.produce('b2', T0 + 61 * MIN) // a later writer no longer deletes the expired row
  const main2 = s.commitOn('main', s.base, { 'src/unrelated.ts': 'export const unrelated = 2\n' })
  const r = await s.resolveOn(main2, s.merge(main2, b1.head), T0 + 62 * MIN)
  assert.ok(
    r.line.endsWith(' saved_tests=0 delta=no_ticket_attestation:expired reason=no_attestation'),
    r.line,
  )
})

test('the row ceiling evicts expired, then static-only, then the oldest rows (file order kept)', () => {
  const row = (id: string, passedAt: number, kind: 'suites' | 'static-only' = 'suites') => ({
    id,
    passedAt,
    coverage: { kind },
  })
  const rows = [
    row('old', 0),
    row('live1', 100),
    row('static', 110, 'static-only'),
    row('live2', 120),
  ]
  const at = { now: 130, windowMs: 60 }
  assert.deepEqual(
    retainReceiptRows(rows, { ...at, room: 4 }).kept.map(r => r.id),
    ['old', 'live1', 'static', 'live2'],
  )
  assert.deepEqual(retainReceiptRows(rows, { ...at, room: 3 }), {
    kept: [rows[1], rows[2], rows[3]],
    evicted: 1,
  })
  assert.deepEqual(
    retainReceiptRows(rows, { ...at, room: 2 }).kept.map(r => r.id),
    ['live1', 'live2'],
  )
  assert.deepEqual(
    retainReceiptRows(rows, { ...at, room: 1 }).kept.map(r => r.id),
    ['live2'],
  )
})

test('a gate on its own selection logs one GATE_TREE_CACHE_MISS line with saved_tests=0', () => {
  assert.deepEqual(ownSelectionMiss('own_selection:residual'), {
    hit: false,
    reason: 'own_selection:residual',
    line: 'GATE_TREE_CACHE_MISS tree=- saved_tests=0 reason=own_selection:residual',
  })
})
