/**
 * DEVEX-FRICTION-FIX a: worker-gate.sh `phase_summary` names only real FAIL phases in `FAILED_PHASES=`; fail-fast
 * victims go to `ABORTED_PHASES=` and KILLED / INFRA phases to `INFRA_PHASES=`. The real shell functions are cut from
 * scripts/worker-gate.sh and run by bash; the shared parser (merge-gate-phases.mts `parseFailedPhases`) and the
 * dispatcher excerpt (kovo-dispatch-results.mjs `extractMergeErrorSummary`) read the new lines back.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { classifyGatePhases, parseFailedPhases } from '../scripts/lib/merge-gate-phases.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { extractMergeErrorSummary } = (await import(
  '../scripts/lib/kovo-dispatch-results.mjs' as string
)) as { extractMergeErrorSummary: (text: string, maxLines?: number) => string }

/** worker-gate.sh's `step` + `phase_secs` .. `phase_summary` definitions, verbatim. */
function phaseFunctions(): string {
  const lines = readFileSync(join(ROOT, 'scripts/worker-gate.sh'), 'utf8').split('\n')
  const step = lines.find(l => l.startsWith('step() {'))
  const start = lines.findIndex(l => l === 'phase_secs() {')
  const summary = lines.findIndex(l => l === 'phase_summary() {')
  const end = lines.findIndex((l, i) => i > summary && l === '}')
  assert.ok(
    step && start >= 0 && summary > start && end > summary,
    'worker-gate.sh phase functions found',
  )
  return [step, ...lines.slice(start, end + 1)].join('\n')
}

function gateSummary(rows: readonly (readonly [string, string, string])[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'gate-phase-lines-'))
  try {
    const records = rows.map(([status, label, body], i) => {
      const log = join(dir, `phase-${i}.log`)
      writeFileSync(log, body)
      return `phase_record ${status} ${JSON.stringify(label)} ${JSON.stringify(log)}`
    })
    const script = [phaseFunctions(), 'PHASE_ROWS=()', ...records, 'phase_summary'].join('\n')
    const r = spawnSync('bash', ['-c', script], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('phase_summary: FAILED_PHASES= names only FAIL rows; ABORTED and KILLED/INFRA get their own lines', () => {
  const out = gateSummary([
    ['PASS', 'static: lint', 'ok\n'],
    ['FAIL', 'typecheck', "src/a.ts(1,2): error TS2322: Type 'x'\n"],
    ['ABORTED', 'static: architecture anti-entropy ratchets', 'still running\n'],
    ['ABORTED', 'static: function growth', 'still running\n'],
    ['INFRA', 'static: prod deps', 'exit 124\n'],
    ['KILLED', 'fast behavioral suites', 'killed\n'],
  ])
  assert.match(out, /^worker-gate: FAILED_PHASES=typecheck$/m)
  assert.match(
    out,
    /^worker-gate: ABORTED_PHASES=static: architecture anti-entropy ratchets; static: function growth$/m,
  )
  assert.match(out, /^worker-gate: INFRA_PHASES=static: prod deps; fast behavioral suites$/m)
  assert.match(out, /^-- FAIL typecheck \(last 12 log lines\)$/m)
  assert.doesNotMatch(out, /^-- ABORTED /m, 'fail-fast victims print no tail')
  assert.deepEqual(
    parseFailedPhases(out).map(p => [p.status, p.label]),
    [
      ['FAIL', 'typecheck'],
      ['ABORTED', 'static: architecture anti-entropy ratchets'],
      ['ABORTED', 'static: function growth'],
      ['INFRA', 'static: prod deps'],
      ['KILLED', 'fast behavioral suites'],
    ],
  )
  assert.deepEqual(classifyGatePhases(out, { touchesKernel: false }), {
    repairable: true,
    reason: 'tsc',
  })
})

test('phase_summary: an INFRA-only gate prints an empty FAILED_PHASES= line and its INFRA_PHASES; a pass prints none', () => {
  const out = gateSummary([
    ['PASS', 'typecheck', ''],
    ['INFRA', 'fast behavioral suites', 'timeout\n'],
  ])
  assert.match(out, /^worker-gate: FAILED_PHASES=$/m)
  assert.match(out, /^worker-gate: INFRA_PHASES=fast behavioral suites$/m)
  assert.doesNotMatch(out, /ABORTED_PHASES=/)
  assert.deepEqual(
    parseFailedPhases(out).map(p => [p.status, p.label]),
    [['INFRA', 'fast behavioral suites']],
  )
  assert.doesNotMatch(gateSummary([['PASS', 'typecheck', '']]), /_PHASES=/)
})

test('extractMergeErrorSummary keeps the FAILED_PHASES block (with its collateral lines) in a full window', () => {
  const noise = Array.from({ length: 10 }, (_, i) => `merge-batch: step ${i} failed`)
  const text = [
    'worker-gate: FAILED_PHASES=typecheck',
    'worker-gate: ABORTED_PHASES=static: function growth',
    'worker-gate: INFRA_PHASES=fast behavioral suites',
    ...noise,
  ].join('\n')
  const summary = extractMergeErrorSummary(text, 5)
  const lines = summary.split('\n')
  assert.deepEqual(lines.slice(0, 3), text.split('\n').slice(0, 3))
  assert.deepEqual(
    parseFailedPhases(summary).map(p => p.status),
    ['FAIL', 'ABORTED', 'INFRA'],
  )
})

test('extractMergeErrorSummary restores the whole block when the window edge clips it partway', () => {
  const noise = Array.from({ length: 4 }, (_, i) => `merge-batch: step ${i} failed`)
  // An INFRA-only gate: empty FAILED_PHASES=, labels on INFRA_PHASES= (the window starts at the INFRA line).
  const infraOnly = [
    'worker-gate: FAILED_PHASES=',
    'worker-gate: INFRA_PHASES=fast behavioral suites',
    ...noise,
  ]
  const a = extractMergeErrorSummary(infraOnly.join('\n'), 5).split('\n')
  assert.deepEqual(a.slice(0, 2), infraOnly.slice(0, 2))
  assert.equal(a.length, 5)
  assert.deepEqual(a.slice(2), noise.slice(-3))
  assert.deepEqual(
    parseFailedPhases(a.join('\n')).map(p => [p.status, p.label]),
    [['INFRA', 'fast behavioral suites']],
  )
  // A window starting at the ABORTED_PHASES= line keeps ABORTED and INFRA too.
  const full = [
    'worker-gate: FAILED_PHASES=typecheck',
    'worker-gate: ABORTED_PHASES=static: function growth',
    'worker-gate: INFRA_PHASES=fast behavioral suites',
    ...noise,
  ]
  const b = extractMergeErrorSummary(full.join('\n'), 6).split('\n')
  assert.deepEqual(b.slice(0, 3), full.slice(0, 3))
  assert.equal(b.length, 6)
  assert.deepEqual(
    parseFailedPhases(b.join('\n')).map(p => p.status),
    ['FAIL', 'ABORTED', 'INFRA'],
  )
})

/** worker-gate.sh's named top-level function definition (`name() {` .. the first column-0 `}`), verbatim. */
function shellFunction(name: string): string {
  const lines = readFileSync(join(ROOT, 'scripts/worker-gate.sh'), 'utf8').split('\n')
  const start = lines.findIndex(l => l === `${name}() {`)
  const end = lines.findIndex((l, i) => i > start && l === '}')
  assert.ok(start >= 0 && end > start, `worker-gate.sh ${name}() found`)
  return lines.slice(start, end + 1).join('\n')
}

test('phase_verdict: a typecheck rc 2 (tsc type errors) is FAIL and blames; 75 / 124 / CRASHED stay INFRA', () => {
  // The real phase_status + phase_verdict, run from the repo root against the real merge-gate-phases.mts CLI.
  const verdict = (token: string): string => {
    const script = [
      'phase_record() { echo "ROW=$1"; }',
      shellFunction('phase_status'),
      shellFunction('phase_verdict'),
      'fail=0; GATE_INFRA=0',
      `phase_verdict typecheck /dev/null /dev/null "typecheck" ${token} || true`,
      'echo "fail=$fail infra=$GATE_INFRA"',
    ].join('\n')
    const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
    const r = spawnSync('bash', ['-c', script], { cwd: ROOT, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim().split('\n').at(-1) ?? ''
  }
  assert.equal(verdict('2'), 'fail=1 infra=0', 'tsc exit 2 = type errors on the merged tree')
  assert.equal(verdict('1'), 'fail=1 infra=0')
  for (const t of ['75', '124', '137', 'CRASHED']) assert.equal(verdict(t), 'fail=0 infra=1', t)
  assert.equal(verdict('0'), 'fail=0 infra=0')
})
