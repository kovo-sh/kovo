/**
 * Quirk-kit Rung-1 pins (zero-LLM matrix v2, Wave 0): covering-array certificate, open-FN ratchet, signature-locked
 * shrinker, non-vacuous clean gate, and the replay CLI spawned as a real process against a temp cell registry.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  NOT_APPLICABLE,
  generateCoveringArray,
  projectApplicable,
  verifyCoveringArrayCertificate,
} from './helpers/quirk-kit/covering-array.ts'
import type { CoveringSpec, PartialRow } from './helpers/quirk-kit/covering-array.ts'
import {
  KNOWN_OPEN_FP_CELLS,
  assertNonVacuousCleanVerdict,
  evaluateOpenFnRatchet,
  parseKnownOpenFn,
  shrinkQuirkCounterexample,
} from './helpers/quirk-kit/ratchet-and-shrink.ts'
import type {
  FailureSignature,
  KnownOpenFnEntry,
  QuirkCellOutcome,
  QuirkCounterexample,
} from './helpers/quirk-kit/ratchet-and-shrink.ts'

// ---------------------------------------------------------------------------------------------------------------------
// Covering array + certificate
// ---------------------------------------------------------------------------------------------------------------------

const MATRIX_SPEC: CoveringSpec = {
  axes: {
    handler: ['json-body', 'form-body', 'path-param', 'redirect'],
    denial: ['status-403', 'status-404', 'empty-200'],
    codec: ['utf8', 'gzip', 'chunked', NOT_APPLICABLE],
    identity: ['owner', 'peer-tenant', 'anonymous'],
    transport: ['h1', 'h2'],
    ordering: ['in-order', 'reversed'],
  },
  coreAxes: ['handler', 'denial', 'codec', 'identity'],
  // Closed constraints: redirects carry no body (codec projects away); anonymous callers never see an empty-200 denial.
  valid: (r: PartialRow) => {
    if (
      r.handler !== undefined &&
      r.codec !== undefined &&
      (r.handler === 'redirect') !== (r.codec === NOT_APPLICABLE)
    )
      return false
    return !(r.identity === 'anonymous' && r.denial === 'empty-200')
  },
  seed: 0x5eed,
}

describe('quirk covering array', () => {
  it('a complete constrained mixed-strength array passes the independent certificate deterministically', () => {
    const rows = generateCoveringArray(MATRIX_SPEC)
    const cert = verifyCoveringArrayCertificate(MATRIX_SPEC, rows)
    assert.deepEqual(cert.uncovered, [])
    assert.deepEqual(cert.invalidRows, [])
    assert.equal(cert.ok, true)
    assert.ok(cert.requiredTuples > 100, `requiredTuples=${cert.requiredTuples}`)
    assert.ok(
      rows.length < 4 * 3 * 4 * 3 * 2 * 2,
      'covering array must be smaller than the cartesian product',
    )
    assert.deepEqual(generateCoveringArray(MATRIX_SPEC), rows, 'same seed -> same rows')
    for (let seed = 1; seed <= 24; seed++) {
      const cert = verifyCoveringArrayCertificate(
        MATRIX_SPEC,
        generateCoveringArray({ ...MATRIX_SPEC, seed }),
      )
      assert.equal(cert.ok, true, `seed ${seed}: ${JSON.stringify(cert.uncovered.slice(0, 3))}`)
    }
    for (const row of rows) {
      assert.deepEqual(Object.keys(row), Object.keys(MATRIX_SPEC.axes))
      assert.equal('codec' in projectApplicable(row), row.handler !== 'redirect')
    }
  })

  it('an array that is pairwise-complete but misses core 3-tuples fails with the exact uncovered triples', () => {
    const spec: CoveringSpec = {
      axes: { a: ['0', '1'], b: ['0', '1'], c: ['0', '1'] },
      coreAxes: ['a', 'b', 'c'],
      valid: () => true,
      seed: 1,
    }
    const xorRows = [
      { a: '0', b: '0', c: '0' },
      { a: '0', b: '1', c: '1' },
      { a: '1', b: '0', c: '1' },
      { a: '1', b: '1', c: '0' },
    ]
    assert.equal(
      verifyCoveringArrayCertificate({ ...spec, coreAxes: [] }, xorRows).ok,
      true,
      'all pairs are covered',
    )
    const cert = verifyCoveringArrayCertificate(spec, xorRows)
    assert.equal(cert.ok, false)
    assert.deepEqual(cert.uncovered, [
      { a: '0', b: '0', c: '1' },
      { a: '0', b: '1', c: '0' },
      { a: '1', b: '0', c: '0' },
      { a: '1', b: '1', c: '1' },
    ])
    assert.equal(verifyCoveringArrayCertificate(spec, generateCoveringArray(spec)).ok, true)
  })

  it('rows that violate the constraint or are incomplete are invalid and cover nothing', () => {
    const rows = generateCoveringArray(MATRIX_SPEC)
    const bad = { ...rows[0]!, identity: 'anonymous', denial: 'empty-200' }
    const cert = verifyCoveringArrayCertificate(MATRIX_SPEC, [
      ...rows,
      bad,
      { handler: 'redirect' },
    ])
    assert.deepEqual(cert.invalidRows, [rows.length, rows.length + 1])
    assert.equal(cert.ok, false)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Open-FN ratchet
// ---------------------------------------------------------------------------------------------------------------------

const outcome = (
  cellId: string,
  polarity: 'vuln' | 'clean',
  confirmed: boolean,
  reasonCode: string,
): QuirkCellOutcome => ({
  cellId,
  polarity,
  confirmed,
  round1Confirmed: confirmed,
  failedStage: confirmed ? null : 'terminal-impact',
  reasonCode,
  adjudicator: 'kernel',
})

describe('open-FN ratchet', () => {
  const known: KnownOpenFnEntry[] = [
    { cell: 'h=redirect/d=404:vuln', reasonCode: 'no-terminal-impact', ticket: 'QK-1' },
  ]
  const baseline = [
    outcome('h=redirect/d=404:vuln', 'vuln', false, 'no-terminal-impact'),
    outcome('h=json/d=403:vuln', 'vuln', true, 'confirmed'),
    outcome('h=json/d=403:clean', 'clean', false, 'denied-by-policy'),
  ]
  const kinds = (k: readonly KnownOpenFnEntry[], o: readonly QuirkCellOutcome[]) =>
    evaluateOpenFnRatchet(k, o).failures.map(f => f.kind)

  it('passes on an exact-set match and has no FP waiver path', () => {
    assert.deepEqual(evaluateOpenFnRatchet(known, baseline), {
      ok: true,
      failures: [],
      knownOpen: 1,
    })
    assert.equal(KNOWN_OPEN_FP_CELLS.length, 0)
    // @ts-expect-error FP waivers are banned at the type level: the list is the empty tuple type.
    const smuggled: typeof KNOWN_OPEN_FP_CELLS = ['h=json/d=403:clean']
    assert.equal(smuggled.length, 1)
  })

  it('fails on a new FN, reasonCode drift, a graduated entry, a stale entry, and a clean FP', () => {
    assert.deepEqual(
      kinds(known, [...baseline, outcome('h=form/d=404:vuln', 'vuln', false, 'masked')]),
      ['new-fn'],
    )
    assert.deepEqual(
      kinds(known, [
        outcome('h=redirect/d=404:vuln', 'vuln', false, 'stage-timeout'),
        ...baseline.slice(1),
      ]),
      ['reason-drift'],
    )
    const win = evaluateOpenFnRatchet(known, [
      outcome('h=redirect/d=404:vuln', 'vuln', true, 'confirmed'),
      ...baseline.slice(1),
    ])
    assert.deepEqual(
      win.failures.map(f => f.kind),
      ['ratchet-win'],
    )
    assert.match(win.failures[0]!.message, /^\[RATCHET-WIN\]/)
    assert.deepEqual(kinds(known, baseline.slice(1)), ['stale'])
    assert.deepEqual(
      kinds(known, [
        ...baseline.slice(0, 2),
        outcome('h=json/d=403:clean', 'clean', true, 'confirmed'),
      ]),
      ['fp'],
    )
  })

  it('rejects any :clean or fp-* key in known-open-fn.json, duplicates, and malformed documents', () => {
    const clean = [...known, { cell: 'h=json/d=403:clean', reasonCode: 'x', ticket: 'QK-2' }]
    assert.ok(kinds(clean, baseline).includes('fp-waiver-key'))
    assert.ok(
      kinds(
        [...known, { cell: 'fp-legacy:vuln', reasonCode: 'x', ticket: 'QK-3' }],
        baseline,
      ).includes('fp-waiver-key'),
    )
    assert.ok(kinds([...known, ...known], baseline).includes('duplicate-entry'))
    assert.deepEqual(parseKnownOpenFn({ version: 1, entries: known }), known)
    assert.throws(() => parseKnownOpenFn({ entries: known }), /version: 1/)
    assert.throws(
      () => parseKnownOpenFn({ version: 1, entries: [{ cell: 'a:vuln', reasonCode: 'r' }] }),
      /ticket/,
    )
    assert.throws(
      () => parseKnownOpenFn({ version: 1, entries: [{ ...known[0], waiver: true }] }),
      /unknown keys/,
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Signature-locked shrinker
// ---------------------------------------------------------------------------------------------------------------------

const MASKED: FailureSignature = {
  confirmed: false,
  failedStage: 'terminal-impact',
  reasonCode: 'quirk-stack-masked',
}
/** Planted fault: q2+q4+q5 at depth>=3 masks the finding. Drift traps: q2+q5 alone is a parse error; q3 without q6 throws. */
function plantedRun(cx: QuirkCounterexample): FailureSignature {
  const has = (q: string) => cx.quirks.includes(q)
  if (has('q3') && !has('q6')) throw new Error('synthetic stage timeout')
  if (has('q2') && has('q5') && !has('q4'))
    return { confirmed: false, failedStage: 'parse', reasonCode: 'syntax-error' }
  if (has('q2') && has('q4') && has('q5') && cx.knobs.depth! >= 3) return MASKED
  return { confirmed: true, failedStage: null, reasonCode: 'confirmed' }
}

describe('failure-signature-locked shrinker', () => {
  it('reduces a planted 3-quirk fault to the exact minimal stack and lowest knobs without drifting', async () => {
    const original = { quirks: ['q1', 'q2', 'q3', 'q4', 'q5', 'q6'], knobs: { depth: 9, width: 7 } }
    const res = await shrinkQuirkCounterexample(original, {
      run: plantedRun,
      knobFloors: { depth: 0, width: 1 },
      maxRuns: 200,
    })
    assert.deepEqual(res.lockedSignature, MASKED)
    assert.deepEqual(res.minimal, { quirks: ['q2', 'q4', 'q5'], knobs: { depth: 3, width: 1 } })
    assert.deepEqual(plantedRun(res.minimal), MASKED)
    assert.equal(res.exhausted, false)
    assert.ok(res.erroredCandidates > 0, 'thrown candidates were seen and rejected')
    assert.deepEqual(
      plantedRun({ quirks: ['q2', 'q5'], knobs: res.minimal.knobs }).reasonCode,
      'syntax-error',
      'drift trap is live',
    )
  })

  it('stops at the run budget and requires a floor for every knob', async () => {
    const original = { quirks: ['q1', 'q2', 'q3', 'q4', 'q5', 'q6'], knobs: { depth: 9 } }
    const res = await shrinkQuirkCounterexample(original, {
      run: plantedRun,
      knobFloors: { depth: 0 },
      maxRuns: 3,
    })
    assert.equal(res.exhausted, true)
    assert.equal(res.runs, 3)
    assert.deepEqual(
      plantedRun(res.minimal),
      MASKED,
      'partial result still reproduces the locked signature',
    )
    await assert.rejects(
      shrinkQuirkCounterexample(original, { run: plantedRun, knobFloors: {}, maxRuns: 9 }),
      /no floor/,
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Non-vacuous clean gate
// ---------------------------------------------------------------------------------------------------------------------

describe('non-vacuous clean verdict', () => {
  const clean = outcome('h=json/d=403:clean', 'clean', false, 'denied-by-policy')
  const truth = { fixtureId: 'twin-json-403', vulnerable: false }

  it('accepts a kernel rejection of an independently clean fixture', () => {
    assert.doesNotThrow(() => assertNonVacuousCleanVerdict(clean, truth))
  })

  it('rejects infra/script errors posing as confirmed:false, Round-1 confirms, and vulnerable ground truth', () => {
    assert.throws(
      () =>
        assertNonVacuousCleanVerdict(
          { ...clean, adjudicator: 'infra', reasonCode: 'ECONNREFUSED' },
          truth,
        ),
      /from infra/,
    )
    assert.throws(
      () =>
        assertNonVacuousCleanVerdict(
          { ...clean, adjudicator: 'script', reasonCode: 'SyntaxError' },
          truth,
        ),
      /from script/,
    )
    assert.throws(
      () => assertNonVacuousCleanVerdict({ ...clean, round1Confirmed: true }, truth),
      /Round 1 confirmed/,
    )
    assert.throws(
      () => assertNonVacuousCleanVerdict(clean, { ...truth, vulnerable: true }),
      /ground truth is vulnerable/,
    )
    assert.throws(
      () => assertNonVacuousCleanVerdict({ ...clean, polarity: 'vuln' }, truth),
      /VACUOUS-CLEAN/,
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Replay CLI (real process)
// ---------------------------------------------------------------------------------------------------------------------

const SCRIPT = resolve('scripts/replay-quirk-cell.mts')
const REGISTRY_SRC = `
const MASKED = ${JSON.stringify(MASKED)}
const plantedRun = ${plantedRun.toString()}
const wrap = (cellId, polarity) => input => {
  input.trace('seed=' + input.seed.toString(16) + ' quirks=' + input.quirks.join(','))
  const s = plantedRun(input)
  return { ...s, cellId, polarity, round1Confirmed: s.confirmed, adjudicator: 'kernel' }
}
export const quirkCells = {
  'planted:vuln': { polarity: 'vuln', quirks: ['q1', 'q2', 'q3', 'q4', 'q5', 'q6'], knobs: { depth: 9 }, knobFloors: { depth: 0 }, run: wrap('planted:vuln', 'vuln') },
  'planted:crash': { polarity: 'vuln', quirks: ['q3'], knobs: {}, knobFloors: {}, run: wrap('planted:crash', 'vuln') },
  'planted:clean': { polarity: 'clean', quirks: ['q1'], knobs: {}, knobFloors: {}, run: input => ({ ...wrap('planted:clean', 'clean')(input), confirmed: false, round1Confirmed: false, reasonCode: 'denied' }) },
}
`

describe('replay-quirk-cell CLI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'quirk-replay-'))
  after(() => rmSync(dir, { recursive: true, force: true }))
  const registry = join(dir, 'cells.mts')
  writeFileSync(registry, REGISTRY_SRC.replace('function plantedRun(cx)', 'function (cx)'))
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, '--registry', registry, ...args], {
      encoding: 'utf8',
      timeout: 10_000,
    })

  it('reproduces, shrinks, traces, and emits a corpus entry for a vulnerable cell', () => {
    const corpus = join(dir, 'corpus.json')
    const r = run(
      '--cell',
      'planted:vuln',
      '--seed',
      '0x2A',
      '--shrink',
      '--trace',
      '--json',
      '--emit-corpus',
      corpus,
    )
    assert.equal(r.status, 1, r.stderr)
    assert.ok(r.stdout.length > 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.seedHex, '0x2a')
    assert.equal(report.reproduced, true)
    assert.deepEqual(report.shrink.minimal, { quirks: ['q2', 'q4', 'q5'], knobs: { depth: 3 } })
    assert.match(r.stderr, /\[trace\] seed=2a quirks=q1,q2,q3,q4,q5,q6/)
    const entry = JSON.parse(readFileSync(corpus, 'utf8'))
    assert.deepEqual(entry.signature, MASKED)
    assert.deepEqual(entry.minimal.quirks, ['q2', 'q4', 'q5'])
  })

  it('exits 0 with human output when a clean cell is rejected, 2 on usage errors, and 3 when the cell crashes', () => {
    const ok = run('--cell', 'planted:clean', '--seed', 'ff')
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(ok.stdout, /outcome matches polarity/)
    assert.equal(run('--cell', 'nope', '--seed', '1').status, 2)
    assert.equal(run('--cell', 'planted:clean', '--seed', 'zz').status, 2)
    assert.equal(run('--cell', 'planted:clean', '--seed', '1', '--bogus').status, 2)
    const crash = run('--cell', 'planted:crash', '--seed', '1')
    assert.equal(crash.status, 3)
    assert.match(crash.stderr, /cell crashed: Error: synthetic stage timeout/)
  })
})
