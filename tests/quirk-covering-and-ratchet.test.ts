/**
 * Quirk-kit Rung-1 pins (zero-LLM matrix v2, Wave 0): covering-array certificate, open-FN ratchet, signature-locked
 * shrinker, and non-vacuous clean gate.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { describe, it } from 'node:test'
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
  loadOpenFnTargets,
  loadOverstrictFn,
  matchOpenFnExact,
  openFnStem,
  overstrictFnStem,
  parseOpenFnTarget,
  parseOverstrictFn,
  serializeOpenFnTarget,
  serializeOverstrictFn,
  shrinkQuirkCounterexample,
} from './helpers/quirk-kit/ratchet-and-shrink.ts'
import type {
  FailureSignature,
  KnownOpenFnEntry,
  OpenFnTarget,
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

  it('rejects any :clean or fp-* key, duplicates, and malformed per-item over-strict records', () => {
    const clean = [...known, { cell: 'h=json/d=403:clean', reasonCode: 'x', ticket: 'QK-2' }]
    assert.ok(kinds(clean, baseline).includes('fp-waiver-key'))
    assert.ok(
      kinds(
        [...known, { cell: 'fp-legacy:vuln', reasonCode: 'x', ticket: 'QK-3' }],
        baseline,
      ).includes('fp-waiver-key'),
    )
    assert.ok(kinds([...known, ...known], baseline).includes('duplicate-entry'))
    const entry = { cell: 'oracle_x:benign_noise', reasonCode: 'veto_code', ticket: 'QK-4' }
    const stem = overstrictFnStem(entry.cell)
    const text = serializeOverstrictFn(entry)
    assert.equal(stem, 'oracle_x.benign_noise')
    assert.deepEqual(parseOverstrictFn(stem, text), entry)
    assert.throws(() => parseOverstrictFn('oracle_x.other', text), /stem/)
    assert.throws(() => parseOverstrictFn(stem, text.replace('\n}', '}')), /canonical/)
    assert.throws(() => parseOverstrictFn(stem, text.replace('tdd_target', 'active')), /tdd_target/)
    assert.throws(() => parseOverstrictFn(stem, text.replace('"QK-4"', '""')), /ticket/)
    const extra = JSON.stringify({ ...JSON.parse(text), waiver: true }, null, 2)
    assert.throws(() => parseOverstrictFn(stem, extra), /keys must be/)
  })

  it('every committed over-strict FN record loads (auto-discovered, no monolithic ledger)', () => {
    const dir = new URL('./fixtures/kernel-fuzz/overstrict-fn/', import.meta.url)
    const entries = loadOverstrictFn(dir)
    assert.ok(entries.length > 0)
    assert.deepEqual(
      kinds(entries, []),
      entries.map(() => 'stale'),
      'no FP waiver keys, no dups',
    )
    assert.deepEqual(loadOverstrictFn(new URL('./no-such-dir/', dir)), [])
  })
})

describe('per-item tdd_target open-FN records (matchOpenFnExact)', () => {
  const target: OpenFnTarget = {
    shard: 'authz',
    defect: 'bola-read',
    wire: 'Q11=405,Q15=cookie',
    status: { kind: 'tdd_target', bucket: 'probe_denied' },
    ticket: 'QK-1',
  }
  const at = (
    row: string,
    wire: string,
    confirmed: boolean,
    reasonCode: string,
    polarity = 'vuln',
  ) => ({
    key: { shard: 'authz', defect: 'bola-read', wire },
    outcome: outcome(
      `authz/${row}/bola-read/${wire}:${polarity}`,
      polarity as 'vuln',
      confirmed,
      reasonCode,
    ),
  })
  const kindsOf = (t: readonly OpenFnTarget[], o: ReturnType<typeof at>[]) =>
    matchOpenFnExact(t, o).failures.map(f => f.kind)

  it('matches on the exact (defect, wire) key whatever the row index, and scores the bucket', () => {
    assert.deepEqual(matchOpenFnExact([target], [at('r07', target.wire, false, 'probe_denied')]), {
      ok: true,
      failures: [],
      knownOpen: 1,
    })
    assert.deepEqual(kindsOf([target], [at('r07', target.wire, false, 'oob_no_hit')]), [
      'reason-drift',
    ])
    assert.deepEqual(kindsOf([target], [at('r07', target.wire, true, 'confirmed')]), [
      'ratchet-win',
    ])
    // A sub-stack of the recorded wire is a different cell: never a prefix / wildcard match.
    assert.deepEqual(kindsOf([target], [at('r07', 'Q11=405', false, 'probe_denied')]), [
      'new-fn',
      'stale',
    ])
    assert.deepEqual(kindsOf([target], [at('r07', target.wire, true, 'confirmed', 'clean')]), [
      'fp',
    ])
    assert.throws(() => matchOpenFnExact([{ ...target, wire: '' }], []), /empty wire is a wildcard/)
  })

  it('parses only canonical, stem-addressed tdd_target records', () => {
    const stem = openFnStem(target)
    const text = serializeOpenFnTarget(target)
    assert.deepEqual(parseOpenFnTarget(stem, text), target)
    assert.throws(() => parseOpenFnTarget('0000000000000000', text), /stem/)
    assert.throws(() => parseOpenFnTarget(stem, text.replace('\n}', '}')), /canonical/)
    assert.throws(() => parseOpenFnTarget(stem, text.replace('tdd_target', 'active')), /tdd_target/)
    const extra = JSON.stringify({ ...JSON.parse(text), waiver: true }, null, 2)
    assert.throws(() => parseOpenFnTarget(stem, extra), /keys must be/)
  })

  it('every committed record loads under its own shard directory', () => {
    const dir = new URL('./fixtures/quirk-matrix/open-fn/', import.meta.url)
    const shards = readdirSync(dir)
    assert.ok(shards.length > 0)
    for (const shard of shards)
      for (const t of loadOpenFnTargets(dir, shard)) assert.equal(t.status.kind, 'tdd_target')
    assert.deepEqual(loadOpenFnTargets(dir, 'no-such-shard'), [])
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

const PLANTED = { kind: 'unseeded', caseId: 'planted' } as const

describe('failure-signature-locked shrinker', () => {
  it('reduces a planted 3-quirk fault to the exact minimal stack and lowest knobs without drifting', async () => {
    const original = { quirks: ['q1', 'q2', 'q3', 'q4', 'q5', 'q6'], knobs: { depth: 9, width: 7 } }
    const res = await shrinkQuirkCounterexample(original, {
      run: plantedRun,
      knobFloors: { depth: 0, width: 1 },
      maxRuns: 200,
      repro: PLANTED,
    })
    assert.deepEqual(res.lockedSignature, MASKED)
    assert.deepEqual(res.minimal, { quirks: ['q2', 'q4', 'q5'], knobs: { depth: 3, width: 1 } })
    assert.deepEqual(plantedRun(res.minimal), MASKED)
    assert.equal(res.exhausted, false)
    assert.equal(res.witness, 'reproduced')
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
      repro: PLANTED,
    })
    assert.equal(res.exhausted, true)
    assert.equal(res.runs, 3)
    assert.equal(res.witness, 'not_rechecked')
    assert.deepEqual(
      plantedRun(res.minimal),
      MASKED,
      'partial result still reproduces the locked signature',
    )
    await assert.rejects(
      shrinkQuirkCounterexample(original, {
        run: plantedRun,
        knobFloors: {},
        maxRuns: 9,
        repro: PLANTED,
      }),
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
