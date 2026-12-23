// @kernel
/**
 * Wave-0 slice of the constructive bounded model checker (`scripts/lib/clean-twin-bmc*.mts`), end to end on the real
 * kernel: both families are clean and non-vacuous on this tree, and re-opening either seal of the forged-JWT gate
 * (`jwt-forgery-gate.ts`) is caught, shrunk to a minimal clean twin and formatted as a corpus pin.
 *
 * A seeded regression never edits the kernel. It wraps `evaluate`: when the real kernel rejects a round only through the
 * seal under test, the round is re-judged with that one fact repaired, so every other guard still judges it. That is the
 * verdict a kernel without the seal would return.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import {
  headerRedirectCorsBmcFamily,
  jwtAuthBmcFamily,
  WAVE0_BMC_FAMILIES,
} from '../scripts/lib/clean-twin-bmc-auth.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import { shrinkBmcWitness } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import {
  type BmcCounterexample,
  type BmcVerdict,
  type BoundedTrace,
  type JwtAuthFact,
  runBmcSuite,
} from '../scripts/lib/clean-twin-bmc.mts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type JwtTrace = BoundedTrace<JwtAuthFact>
type Exchange = JwtTrace['exchanges'][number]
const [POSITIVE] = jwtAuthBmcFamily.positiveWitnesses()
assert.ok(POSITIVE)

const armOf = (t: BoundedTrace, role: string): Exchange | undefined =>
  t.exchanges.find(ex => ex.exchangeId === t.arms[role])
/** `t` with the exchange `role` cites replaced by `patch` of it. */
const withArm = (t: JwtTrace, role: string, patch: Partial<Exchange>): JwtTrace => ({
  ...t,
  exchanges: t.exchanges.map(ex => (ex.exchangeId === t.arms[role] ? { ...ex, ...patch } : ex)),
})
/** `jwtAuthBmcFamily` on a kernel whose seal `reopened` describes (`null`: the seal did not cause this reject). */
const regressed = (reopened: (t: JwtTrace, rejectCode: string) => BmcVerdict | null) => ({
  ...jwtAuthBmcFamily,
  evaluate: (t: JwtTrace): BmcVerdict => {
    const v = jwtAuthBmcFamily.evaluate(t)
    return v.confirmed ? v : (reopened(t, v.rejectCode) ?? v)
  },
})

/** Baseline seal gone: an unsigned baseline judges like a signed one, and a missing citation (the last gate) passes. */
const unsealedBaseline = regressed((t, code) => {
  if (code === 'alg_none_baseline_uncited')
    return { confirmed: true, family: 'jwt_auth', proofSummary: 'uncited baseline let through' }
  if (code !== 'alg_none_baseline_unsigned') return null
  const signed = armOf(POSITIVE, 'baseline')!
  return jwtAuthBmcFamily.evaluate(
    withArm(t, 'baseline', {
      requestHeaders: signed.requestHeaders!,
      wireAuthCustody: signed.wireAuthCustody!,
    }),
  )
})
/** Status seal gone: an anonymous login-sink redirect judges like the `401` the outcome fold calls it a denial with. */
const unsealedLoginSink = regressed((t, code) => {
  const anon = armOf(t, 'anon')
  if (code !== 'anon_control_not_auth_denied' || anon === undefined) return null
  const o = foldOutcome({ ...anon, status: anon.status ?? null })
  return o.kind === 'redirect' && o.redirect === 'auth_sink'
    ? jwtAuthBmcFamily.evaluate(withArm(t, 'anon', { status: 401, responseHeaders: {} }))
    : null
})

/** The standalone pin files of a caught regression, checked for shape and synthetic hosts. */
function pinOf(c: BmcCounterexample): { readonly id: string; readonly bytes: string } {
  const { shrunk } = c
  const real = jwtAuthBmcFamily.evaluate(shrunk.trace as JwtTrace)
  assert.equal(real.confirmed, false, 'the sealed kernel still rejects the witness')
  if (real.confirmed) assert.fail()
  assert.equal(real.rejectCode, shrunk.expectedCleanTwin.guard)
  const outerSignature = bmcOuterSignatureOf('jwt_auth')
  const files = formatBmcCorpusPin({
    witness: shrunk,
    fixedVerdict: real,
    positiveTwin: c.positiveTwin,
    outerSignature,
  })
  assert.equal(files.length, 2)
  const [corpus, signature] = files
  const pin = JSON.parse(corpus!.bytes) as Record<string, unknown> & { id: string }
  assert.match(pin.id, /^clean-twin-bmc-jwt_auth-[0-9a-f]{12}-fp$/)
  assert.equal(corpus!.path, `tests/parity/corpus/${pin.id}.json`)
  assert.equal(signature!.path, `tests/parity/pin-signatures/${pin.id}.json`)
  assert.deepEqual(JSON.parse(signature!.bytes), { id: pin.id, signature: outerSignature })
  for (const key of ['covers', 'canonicalLabel', 'paths', 'personas', 'exchanges', 'proofReceipt'])
    assert.ok(key in pin, `the parity runner reads ${key}`)
  assert.deepEqual(pin.expected, { confirmed: false, rejectedBy: real.rejectCode })
  assert.deepEqual(
    (pin.bmcPins as { side: string; expected: unknown }[]).map(p => [p.side, p.expected]),
    [
      ['fp', { confirmed: false, rejectedBy: real.rejectCode }],
      ['tp', { confirmed: true }],
    ],
  )
  return { id: pin.id, bytes: corpus!.bytes }
}

describe('Wave-0 bounded model checker (real kernel)', () => {
  test('both families: every clean twin rejects by its own guard, none is vacuous, every positive confirms', () => {
    const started = performance.now()
    const report = runBmcSuite(WAVE0_BMC_FAMILIES, { tier: 'fast' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bmc-wave0-fast',
      ms: performance.now() - started,
      budgetMs: 2000,
    })
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(report.unrealizedCells, [])
    assert.deepEqual(report.missingRejectGuards, [])
    assert.equal(report.vacuousRejects, 0)
    for (const f of report.families) {
      assert.ok(f.checked > 0 && f.positiveCells > 0, `${f.family} is one-sided`)
      assert.equal(f.positiveWitnessesExpected, 2)
    }
    for (const family of WAVE0_BMC_FAMILIES)
      for (const t of family.positiveWitnesses()) {
        const v = family.evaluate(t)
        assert.equal(v.confirmed, true, JSON.stringify(v))
      }
  })

  test('deep tier: the wire reading and the kernel agree on every cell, down to the rejecting guard', () => {
    for (const family of WAVE0_BMC_FAMILIES)
      for (const cell of family.enumerate('deep')) {
        const trace = family.buildTrace(cell)
        const expected = family.isCleanTwin(trace)
        const v = family.evaluate(trace)
        assert.equal(
          v.confirmed ? 'confirmed' : v.rejectCode,
          expected.mustReject ? expected.guard : 'confirmed',
          `${family.id} ${JSON.stringify(cell)}`,
        )
      }
  })

  test('fast tier keeps every redirect status and both auth denials as distinct anonymous controls', () => {
    const seen = new Set<number | null | undefined>()
    for (const cell of jwtAuthBmcFamily.enumerate('fast'))
      seen.add(armOf(jwtAuthBmcFamily.buildTrace(cell), 'anon')?.status)
    for (const status of [301, 302, 303, 307, 308, 401, 403, 200, 404, 500])
      assert.ok(seen.has(status), String(status))
  })
})

describe('seeded regressions of the forged-JWT gate are caught, shrunk and pinned', () => {
  test('an unsigned or uncited baseline let through', () => {
    const { counterexamples } = runBmcSuite([unsealedBaseline], { tier: 'fast' })
    const byGuard = (guard: string) =>
      counterexamples.filter(c => c.shrunk.expectedCleanTwin.guard === guard)
    const [unsigned] = byGuard('alg_none_baseline_unsigned')
    const [uncited] = byGuard('alg_none_baseline_uncited')
    assert.ok(unsigned && uncited, 'both halves of the seal are exercised')
    assert.equal(
      byGuard('alg_none_baseline_unsigned').length + byGuard('alg_none_baseline_uncited').length,
      counterexamples.length,
    )
    // The proof cites at most three arms beside its probe; owner reads that bracket a write are effect evidence.
    for (const [c, arms] of [
      [unsigned, ['anon', 'baseline', 'invalid', 'probe']],
      [uncited, ['after', 'anon', 'before', 'create', 'invalid', 'probe']],
    ] as const) {
      assert.deepEqual(Object.keys(c.shrunk.trace.arms).sort(), arms)
      assert.equal(c.shrunk.trace.exchanges.length, arms.length)
      assert.equal(c.shrunk.replayVerified, true)
      assert.equal(jwtAuthBmcFamily.isCleanTwin(c.shrunk.trace as JwtTrace).mustReject, true)
      pinOf(c)
    }
    assert.notEqual(pinOf(unsigned).id, pinOf(uncited).id)
  })

  test('an anonymous login-sink redirect accepted as a denial: every status is caught and 302 lowers to 301', () => {
    const { counterexamples } = runBmcSuite([unsealedLoginSink], { tier: 'fast' })
    const statusOf = (t: BoundedTrace) => armOf(t, 'anon')?.status
    assert.deepEqual(
      [...new Set(counterexamples.map(c => statusOf(c.initial)))].sort(),
      [301, 302, 303, 307, 308],
    )
    const from302 = counterexamples.find(c => statusOf(c.initial) === 302)
    assert.ok(from302)
    const { trace } = from302.shrunk
    assert.equal(statusOf(trace), 301)
    assert.equal(trace.exchanges.length, 4)
    // 1-minimal: the anonymous control keeps only the login `Location` the false confirmation rests on.
    const anon = armOf(trace, 'anon')!
    assert.deepEqual(anon.requestHeaders, {})
    assert.deepEqual(Object.keys(anon.responseHeaders ?? {}), ['location'])
    assert.deepEqual(
      trace.exchanges.map(ex => ex.exchangeId),
      ['x1', 'x2', 'x3', 'x4'],
    )
    // Deterministic: a second shrink of the same trace is byte-identical, and so is its content-addressed pin.
    const again = shrinkBmcWitness(unsealedLoginSink, from302.initial as JwtTrace)
    assert.equal(JSON.stringify(again), JSON.stringify(from302.shrunk))
    assert.equal(pinOf(from302).bytes, pinOf({ ...from302, shrunk: again }).bytes)
  })
})

test('the fuzzer reports a caught regression as CLEAN_TWIN_FP plus its corpus pin files, exit 1', () => {
  const report = runBmcSuite([unsealedLoginSink], { tier: 'fast' })
  const [first] = report.counterexamples
  assert.ok(first)
  const bmc = { ...report, counterexamples: [first] }
  let stderr = ''
  const status = settleFuzzerRun(
    {
      report: {
        fixtures: 0,
        skippedBaselines: [],
        appliedCount: 0,
        applied: [],
        skipped: [],
        counterexamples: [],
      },
      model: null,
      tierB: null,
      bmc,
      dbFrame: null,
      lifecycle: null,
      dbCreate: null,
      property: null,
      scenarioSeeds: null,
      elapsedMs: 1,
      json: false,
    },
    { stdout: () => assert.fail('a failing run prints no OK summary'), stderr: c => (stderr += c) },
  )
  assert.equal(status, 1, stderr)
  const lines = (prefix: string): unknown[] =>
    stderr
      .split('\n')
      .filter(l => l.startsWith(prefix))
      .map(l => JSON.parse(l.slice(prefix.length)) as unknown)
  assert.deepEqual(lines('CLEAN_TWIN_FP '), [{ bmc: JSON.parse(JSON.stringify(first)) as unknown }])
  assert.deepEqual(
    lines('BMC_PIN ').map(f => (f as { bytes: string }).bytes),
    formatBmcCorpusPin({
      witness: first.shrunk,
      fixedVerdict: jwtAuthBmcFamily.evaluate(first.shrunk.trace as JwtTrace),
      positiveTwin: first.positiveTwin,
      outerSignature: bmcOuterSignatureOf('jwt_auth'),
    }).map(f => f.bytes),
  )
})

describe('shrinker and pin formatter fail closed', () => {
  const confirmsAll = (): BmcVerdict => ({
    confirmed: true,
    family: 'header_redirect_cors',
    proofSummary: 'a kernel that confirms everything',
  })
  const redirect = headerRedirectCorsBmcFamily
  const bystanderRound = redirect.buildTrace({
    kind: 'open_redirect',
    status: 302,
    location: 'canary',
    control: 'benign',
    order: 'variant_first',
    supply: 'query',
    bystander: true,
  })

  test('the shrinker never takes the exchange drop that turns the clean twin into a true positive', () => {
    const [variant, , control] = bystanderRound.exchanges
    const dropped = { ...bystanderRound, exchanges: [variant!, control!] }
    assert.equal(redirect.isCleanTwin(dropped).mustReject, false, 'the two-arm round is a real bug')
    const real = redirect.evaluate(dropped)
    assert.equal(real.confirmed, true, JSON.stringify(real))
    const blind = { ...redirect, evaluate: confirmsAll }
    const shrunk = shrinkBmcWitness(blind, bystanderRound)
    assert.equal(redirect.isCleanTwin(shrunk.trace).mustReject, true)
    assert.notDeepEqual(
      shrunk.trace.exchanges.map(ex => ex.pathAndQuery),
      [variant!.pathAndQuery, control!.pathAndQuery],
    )
  })

  test('a trace that is no confirming clean twin, or a nondeterministic verdict, throws', () => {
    assert.throws(() => shrinkBmcWitness(redirect, bystanderRound), /not a confirming clean twin/)
    let calls = 0
    const flaky = {
      ...redirect,
      evaluate: (): BmcVerdict => ({
        confirmed: true,
        family: 'header_redirect_cors',
        proofSummary: `call ${calls++}`,
      }),
    }
    assert.throws(() => shrinkBmcWitness(flaky, bystanderRound), /nondeterministic/)
  })

  test('the formatter refuses a pin that could not hold', () => {
    const blind = { ...redirect, evaluate: confirmsAll }
    const witness = shrinkBmcWitness(blind, bystanderRound)
    const rejecting = (rejectCode: string): BmcVerdict => ({
      confirmed: false,
      family: 'header_redirect_cors',
      rejectCode,
      detail: '',
    })
    const input = {
      witness,
      fixedVerdict: rejecting(witness.expectedCleanTwin.guard),
      positiveTwin: redirect.positiveWitnesses()[0]!,
      outerSignature: null,
    }
    assert.equal(formatBmcCorpusPin(input).length, 1)
    const refused = (patch: Partial<typeof input> | { outerSignature: string }, why: RegExp) =>
      assert.throws(() => formatBmcCorpusPin({ ...input, ...patch }), why)
    refused({ fixedVerdict: blind.evaluate() }, /still confirms/)
    for (const code of [
      'script_error',
      'no_auth_jar_opened',
      'unbuildable_receipt',
      'sandbox_api_misuse',
    ])
      refused({ fixedVerdict: rejecting(code) }, /generic reject code/)
    refused({ outerSignature: 'no-stage' }, /malformed outer signature/)
    refused({ positiveTwin: POSITIVE as never }, /paired with a jwt_auth positive/)
    const [first, ...rest] = witness.trace.exchanges
    const foreign = {
      ...witness.trace,
      exchanges: [{ ...first!, origin: 'https://app.invalid' }, ...rest],
    }
    refused({ witness: { ...witness, trace: foreign } }, /app\.invalid is not synthetic/)
  })
})
