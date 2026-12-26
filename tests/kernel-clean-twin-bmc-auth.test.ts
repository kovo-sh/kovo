// @kernel
/**
 * Wave-0 slice of the constructive bounded model checker (`scripts/lib/clean-twin-bmc*.mts`), end to end on the real
 * kernel: both families are clean and non-vacuous on this tree, and re-opening either seal of the forged-JWT gate
 * (`jwt-forgery-gate.ts`) is caught, shrunk to a minimal clean twin and formatted as a corpus pin.
 *
 * A seeded regression never edits the kernel. It wraps `evaluate`: when the real kernel rejects a round only through the
 * seal under test, the round is re-judged with that one fact repaired, so every other guard still judges it. That is the
 * verdict a kernel without the seal would return. No regression ever returns a verdict the real kernel did not reach.
 *
 * The engine's own fail-closed rules (exact guards, enumerated true positives, live pins, frozen shrink candidates) and
 * the auto-discovering registry are proven on the same families with one member replaced.
 *
 * Fast tier only: the deep product of every family runs through `scripts/kernel-clean-twin-fuzzer.mts --fast --deep`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { headerRedirectCorsBmcFamily } from '../scripts/lib/clean-twin-bmc-family-header.mts'
import { type JwtCell, jwtAuthBmcFamily } from '../scripts/lib/clean-twin-bmc-family-jwt.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import { bmcFamiliesOf, loadBmcFamilies } from '../scripts/lib/clean-twin-bmc-registry.mts'
import { shrinkBmcWitness } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import {
  type AnyBmcFamily,
  BMC_FAMILY_IDS,
  type BmcCounterexample,
  type BmcVerdict,
  type BoundedTrace,
  type JwtAuthWireFacts,
  type KnownLiveBmcPin,
  MALFORMED_SPEC,
  runBmcFamily,
  runBmcSuite,
} from '../scripts/lib/clean-twin-bmc.mts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type JwtTrace = BoundedTrace<JwtAuthWireFacts>
type Exchange = JwtTrace['exchanges'][number]
const WAVE0_FAMILIES: readonly AnyBmcFamily[] = [jwtAuthBmcFamily, headerRedirectCorsBmcFamily]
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

/**
 * The uncited write round `t` with the missing fact injected: the owner's genuine read of the same resource, whose
 * bearer signs the claims the forged probe carries. The kernel cites a baseline only for a private-leaf read, so the
 * probe and both controls are re-posed as that read with their own credentials, statuses and bodies. The write effect
 * was already discharged: `alg_none_baseline_uncited` is the last gate of the real kernel's judgment of `t`.
 */
const withSignedBaseline = (t: JwtTrace): JwtTrace => {
  const [probe, anon, invalid] = ['probe', 'anon', 'invalid'].map(role => armOf(t, role)!)
  const signed = armOf(POSITIVE, 'baseline')!
  const asRead = (ex: Exchange): Exchange => ({
    ...ex,
    method: 'GET',
    requestBody: null,
    requestHeaders: Object.fromEntries(
      Object.entries(ex.requestHeaders ?? {}).filter(([k]) => k !== 'content-type'),
    ),
  })
  const signedBearer = signed.requestHeaders!.authorization!.slice('Bearer '.length).split('.')
  const claims = t.wireFacts.forgedToken.split('.')[1]!
  const baseline: Exchange = {
    ...asRead(probe!),
    exchangeId: 'baseline',
    actorPersona: signed.actorPersona!,
    requestHeaders: {
      ...asRead(probe!).requestHeaders,
      cookie: signed.requestHeaders!.cookie!,
      authorization: `Bearer ${[signedBearer[0], claims, signedBearer[2]].join('.')}`,
    },
    wireAuthCustody: signed.wireAuthCustody!,
  }
  const exchanges = [baseline, ...[anon!, invalid!, probe!].map(asRead)]
  return {
    ...t,
    exchanges: exchanges.map((ex, i) => ({ ...ex, seq: i + 1 })),
    arms: {
      baseline: 'baseline',
      anon: anon!.exchangeId,
      invalid: invalid!.exchangeId,
      probe: probe!.exchangeId,
    },
    wireFacts: { ...t.wireFacts, effect: { kind: 'private_leaf_read' } },
  }
}

/** Baseline seal gone: an unsigned or uncited baseline judges like the signed one a genuine app would show. */
const unsealedBaseline = regressed((t, code) => {
  if (code === 'alg_none_baseline_uncited') return jwtAuthBmcFamily.evaluate(withSignedBaseline(t))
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
    const report = runBmcSuite(WAVE0_FAMILIES, { tier: 'fast' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bmc-wave0-fast',
      ms: performance.now() - started,
      budgetMs: 2000,
    })
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(report.unrealizedCells, [])
    assert.deepEqual(report.missingRejectGuards, [])
    assert.deepEqual(report.guardMismatches, [])
    assert.deepEqual(report.enumeratedTpRejected, [])
    assert.deepEqual([report.vacuousRejects, report.indeterminateCells], [0, 0])
    for (const f of report.families) {
      assert.ok(f.checked > 0 && f.enumeratedTpConfirmed > 0, `${f.family} is one-sided`)
      assert.equal(f.positiveWitnessesExpected, 2)
    }
    for (const family of WAVE0_FAMILIES)
      for (const t of family.positiveWitnesses()) {
        const v = family.evaluate(t)
        assert.equal(v.confirmed, true, JSON.stringify(v))
      }
  })

  test('every guard a clean twin of either family names is a declared one', () => {
    for (const family of WAVE0_FAMILIES) {
      const named = new Set<string>()
      for (const cell of family.enumerate('fast')) {
        const e = family.isCleanTwin(family.buildTrace(cell))
        if (e.mustReject) named.add(e.guard)
      }
      // A spec the kernel could not judge names no guard of its own.
      named.delete(MALFORMED_SPEC)
      assert.deepEqual([...named].sort(), [...family.expectedRejectGuards].sort(), family.id)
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

/** The one fast run of the re-opened status seal, shared by every test that reads its counterexamples. */
const loginSinkRun = runBmcSuite([unsealedLoginSink], { tier: 'fast' })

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
    const { counterexamples } = loginSinkRun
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
  const [first] = loginSinkRun.counterexamples
  assert.ok(first)
  const bmc = { ...loginSinkRun, counterexamples: [first] }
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
      tierB: null,
      bmc,
      scenarioSeeds: null,
      persisted: { capsules: 1, mutants: 1, uncapturable: [], drift: [], counterexamples: [] },
      noise: null,
      repro: ['--fast'],
      allowSealedKnownLive: false,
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

describe('family registry', () => {
  test('discovers every family module in sorted file order, each id once', async () => {
    const ids = (await loadBmcFamilies()).map(f => f.id)
    assert.equal(new Set(ids).size, ids.length)
    const wave0 = ids.filter(id => id === 'jwt_auth' || id === 'header_redirect_cors')
    assert.deepEqual(wave0, ['header_redirect_cors', 'jwt_auth'])
    // `BMC_FAMILY_IDS` is what a `Bmc-family:` trailer is checked against: it names exactly the families that run.
    assert.deepEqual(ids.toSorted(), BMC_FAMILY_IDS.toSorted())
  })

  test('an empty registry, an empty or missing export and a repeated id throw', () => {
    const jwt = { file: 'a.mts', families: [jwtAuthBmcFamily] }
    assert.deepEqual(bmcFamiliesOf([jwt]), [jwtAuthBmcFamily])
    assert.throws(() => bmcFamiliesOf([]), /no clean-twin-bmc-family/)
    for (const families of [[], undefined])
      assert.throws(
        () => bmcFamiliesOf([jwt, { file: 'b.mts', families }]),
        /b\.mts exports no BMC_FAMILIES/,
      )
    assert.throws(
      () => bmcFamiliesOf([jwt, { ...jwt, file: 'b.mts' }]),
      /family jwt_auth is in both a\.mts and b\.mts/,
    )
  })
})

describe('the engine judges the exact guard, enumerated true positives and live pins', () => {
  /** Two fast cells per outcome the wire reading names (each guard, and a true positive): enough for every rule. */
  const perOutcome = new Map<string, JwtCell[]>()
  for (const cell of jwtAuthBmcFamily.enumerate('fast')) {
    const e = jwtAuthBmcFamily.isCleanTwin(jwtAuthBmcFamily.buildTrace(cell))
    const outcome = e.mustReject ? e.guard : 'confirmed'
    const cells = perOutcome.get(outcome) ?? []
    if (cells.length < 2) perOutcome.set(outcome, [...cells, cell])
  }
  const CELLS = [...perOutcome.values()].flat()
  const run = (patch: Partial<AnyBmcFamily>) =>
    runBmcFamily(
      { ...(jwtAuthBmcFamily as AnyBmcFamily), enumerate: () => CELLS, ...patch },
      { tier: 'fast' },
    )
  const evaluate = (t: BoundedTrace): BmcVerdict => jwtAuthBmcFamily.evaluate(t as JwtTrace)
  const rejecting =
    (from: string, to: string) =>
    (t: BoundedTrace): BmcVerdict => {
      const v = evaluate(t)
      return !v.confirmed && v.rejectCode === from ? { ...v, rejectCode: to } : v
    }
  const GUARD = 'alg_none_baseline_unsigned'

  test('a clean twin rejected by another guard is a mismatch, unless its facts allow that guard', () => {
    const drifted = rejecting(GUARD, 'another_guard')
    const r = run({ evaluate: drifted })
    assert.ok(r.guardMismatches.length > 0)
    for (const m of r.guardMismatches)
      assert.match(m, /alg_none_baseline_unsigned != another_guard$/)
    assert.deepEqual(r.missingRejectGuards, [GUARD])
    const allowed = run({
      evaluate: drifted,
      isCleanTwin: t => {
        const e = jwtAuthBmcFamily.isCleanTwin(t as JwtTrace)
        return e.mustReject && e.guard === GUARD ? { ...e, allowedGuards: ['another_guard'] } : e
      },
    })
    assert.deepEqual(allowed.guardMismatches, [])
  })

  test('an empty reject code is vacuous, never a guard', () => {
    const r = run({ evaluate: rejecting(GUARD, '') })
    assert.ok(r.vacuousRejects > 0)
    assert.deepEqual([r.guardMismatches, r.missingRejectGuards], [[], [GUARD]])
  })

  test('a rejected enumerated true positive is reported, an indeterminate cell only counted', () => {
    const lost = run({
      evaluate: t => {
        const v = evaluate(t)
        return v.confirmed
          ? { confirmed: false, family: 'jwt_auth', rejectCode: 'over_strict', detail: '' }
          : v
      },
    })
    assert.equal(lost.enumeratedTpConfirmed, 0)
    assert.ok(lost.enumeratedTpRejected.length > 0)
    assert.match(lost.enumeratedTpRejected[0]!, /^jwt_auth:\{.*\}: over_strict$/)
    const open = run({
      isCleanTwin: t => {
        const e = jwtAuthBmcFamily.isCleanTwin(t as JwtTrace)
        return e.mustReject ? e : { mustReject: false, indeterminate: true, why: 'undecided' }
      },
    })
    assert.deepEqual([open.enumeratedTpConfirmed, open.enumeratedTpRejected], [0, []])
    assert.equal(open.indeterminateCells, lost.enumeratedTpRejected.length)
  })

  test('a live pin reports its false positive; one that no longer reproduces is stale', () => {
    const pin: KnownLiveBmcPin = {
      id: 'jwt-login-sink',
      family: 'jwt_auth',
      guard: 'anon_control_not_auth_denied',
      why: 'no 401 / 403 ever refused an anonymous caller',
      summary: 'a login-sink redirect counts as an anonymous denial',
    }
    const regressedSpec = unsealedLoginSink as AnyBmcFamily
    const live = runBmcFamily({ ...regressedSpec, knownLivePins: [pin] }, { tier: 'fast' })
    assert.deepEqual([live.counterexamples, live.staleKnownLivePins], [[], []])
    const [known] = live.knownLive
    assert.ok(known && known.cells > 1)
    assert.equal(known.witness.expectedCleanTwin.guard, pin.guard)
    const fixed = run({ knownLivePins: [pin] })
    assert.deepEqual([fixed.knownLive, fixed.staleKnownLivePins], [[], [pin.id]])
    for (const bad of [
      { ...pin, family: 'state_race' as const },
      { ...pin, guard: 'undeclared_guard' },
      { ...pin, id: '' },
    ])
      assert.throws(() => run({ knownLivePins: [bad] }), /malformed or repeated known-live pin/)
    assert.throws(() => run({ knownLivePins: [pin, pin] }), /malformed or repeated known-live pin/)
  })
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

  test('every candidate is deep-frozen before it is judged, and the witness keeps its guard', () => {
    const frozen = (v: unknown): boolean =>
      typeof v !== 'object' ||
      v === null ||
      (Object.isFrozen(v) && Object.values(v).every(x => frozen(x)))
    let judged = 0
    const guardedBy = redirect.isCleanTwin(bystanderRound)
    const shrunk = shrinkBmcWitness(
      {
        ...redirect,
        evaluate: t => {
          judged++
          assert.ok(frozen(t), 'an unfrozen candidate reached the kernel')
          return confirmsAll()
        },
      },
      structuredClone(bystanderRound),
    )
    assert.ok(judged > 1 && guardedBy.mustReject)
    assert.equal(shrunk.expectedCleanTwin.guard, guardedBy.guard)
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
    refused({ fixedVerdict: rejecting('') }, /generic reject code/)
    refused({ fixedVerdict: rejecting('another_guard') }, /rejects by another_guard, not redirect_/)
    const { expectedCleanTwin } = witness
    const either = {
      ...witness,
      expectedCleanTwin: { ...expectedCleanTwin, allowedGuards: ['another_guard'] },
    }
    assert.equal(
      formatBmcCorpusPin({ ...input, witness: either, fixedVerdict: rejecting('another_guard') })
        .length,
      1,
    )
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
