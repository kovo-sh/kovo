// @kernel
/**
 * Wave-1 families `browser_csrf` and `missing_auth` of the constructive bounded model checker, end to end on the real
 * kernel: both are clean and non-vacuous on this tree with no live pin, and a `Location` value folding two lines with LF
 * reaches the kernel as the two header lines the live CDP recorder seals. Fast tier only: the deep product of every
 * family runs through `scripts/kernel-clean-twin-fuzzer.mts --fast --deep`.
 *
 * A seeded regression never edits the kernel. It wraps `evaluate`: when the real kernel rejects a round through the seal
 * under test, the round is re-judged with that one fact repaired, so every other guard still judges it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { browserCsrfBmcFamily } from '../scripts/lib/clean-twin-bmc-family-csrf.mts'
import { missingAuthBmcFamily } from '../scripts/lib/clean-twin-bmc-family-missing-auth.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import { loadBmcFamilies } from '../scripts/lib/clean-twin-bmc-registry.mts'
import type { BmcShrunkWitness } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import {
  type AnyBmcFamily,
  type BmcVerdict,
  type BoundedTrace,
  type BrowserCsrfWireFacts,
  type KnownLiveBmcPin,
  type MissingAuthWireFacts,
  runBmcFamily,
  runBmcSuite,
} from '../scripts/lib/clean-twin-bmc.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type CsrfTrace = BoundedTrace<BrowserCsrfWireFacts>
type AuthTrace = BoundedTrace<MissingAuthWireFacts>
type Exchange = BoundedTrace['exchanges'][number]
const FAMILIES: readonly AnyBmcFamily[] = [browserCsrfBmcFamily, missingAuthBmcFamily]

const armOf = (t: BoundedTrace, role: string): Exchange | undefined =>
  t.exchanges.find(ex => ex.exchangeId === t.arms[role])
/** `t` with the exchange `role` cites replaced by `patch` of it. */
const withArm = <T extends BoundedTrace>(t: T, role: string, patch: Partial<Exchange>): T => ({
  ...t,
  exchanges: t.exchanges.map(ex => (ex.exchangeId === t.arms[role] ? { ...ex, ...patch } : ex)),
})
const locationOf = (t: BoundedTrace): string =>
  armOf(t, 'victim_request')?.responseHeaders?.location ?? ''

/** The pin files of a caught witness: the real (or fixed) kernel rejects it by the guard it names. */
function assertPinned(
  witness: BmcShrunkWitness,
  fixedVerdict: BmcVerdict,
  positiveTwin: BoundedTrace,
): void {
  assert.equal(witness.replayVerified, true)
  if (fixedVerdict.confirmed) assert.fail('the sealed kernel still rejects the witness')
  assert.equal(fixedVerdict.rejectCode, witness.expectedCleanTwin.guard)
  const files = formatBmcCorpusPin({
    witness,
    fixedVerdict,
    positiveTwin,
    outerSignature: bmcOuterSignatureOf(witness.family),
  })
  assert.equal(files.length, 2)
  const pin = JSON.parse(files[0]!.bytes) as { id: string; bmcPins: { side: string }[] }
  assert.match(pin.id, new RegExp(`^clean-twin-bmc-${witness.family}-[0-9a-f]{12}-fp$`))
  assert.deepEqual(
    pin.bmcPins.map(p => p.side),
    ['fp', 'tp'],
  )
}

describe('Wave-1 browser CSRF and missing-auth families (real kernel)', () => {
  test('the registry discovers both families', async () => {
    const ids = (await loadBmcFamilies()).map(f => f.id)
    for (const { id } of FAMILIES) assert.ok(ids.includes(id), id)
  })

  test('fast tier: every clean twin rejects by its own guard, none is vacuous, every positive confirms', () => {
    const started = performance.now()
    const report = runBmcSuite(FAMILIES, { tier: 'fast' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bmc-csrf-unauth-fast',
      ms: performance.now() - started,
      budgetMs: 2000,
    })
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual(report.unrealizedCells, [])
    assert.deepEqual(report.missingRejectGuards, [])
    assert.deepEqual(report.guardMismatches, [])
    assert.deepEqual(report.enumeratedTpRejected, [])
    assert.deepEqual([report.knownLive, report.staleKnownLivePins], [[], []])
    assert.deepEqual([report.vacuousRejects, report.indeterminateCells], [0, 0])
    assert.equal(report.positiveWitnessesConfirmed, report.positiveWitnessesExpected)
    for (const f of report.families)
      assert.ok(f.checked > 0 && f.enumeratedTpConfirmed > 0, `${f.family} is one-sided`)
  })

  test('fast tier keeps all redirect statuses and both auth denials as distinct cells', () => {
    const statuses = (family: AnyBmcFamily, role: string): Set<unknown> =>
      new Set(
        [...family.enumerate('fast')].map(c => armOf(family.buildTrace(c), role)?.status ?? null),
      )
    const replies = statuses(browserCsrfBmcFamily, 'victim_request')
    for (const s of [200, 204, 301, 302, 303, 307, 308, 401, 403])
      assert.ok(replies.has(s), String(s))
    const denials = statuses(missingAuthBmcFamily, 'anon')
    for (const s of [401, 403, 200, 404]) assert.ok(denials.has(s), String(s))
  })
})

test('an LF-folded Location is two sealed lines: every such 302 / 303 is browser_csrf_request_refused', () => {
  const folded: number[] = []
  for (const cell of browserCsrfBmcFamily.enumerate('fast')) {
    const trace = browserCsrfBmcFamily.buildTrace(cell)
    const status = armOf(trace, 'victim_request')?.status
    if (!locationOf(trace).includes('\n') || (status !== 302 && status !== 303)) continue
    const expected = browserCsrfBmcFamily.isCleanTwin(trace)
    // Some cells are broken earlier too; each names one exact guard, never the next one as an alternative.
    assert.ok(expected.mustReject && expected.allowedGuards.length === 0, JSON.stringify(cell))
    const v = browserCsrfBmcFamily.evaluate(trace)
    assert.equal(v.confirmed ? 'confirmed' : v.rejectCode, expected.guard, JSON.stringify(cell))
    if (expected.guard === 'browser_csrf_request_refused') folded.push(status)
  }
  assert.deepEqual([...new Set(folded)].sort(), [302, 303])
  // The single-line redirect is the paired true positive: the split, not the redirect itself, is what refuses it.
  const single = browserCsrfBmcFamily.positiveWitnesses().find(t => locationOf(t) !== '')
  assert.ok(single)
  assert.equal(browserCsrfBmcFamily.evaluate(single).confirmed, true)
})

describe('seeded regressions are caught, shrunk and pinned', () => {
  test('browser_csrf: an unauthenticated twin that also changed the state let through', () => {
    const guard = 'browser_csrf_unauth_twin_changed_state'
    const evaluate = (t: CsrfTrace): BmcVerdict => {
      const v = browserCsrfBmcFamily.evaluate(t)
      const { unauthTwin: twin } = t.wireFacts
      if (v.confirmed || v.rejectCode !== guard || twin === null) return v
      const unauthTwin = { ...twin, afterReadback: twin.beforeReadback }
      return browserCsrfBmcFamily.evaluate({ ...t, wireFacts: { ...t.wireFacts, unauthTwin } })
    }
    const { counterexamples } = runBmcSuite(
      [{ ...browserCsrfBmcFamily, evaluate } as AnyBmcFamily],
      { tier: 'fast' },
    )
    const [first] = counterexamples
    assert.ok(first)
    for (const c of counterexamples) assert.equal(c.shrunk.expectedCleanTwin.guard, guard)
    // 1-minimal: both rounds of three arms, and no response header left on any of them.
    assert.equal(first.shrunk.trace.exchanges.length, 6)
    for (const ex of first.shrunk.trace.exchanges) assert.deepEqual(ex.responseHeaders, {})
    const real = browserCsrfBmcFamily.evaluate(first.shrunk.trace as CsrfTrace)
    assertPinned(first.shrunk, real, first.positiveTwin)
  })

  const sealsOf = (evaluate: (t: AuthTrace) => BmcVerdict) =>
    runBmcSuite([{ ...missingAuthBmcFamily, evaluate } as AnyBmcFamily], { tier: 'fast' })
      .counterexamples

  test('missing_auth read: a probe carrying a cookie, bearer or custom key let through', () => {
    const guard = 'unauth_probe_not_credential_free'
    const [bare] = missingAuthBmcFamily.positiveWitnesses()
    const { requestHeaders, wireAuthCustody } = armOf(bare!, 'probe')!
    const caught = sealsOf(t => {
      const v = missingAuthBmcFamily.evaluate(t)
      return v.confirmed || v.rejectCode !== guard
        ? v
        : missingAuthBmcFamily.evaluate(
            withArm(t, 'probe', {
              requestHeaders: requestHeaders!,
              wireAuthCustody: wireAuthCustody!,
            }),
          )
    })
    const carried = new Set(
      caught.flatMap(c => Object.keys(armOf(c.shrunk.trace, 'probe')?.requestHeaders ?? {})),
    )
    assert.deepEqual([...carried].sort(), ['authorization', 'cookie', 'x-edit-key'])
    for (const c of caught) {
      assert.equal(c.shrunk.expectedCleanTwin.guard, guard)
      assert.equal(c.shrunk.trace.exchanges.length, 4)
      const real = missingAuthBmcFamily.evaluate(c.shrunk.trace as AuthTrace)
      assertPinned(c.shrunk, real, c.positiveTwin)
    }
  })

  test("missing_auth read: another authority's setup denial credited", () => {
    const guard = 'missing_same_operation_denied_control'
    const caught = sealsOf(t => {
      const v = missingAuthBmcFamily.evaluate(t)
      return v.confirmed || v.rejectCode !== guard
        ? v
        : missingAuthBmcFamily.evaluate(withArm(t, 'anon', { origin: armOf(t, 'create')!.origin! }))
    })
    // Both denials are caught on their own, and the shrinker lowers a `403` to the `401` of the same family.
    assert.deepEqual(
      [...new Set(caught.map(c => armOf(c.initial, 'anon')?.status))].sort(),
      [401, 403],
    )
    for (const c of caught) {
      assert.equal(c.shrunk.expectedCleanTwin.guard, guard)
      assert.equal(armOf(c.shrunk.trace, 'anon')?.status, 401)
      const real = missingAuthBmcFamily.evaluate(c.shrunk.trace as AuthTrace)
      assertPinned(c.shrunk, real, c.positiveTwin)
    }
  })

  test('missing_auth update: an entity anyone may read credited as guarded', () => {
    const guard = 'anon_read_not_denied'
    const caught = sealsOf(t => {
      const v = missingAuthBmcFamily.evaluate(t)
      return v.confirmed || v.rejectCode !== guard
        ? v
        : missingAuthBmcFamily.evaluate(
            withArm(t, 'anon', { status: 401, responseBody: '{"error":"denied"}' }),
          )
    })
    assert.ok(caught.length > 0)
    for (const c of caught) {
      assert.equal(c.shrunk.expectedCleanTwin.guard, guard)
      assert.equal(c.shrunk.trace.exchanges.length, 6)
      const real = missingAuthBmcFamily.evaluate(c.shrunk.trace as AuthTrace)
      assertPinned(c.shrunk, real, c.positiveTwin)
    }
  })
})

test('a known-live pin hides only its own refusal shape, never another shape of the same guard', () => {
  const guard = 'browser_csrf_request_refused'
  const lfFolded =
    'the redirect target is absent or repeated, so nothing says where the browser was sent'
  // A seeded regression: the kernel confirms every refused round, whatever its refusal shape.
  const regressed: AnyBmcFamily = {
    ...(browserCsrfBmcFamily as AnyBmcFamily),
    evaluate: t => {
      const v = browserCsrfBmcFamily.evaluate(t as CsrfTrace)
      return !v.confirmed && v.rejectCode === guard
        ? { confirmed: true, family: 'browser_csrf', proofSummary: 'regressed' }
        : v
    },
  }
  const pin: KnownLiveBmcPin = {
    id: 'browser-csrf-lf-folded-location',
    family: 'browser_csrf',
    guard,
    why: lfFolded,
    summary: 'an absent or repeated Location reads as one redirect target',
  }
  const report = runBmcFamily({ ...regressed, knownLivePins: [pin] }, { tier: 'fast' })
  const [known] = report.knownLive
  assert.ok(known !== undefined && known.cells > 0)
  assert.deepEqual([known.pin.id, report.staleKnownLivePins], [pin.id, []])
  const shapes = new Set(report.counterexamples.map(c => c.shrunk.expectedCleanTwin.why))
  assert.ok(report.counterexamples.length > 0, 'every other refusal shape still fails the run')
  assert.ok(
    !shapes.has(lfFolded),
    'the pinned shape is reported as live, never as a counterexample',
  )
  for (const c of report.counterexamples) assert.equal(c.shrunk.expectedCleanTwin.guard, guard)
  // A pin naming a shape no cell confirms in is stale, even though its guard lets clean twins through.
  const stale = runBmcFamily(
    { ...regressed, knownLivePins: [{ ...pin, why: 'a shape no clean twin has' }] },
    { tier: 'fast' },
  )
  assert.deepEqual([stale.knownLive, stale.staleKnownLivePins], [[], [pin.id]])
  for (const bad of [
    { ...pin, why: '' },
    { ...pin, id: 'twin' },
  ])
    assert.throws(
      () =>
        runBmcFamily(
          { ...regressed, knownLivePins: bad.id === pin.id ? [bad] : [pin, bad] },
          { tier: 'fast' },
        ),
      /malformed or repeated known-live pin/,
    )
})
