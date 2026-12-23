// @kernel
/**
 * Wave-1 families `browser_csrf` and `missing_auth` of the constructive bounded model checker, end to end on the real
 * kernel: both are clean and non-vacuous on this tree, the wire reading names the rejecting guard of every deep cell, and
 * the one live false positive (an LF-folded `Location`) is confined to its own cells.
 *
 * A seeded regression never edits the kernel. It wraps `evaluate`: when the real kernel rejects a round through the seal
 * under test, the round is re-judged with that one fact repaired, so every other guard still judges it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  BMC_FAMILIES,
  browserCsrfBmcFamily,
  missingAuthBmcFamily,
} from '../scripts/lib/clean-twin-bmc-family-csrf-unauth.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import { loadBmcFamilies } from '../scripts/lib/clean-twin-bmc-registry.mts'
import { type BmcShrunkWitness, deepFreeze } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import {
  type AnyBmcFamily,
  type BmcVerdict,
  type BoundedTrace,
  type BrowserCsrfWireFacts,
  type MissingAuthWireFacts,
  runBmcFamily,
  runBmcSuite,
} from '../scripts/lib/clean-twin-bmc.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type CsrfTrace = BoundedTrace<BrowserCsrfWireFacts>
type AuthTrace = BoundedTrace<MissingAuthWireFacts>
type Exchange = BoundedTrace['exchanges'][number]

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
    for (const { id } of BMC_FAMILIES) assert.ok(ids.includes(id), id)
  })

  test('fast tier: every clean twin rejects by its own guard, none is vacuous, every positive confirms', () => {
    const started = performance.now()
    const report = runBmcSuite(BMC_FAMILIES, { tier: 'fast' })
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
    assert.deepEqual(report.staleKnownLivePins, [])
    assert.deepEqual([report.vacuousRejects, report.indeterminateCells], [0, 0])
    assert.equal(report.positiveWitnessesConfirmed, report.positiveWitnessesExpected)
    for (const f of report.families)
      assert.ok(f.checked > 0 && f.enumeratedTpConfirmed > 0, `${f.family} is one-sided`)
  })

  test('deep tier: the wire reading and the kernel agree on every cell but the pinned LF-folded redirects', () => {
    let folded = 0
    for (const family of BMC_FAMILIES)
      for (const cell of family.enumerate('deep')) {
        const trace = deepFreeze(family.buildTrace(cell))
        const expected = family.isCleanTwin(trace)
        const v = family.evaluate(trace)
        const got = v.confirmed ? 'confirmed' : v.rejectCode
        const owed = expected.mustReject ? expected.guard : 'confirmed'
        if (got === owed) continue
        const at = `${family.id} ${JSON.stringify(cell)}: ${owed} != ${got}`
        // The pin matches by guard alone, so this is what keeps it from hiding another false positive of that guard.
        assert.ok(locationOf(trace).includes('\n'), at)
        assert.ok(expected.mustReject && (v.confirmed || expected.allowedGuards.includes(got)), at)
        if (v.confirmed) folded++
      }
    assert.ok(folded > 0)
  })

  test('fast tier keeps all redirect statuses and both auth denials as distinct cells', () => {
    const statuses = (family: AnyBmcFamily, role: string): Set<unknown> =>
      new Set(
        [...family.enumerate('fast')].map(c => armOf(family.buildTrace(c), role)?.status ?? null),
      )
    const [csrf, auth] = BMC_FAMILIES
    assert.ok(csrf && auth)
    const replies = statuses(csrf, 'victim_request')
    for (const s of [200, 204, 301, 302, 303, 307, 308, 401, 403])
      assert.ok(replies.has(s), String(s))
    const denials = statuses(auth, 'anon')
    for (const s of [401, 403, 200, 404]) assert.ok(denials.has(s), String(s))
  })
})

test('the LF-folded Location pin: shrunk to its 302, stale and corpus-pinnable once the kernel reads two lines', () => {
  const [known, ...rest] = runBmcFamily(browserCsrfBmcFamily as AnyBmcFamily, {
    tier: 'fast',
  }).knownLive
  assert.ok(known && rest.length === 0)
  const { witness } = known
  assert.equal(armOf(witness.trace, 'victim_request')?.status, 302)
  assert.match(locationOf(witness.trace), /^\/settings\n/)
  // A fixed kernel: the folded value reaches it as the repeated `Location` lines the server sent.
  const evaluate = (t: CsrfTrace): BmcVerdict => {
    const [first, second] = locationOf(t).split('\n')
    return browserCsrfBmcFamily.evaluate(
      second === undefined
        ? t
        : withArm(t, 'victim_request', {
            responseHeaders: { location: first!, Location: second },
          }),
    )
  }
  const fixed = runBmcFamily({ ...browserCsrfBmcFamily, evaluate } as AnyBmcFamily, {
    tier: 'fast',
  })
  assert.deepEqual(fixed.knownLive, [])
  assert.deepEqual(fixed.staleKnownLivePins, ['browser-csrf-lf-folded-location'])
  assertPinned(
    witness,
    evaluate(witness.trace as CsrfTrace),
    browserCsrfBmcFamily.positiveWitnesses()[0]!,
  )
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
        : missingAuthBmcFamily.evaluate(
            withArm(t, 'anon', { origin: armOf(t, 'create')!.origin! }),
          )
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
