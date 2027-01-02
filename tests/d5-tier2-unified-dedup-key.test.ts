/**
 * Rung 1 (hermetic, `$0`): the streaming review and the close deduplicate on ONE key, `[operation, probe exchange, effect
 * kind]` (`canonicalSealedEffectKeyOf`). Real session, real `Store`, sealed capsules and git intake; only the model is scripted.
 *   COLLAPSE  leads several oracles sealed on one effect buy one review, whatever controls or anchor each names and
 *             whether they arrive during the scan or at its close; every folded one leaves a `lead_deduplicated` event;
 *   KEEP      another probe exchange, or another kind of effect on the same one, keeps its own review.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { canonicalSealedEffectKeyOf } from '../src/server/verify/policy-corroboration/sealed-effect-claims.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, probedBy, stripped } from './helpers/close-scan.ts'
import { backendOf, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { ORIGIN, PERSONAS } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

type Capsule = KernelInputSnapshotV1
const DONE: LiveRunSessionClose = {
  ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
  ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
}
const EDGES = { backend: backendOf(() => ''), profiles: [] }

/** The same round sealed under another oracle, which names other proof slots. */
const under = (oracle: string, s: Capsule, claims: Partial<Capsule['claims']> = {}): Capsule => ({
  ...s,
  oracle,
  claims: { ...s.claims, ...claims },
})
const BOLA = under('bola', stripped(), { controls: ['sep_member'] })
const FIELD_SCOPE = under('field_scope_rls', stripped(), {
  ...{ anchor: 'owner_rotate', controls: ['peer_rotate'], anonControls: [] },
})

const OWNER_MINT = 'kovo_c0ffee1234567890abcdef12'
/** The probe answers with a value the host minted for the owner, and no read brackets the write: it shows a disclosure. */
const DISCLOSED = ((): Capsule => {
  const { before: _before, after: _after, readbackMarker: _marker, ...claims } = BOLA.claims
  const responseBody = JSON.stringify({ id: 'k1', label: OWNER_MINT })
  return {
    ...BOLA,
    canaries: [
      {
        ...{ value: OWNER_MINT, purpose: 'seed', ownerPersona: 'owner_a', ownerTenant: 'tenant-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    claims: claims as Capsule['claims'],
    facts: BOLA.facts
      .filter(f => f.exchangeId !== 'before' && f.exchangeId !== 'after')
      .map(f => (f.exchangeId === 'prb' ? { ...f, responseBody } : f)),
  }
})()
const kindOf = (s: Capsule): string => {
  const wire = thinWireEffectOf(s, WIRE_ONLY)
  assert.ok(wire.kind === 'live_effect', JSON.stringify(wire))
  assert.equal(wire.effect.probeExchangeId, s.claims.probe)
  return wire.effect.kind
}

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

/** A scan whose coordinator streams; `reply` answers each review. */
async function streaming(t: TestContext, reply: () => Promise<AttorneyInvocation>) {
  const s = await closeScan(t)
  const session = Object.assign(s.open('ahead', undefined, EDGES), {
    personas: PERSONAS,
    routes: ['GET /api/orgs/{orgId}/api-keys', 'POST /api/orgs/{orgId}/api-keys/rotate'].map(
      routeKey => {
        const [method, pathTemplate] = routeKey.split(' ') as [string, string]
        return { origin: ORIGIN, routeKey, method, pathTemplate }
      },
    ),
  })
  const argued: string[] = []
  const stream = createStreamingTier2Coordinator(
    session,
    scripted(async ({ leadId }) => {
      argued.push(leadId)
      return reply()
    }),
  )
  t.after(() => stream.dispose())
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  stream.start()
  const close = async () => {
    await closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
    )
    const events = s.storage.eventsAfter(s.runId, 0)
    for (const kind of ['seam.close.step_failed', TIER2_STREAM_FAULT_EVENT])
      assert.deepEqual(
        events.filter(e => e.kind === kind),
        [],
      )
    return foldedOf(s)
  }
  const rows = () => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
  return { ...s, close, argued, rows }
}
const foldedOf = (s: Pick<Awaited<ReturnType<typeof closeScan>>, 'storage' | 'runId'>) =>
  s.storage
    .eventsAfter(s.runId, 0)
    .flatMap(e => (e.kind === TIER2_JUDGED_EVENT.leadDeduplicated ? [e.detail] : []))

/** The close alone reviews `capsules`: nothing was streamed. */
async function closeOver(t: TestContext, capsules: readonly Capsule[]) {
  const s = await closeScan(t)
  for (const capsule of capsules) s.seal(capsule)
  const { argued } = await s.close(s.open(), 'complete')
  return { argued, leads: s.leads().map(l => l.id), folded: foldedOf(s) }
}
const coveredBy = (reviewedAs: string | undefined, leads: readonly string[]) =>
  leads
    .filter(id => id !== reviewedAs)
    .map(leadId => ({ leadId, reviewedAs, probeExchangeId: 'prb', ciExitPolicy: 0 }))
const sorted = (rows: readonly unknown[]) => rows.map(r => JSON.stringify(r)).toSorted()

describe('one effect, several oracles: one review', () => {
  test('at the close, whatever controls and anchor each lead names', async t => {
    const { argued, leads, folded } = await closeOver(t, [BOLA, FIELD_SCOPE])
    assert.equal(leads.length, 2, 'both leads stay stored')
    assert.equal(argued.length, 1)
    assert.deepEqual(folded, coveredBy(argued[0], leads))
  })

  for (const [what, answer, advisories] of [
    ['TP: a conviction stands once', CONVICTS, 1],
    ['CLEAN: an acquittal is not asked again', ACQUITS, 0],
  ] as const)
    test(`during the scan and at its close; ${what}`, async t => {
      const gate = Promise.withResolvers<void>()
      const run = await streaming(t, async () => {
        await gate.promise
        return answer
      })
      run.seal(FIELD_SCOPE)
      await until('the review starts', () => run.argued.length === 1)
      run.seal(BOLA) // while that review is open
      await until('the sibling is stored', () => run.leads().length === 2)
      gate.resolve()
      await new Promise(resolve => setTimeout(resolve, 50))
      assert.equal(run.argued.length, 1, 'the scan opens no second review of it')
      run.seal(under('tenancy_canary', stripped())) // left to the close
      const folded = await run.close()
      const leads = run.leads().map(l => l.id)
      assert.equal(leads.length, 3)
      assert.equal(run.argued.length, 1, 'nor does the close')
      assert.deepEqual(sorted(folded), sorted(coveredBy(run.argued[0], leads)))
      assert.equal(run.rows().length, advisories)
    })
})

describe('TP twins: another effect keeps its own review', () => {
  const cases = [
    ['another probe exchange on the operation', probedBy(BOLA, 'viewer_a')],
    ['a disclosure on the exchange that changed the state', DISCLOSED],
  ] as const

  test('the fixtures show the two kinds on one exchange', () => {
    assert.equal(kindOf(FIELD_SCOPE), 'state_delta')
    assert.equal(kindOf(DISCLOSED), 'disclosure')
    assert.equal(DISCLOSED.claims.probe, FIELD_SCOPE.claims.probe)
  })

  for (const [what, other] of cases) {
    test(`${what}, at the close`, async t => {
      const { argued, leads, folded } = await closeOver(t, [FIELD_SCOPE, other])
      assert.equal(leads.length, 2)
      assert.deepEqual(argued.toSorted(), leads.toSorted())
      assert.deepEqual(folded, [])
    })

    test(`${what}, during the scan`, async t => {
      const run = await streaming(t, async () => CONVICTS)
      run.seal(FIELD_SCOPE)
      await until('the first review', () => run.argued.length === 1)
      run.seal(other)
      await until('the second review, before any close', () => run.argued.length === 2)
      assert.deepEqual(await run.close(), [])
      assert.deepEqual(
        run.argued.toSorted(),
        run
          .leads()
          .map(l => l.id)
          .toSorted(),
      )
    })
  }
})

test('the key is the operation, the probe exchange and the exact effect kind', () => {
  const lead = { origin: ORIGIN, operationKey: 'POST /api/keys' }
  const keyOf = (kind: 'disclosure' | 'state_delta', probeExchangeId = 'prb', over = {}) =>
    canonicalSealedEffectKeyOf({ ...lead, ...over }, { kind, probeExchangeId }, 'none')
  assert.equal(keyOf('state_delta'), keyOf('state_delta', 'prb', { origin: `${ORIGIN}/` }))
  const distinct = [
    keyOf('state_delta'),
    keyOf('disclosure'),
    keyOf('state_delta', 'prb-2'),
    keyOf('state_delta', 'prb', { operationKey: 'POST /api/files' }),
  ]
  assert.equal(new Set(distinct).size, distinct.length)
})
