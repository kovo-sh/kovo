/**
 * Live pages recorded for the chain browser pivot (`recordLiveNavigations`, `chainBrowserPivotOf`), over the real lease
 * attestation (Rung 1, <1s):
 *   + a silent `control` page beside the host's settled pre-write render of its document binds the executing viewer;
 *   - 0 FP: a silent live page alone, or beside a render the host never saw settle, is no clean twin; a viewer page whose
 *     script routes requests delivered the nonce itself;
 *   - a record ends when its navigation did, never when the round sealed it, and is recorded once.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { describe, it } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { hostSpanOf } from '../src/server/kernel/support/host-order.ts'
import {
  recordLiveNavigations,
  withLiveWitnessEntry,
} from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { chainBrowserPivotOf } from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import {
  attestorHelper,
  custodyDouble,
  FEED,
  inArm,
  leasePage,
  newState,
} from './helpers/live-witness-round.ts'

type State = ReturnType<typeof newState>

/** Bob opens `/feed` in `phase`; his host binding hears `calls` callbacks. */
async function openPage(
  state: State,
  nonce: string,
  phase: 'control' | 'probe',
  calls: number,
  routed = false,
): Promise<void> {
  const attestor = attestorHelper(calls)
  const lease = new LiveExecAttestation({
    nonces: () => [nonce],
    helpers: attestor.helpers,
    scrub: s => s,
    signal: new AbortController().signal,
    sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
  })
  const { page, commit } = leasePage()
  await lease.attach(page)
  if (routed) lease.noteRoute()
  const enter = withLiveWitnessEntry(state, async (_p, _c, op) => op())
  const exchange = { exchangeId: 'ex-1', usedHandles: [] } as unknown as Parameters<typeof inArm>[1]
  const goto = async (): Promise<void> => {
    lease.noteUrl(new URL(FEED))
    lease.noteScriptNavigation()
    const answered = { status: 200, exchangeRef: `doc-${phase}`, redirect: null }
    lease.noteRootDocument({ url: FEED, ...answered, respondedAtMs: Date.now() })
    commit(FEED)
    attestor.execute()
  }
  await inArm(phase, exchange, () =>
    enter(
      'bob',
      custodyDouble(() => lease.witness()),
      goto,
    ),
  )
}

const UNSETTLED = { kind: 'budget_exhausted' } as unknown as RuntimeBrowserHydration

/** Bob's silent page, alice's one planting hop, then bob's executing page; `twin`: how the host's own render settled. */
async function pivotRound(twin: RuntimeBrowserHydration | null, routed = false) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-1', Date.now())
  await openPage(state, mint.nonce, 'control', 0)
  await delay(3)
  const plant = {
    ...{ exchangeId: 'plant', method: 'POST', actorPersona: 'alice', status: 201 },
    ...{ origin: new URL(FEED).origin, path: '/posts', usedHandles: [mint.handle] },
  } as unknown as RecordedProveExchange
  const sentAt = Date.now()
  state.exchanges.push(plant)
  state.chain = { kind: 'declared', hops: ['plant'] } as unknown as State['chain']
  await delay(3)
  await openPage(state, mint.nonce, 'probe', 1, routed)
  const record = () =>
    recordLiveNavigations(state, {
      recordNavigation: ({ subresources: _s, ...nav }) => void recordBrowserAttestation(state, nav),
      settledTwinOf: c => (twin === null ? null : { ...c, hydration: twin }),
      emitCounter: () => undefined,
    })
  await delay(20)
  const sealedAt = Date.now()
  await record()
  const pivot = chainBrowserPivotOf(state, { spanOf: () => hostSpanOf(sentAt, sentAt + 1) })
  return { state, pivot, record, sentAt, sealedAt }
}

const codeOf = (pivot: ReturnType<typeof chainBrowserPivotOf>): string =>
  pivot.kind === 'refused' ? pivot.code : pivot.kind

describe('live pages recorded for the chain browser pivot', () => {
  it('+ the settled host render of a silent control page binds the executing viewer', async () => {
    const { pivot } = await pivotRound(QUIESCED_HYDRATION)
    assert.equal(codeOf(pivot), 'bound')
  })

  it('- a silent live page the host never saw settle is no clean twin', async () => {
    for (const twin of [null, UNSETTLED]) {
      const { pivot } = await pivotRound(twin)
      assert.equal(codeOf(pivot), 'chain_async_pivot_twin_uncontrolled')
    }
  })

  it('- a viewer page whose script routes requests delivered the nonce itself', async () => {
    const { pivot } = await pivotRound(QUIESCED_HYDRATION, true)
    assert.equal(codeOf(pivot), 'chain_async_pivot_self_delivered')
  })

  it('a record ends with its navigation, never at the seal, and is recorded once', async () => {
    const { state, record, sentAt, sealedAt } = await pivotRound(null)
    const [control, probe] = state.browserAttestations
    assert.ok(control!.endedAtMs < sentAt, 'the control page completed before the plant was sent')
    assert.ok(probe!.startedAtMs > sentAt && probe!.endedAtMs < sealedAt)
    assert.equal(control!.hydration, null)
    await record()
    assert.equal(state.browserAttestations.length, 2)
  })
})
