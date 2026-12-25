/**
 * A probe callback held past a narrowed OOB drain window (a `429` + `Retry-After` leg, or a loaded host: the probe's
 * server-side fetch reaches the broker well after the send) still settles. The kernel's latency coverage needs the
 * broker watch to outlive that first callback by its own latency; that control-watch wait is host-computed over a
 * callback already observed, so `PROVE_OOB_DRAIN_WINDOW.narrowForTests` (the callback await) never cuts it short. Only
 * the registered window or the round's signal can (`oob_drain_window_shortfall`, covered by
 * `tests/qa-p1-systemic-d80ff90532-oob-drain-inconclusive.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { drainOobRound } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type {
  ProveOobCallback,
  ProveOobCustodyPort,
  ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  openOobDrainWindow,
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  pendingControlWatchMs,
  type OobTriggerLineage,
} from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'

type BoundPort = Extract<ProveOobCustodyPort, { kind: 'bound' }>

/** The callback-await floor the query-oob quirk shard narrows to (`narrowOobDrainToSettledFetches`). */
const SETTLED_FETCH_DRAIN_MS = 1
/** The probe's send -> first callback latency: the held 429 leg, far past the narrowed await. */
const HELD_LEG_MS = 120

const probeMint: ProveOobMint = {
  token: 'tok-probe',
  carrier: 'live',
  value: 'https://broker.example/c/tok-probe',
}

/** A broker that already recorded the probe's callback `HELD_LEG_MS` after the probe was sent. */
function heldLegPort(callback: ProveOobCallback): BoundPort {
  return {
    kind: 'bound',
    internalSentinel: () => ({ kind: 'unavailable', reason: 'not_bound' }),
    mintOobCallback: () => assert.fail('no mint in a drain test'),
    drainOobEvents: async (tokens: readonly string[]) =>
      tokens.includes(callback.token) ? [callback] : [],
    snapshot: () => assert.fail('the drain never takes the snapshot itself'),
    targetScope: OOB_DIRECT_TARGET,
  } as unknown as BoundPort
}

/** The round as assembled at each settle: the broker watch over the probe token closes NOW (a fresh snapshot). */
function settledProbe(startedAtMs: number, hitMs: number) {
  const lineage: OobTriggerLineage = { kind: 'first_order' }
  const input = {
    probe: {
      ...{ exchangeId: 'ex-probe', startedAtMs, endedAtMs: hitMs, observedUntilMs: Date.now() },
      oobHits: [{ protocol: 'http', receivedAtMs: hitMs }],
    },
  } as unknown as OobCustodyInput
  return { input, lineage }
}

async function drainHeldLeg(roundSignal: AbortSignal) {
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(SETTLED_FETCH_DRAIN_MS)
  const hitMs = Date.now()
  const startedAtMs = hitMs - HELD_LEG_MS
  const callback = { token: probeMint.token, protocol: 'http', receivedAtMs: hitMs }
  const drain = openOobDrainWindow(roundSignal)
  let settles = 0
  const out = await drainOobRound({
    ...{ port: heldLegPort(callback as ProveOobCallback), armMints: [probeMint] },
    ...{ probeOrigin: 'https://app-a.example', drain },
    capture: () => ({
      kind: 'captured',
      watch: { callbacks: [callback as ProveOobCallback] },
    }),
    settle: {
      run: () => (settles++, settledProbe(startedAtMs, hitMs)),
      pendingMs: pendingControlWatchMs,
    },
  })
  assert.equal(out.kind, 'drained')
  return { out: out as Extract<typeof out, { kind: 'drained' }>, settles, startedAtMs }
}

describe('a 429 Retry-After probe leg held past the narrowed drain window still settles', () => {
  it('waits out the kernel latency coverage and drains the finding with no shortfall', async () => {
    const { out, settles, startedAtMs } = await drainHeldLeg(new AbortController().signal)
    assert.equal(out.callbacks.length, 1)
    assert.equal(out.controlWatchShortfallMs, null, 'a narrowed await never cuts the control watch')
    assert.ok(settles >= 2, 'the settlement was re-run after the in-window control-watch wait')
    const { probe } = out.settled.input
    assert.ok(probe.observedUntilMs >= startedAtMs + 2 * HELD_LEG_MS)
    assert.equal(pendingControlWatchMs(out.settled), null)
  })

  it('the control watch keeps the registered window, never the narrowed await', () => {
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(SETTLED_FETCH_DRAIN_MS)
    const drain = openOobDrainWindow(new AbortController().signal)
    assert.ok(drain.bound.deadlineMs <= Date.now() + SETTLED_FETCH_DRAIN_MS)
    assert.ok(drain.controlWatch.remainingMs() > PROVE_OOB_DRAIN_MS - 1_000)
    assert.equal(drain.controlWatch.signal.aborted, false)
  })

  it('a cancelled round still cuts the control watch (shortfall surfaces, never a silent wait)', async () => {
    const round = new AbortController()
    round.abort(new Error('round cancelled'))
    const { out, settles } = await drainHeldLeg(round.signal)
    assert.equal(settles, 1)
    assert.ok((out.controlWatchShortfallMs ?? 0) > 0)
  })
})
