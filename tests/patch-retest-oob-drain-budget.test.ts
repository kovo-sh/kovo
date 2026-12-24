/**
 * Proof (P1 systemic-fe08743269, budget-outcome-dropped): a composite patch-retest OOB hop reads CanaryBroker for its
 * fresh canary's callback. When the hop's signal aborts before the registered custody window closes, zero hits prove
 * nothing (the callback may still be in flight), so the hop must fail closed as `inconclusive`, never `succeeded`
 * with an empty OOB plane that the fixed gate reads as "impact not reproduced".
 * Clean twins: a drain that ran its full window quietly settles `succeeded` with no OOB event, and a drain that saw the
 * callback settles `succeeded` with one host-signed OOB event.
 *
 * Real seams end to end: a real `RequestBroker` replays the hop against a `127.0.0.1` loopback target, and a real
 * `CanaryBroker` mints the fresh canary and records its callback (`recordCallback`). Only the clock is faked: mocked
 * `setTimeout`, with the drain's poll sleeps counted so every read index is deterministic.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type {
  CompositeProofReceipt,
  HopReceipt,
  HostSignedTranscript,
} from '../src/server/composite-receipt.ts'
import '../src/server/remediation/patch-workflow.ts'
import '../src/server/storage/oob-relay.ts'
import { replayBrokerCompositeHop } from '../src/server/remediation/patch-workflow-generate.ts'
import { createBrokerReplayRunnerState } from '../src/server/remediation/patch-workflow-replay-state.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../src/server/run-safety-budgets.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const runId = 'run-oob-drain'
const recordedToken = 'kovo-canary-recorded-1'

/** The loopback target: queues the fetch and hands the canary token it was asked to fetch to `onFetch`. */
async function loopbackTarget(t: TestContext, onFetch: (token: string) => void) {
  const seen = { sentPath: '' }
  const server = createServer((req, res) => {
    seen.sentPath = req.url ?? ''
    const fetched = new URL(req.url ?? '/', 'http://target.invalid').searchParams.get('url') ?? ''
    onFetch(fetched.split('/').at(-1) ?? '')
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"queued":true}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, seen }
}

/** Counts the drain's poll sleeps on the mocked clock (read `n` runs right before sleep `n` is scheduled). */
function watchDrainSleeps(t: TestContext): () => number {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const mocked = globalThis.setTimeout
  let sleeps = 0
  const counting = ((fn: () => void, ms?: number, ...rest: unknown[]) => {
    if (ms === PROVE_SETTLE_POLL_INTERVAL_MS) sleeps += 1
    return mocked(fn, ms, ...rest)
  }) as typeof setTimeout
  globalThis.setTimeout = counting
  t.after(() => {
    if (globalThis.setTimeout === counting) globalThis.setTimeout = mocked
  })
  return () => sleeps
}

interface DrainScript {
  /** Runs on the target while it serves the hop's fetch (the canary token it was asked to fetch). */
  onFetch?: (canary: CanaryBroker, token: string) => void
  /** Runs right after the broker observes the hop's response, before the drain's first read. */
  onResponse?: () => void
  /** Runs before read `n + 1` (after read `n` scheduled its poll sleep). */
  beforeRead?: (read: number, canary: CanaryBroker, token: string) => void
}

async function harness(t: TestContext, script: DrainScript, signal: AbortSignal) {
  const canary = new CanaryBroker({ publicProfile: { allowlist: ['*'] } })
  t.after(() => canary.closeOob())
  let freshToken = ''
  const { origin, seen } = await loopbackTarget(t, token => {
    freshToken = token
    script.onFetch?.(canary, token)
  })
  const grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: (o: string) => o === origin,
    audit: (kind: string) => {
      if (kind === 'observed') script.onResponse?.()
    },
    personas: new Map(),
  } as unknown as Grant
  const oobHop = {
    hopId: 'hop-oob',
    surface: 'http',
    target: { origin, method: 'GET', pathAndQuery: `/fetch?url=http://cb.test/${recordedToken}` },
    exchangeIds: [],
    oobEventIds: ['oob-orig'],
    browserTraceIds: [],
    consumedCapabilities: [],
    emittedCapabilities: [],
    canaryToken: recordedToken,
  } as unknown as HopReceipt
  const receipt = {
    chainId: 'chain-oob-drain-proof',
    hops: [oobHop],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop-oob', preChainControlExchangeIds: [] },
  } as unknown as CompositeProofReceipt
  const sleeps = watchDrainSleeps(t)
  const s = createBrokerReplayRunnerState(
    { broker: new SealedRunBroker(), grant, canaryBroker: canary, runId },
    'proof-signing-key',
    () => 1_800_000_000_000,
  )
  const pending = replayBrokerCompositeHop(s, {
    receipt,
    hop: oobHop,
    hopIndex: 0,
    topoOrder: ['hop-oob'],
    incomingEdges: [],
    outgoingEdges: [],
    availableCapabilities: [],
    priorHopResults: {},
    transcriptSoFar: { entries: [] } as unknown as HostSignedTranscript,
    signal,
  })
  const res = await settle(t, pending, sleeps, read =>
    script.beforeRead?.(read, canary, freshToken),
  )
  return { res, reads: sleeps() + 1, sentPath: seen.sentPath, freshToken }
}

/** Advance the mocked clock one poll interval each time the drain parks on a poll sleep, until the replay settles. */
async function settle<T>(
  t: TestContext,
  pending: Promise<T>,
  sleeps: () => number,
  beforeRead: (read: number) => void,
): Promise<T> {
  let done = false
  const out = pending.finally(() => {
    done = true
  })
  let ticked = 0
  while (!done) {
    await new Promise<void>(resolve => setImmediate(resolve))
    if (done || sleeps() === ticked) continue
    beforeRead(ticked)
    ticked += 1
    t.mock.timers.tick(PROVE_SETTLE_POLL_INTERVAL_MS)
  }
  return out
}

const callback = (canary: CanaryBroker, token: string): void =>
  canary.recordCallback(token, {
    protocol: 'http',
    method: 'GET',
    path: `/c/${token}`,
    remoteIp: '127.0.0.1',
  })

test('patch retest: an OOB drain cut off before its custody window closes settles inconclusive, never succeeded', async t => {
  const ac = new AbortController()
  const { res, reads, sentPath, freshToken } = await harness(
    t,
    { beforeRead: read => read === 1 && ac.abort(new Error('retest budget exhausted')) },
    ac.signal,
  )
  assert.notEqual(
    res.outcome,
    'succeeded',
    `partial-window silence was settled as a fix: ${JSON.stringify(res)}`,
  )
  assert.equal(res.outcome, 'inconclusive')
  assert.equal(res.errorCode, 'OOB_DRAIN_SHORTFALL')
  assert.equal(res.oobEvents, undefined)
  assert.equal(reads, 3)
  assert.ok(freshToken.length > 0 && freshToken !== recordedToken)
  assert.ok(
    sentPath.includes(freshToken) && !sentPath.includes(recordedToken),
    'the fresh canary must replace the recorded one on the wire',
  )
})

test('patch retest: an already-aborted hop signal still reads once, and a recorded callback is kept', async t => {
  const ac = new AbortController()
  const { res, reads } = await harness(
    t,
    {
      onFetch: callback,
      onResponse: () => ac.abort(new Error('retest budget exhausted')),
    },
    ac.signal,
  )
  assert.ok(ac.signal.aborted, 'the hop signal aborted before the drain read')
  assert.equal(res.outcome, 'succeeded', JSON.stringify(res))
  assert.equal(res.oobEvents?.length, 1)
  assert.equal(reads, 1)
})

test('patch retest clean twin: a full quiet OOB drain settles succeeded with no OOB event', async t => {
  const { res, reads } = await harness(t, {}, new AbortController().signal)
  assert.equal(res.outcome, 'succeeded', JSON.stringify(res))
  assert.equal(res.oobEvents, undefined)
  assert.equal(reads, Math.floor(OOB_CUSTODY_GRACE_DEFAULT_MS / PROVE_SETTLE_POLL_INTERVAL_MS) + 1)
})

test('patch retest clean twin: a drain that sees the callback settles succeeded with a host-signed OOB event', async t => {
  const { res, reads, freshToken } = await harness(
    t,
    { beforeRead: (read, canary, token) => read === 3 && callback(canary, token) },
    new AbortController().signal,
  )
  assert.equal(res.outcome, 'succeeded', JSON.stringify(res))
  assert.equal(res.oobEvents?.length, 1)
  assert.equal(res.oobEvents?.[0]?.token, freshToken)
  assert.deepEqual(res.replayedOobEventIds, [res.oobEvents?.[0]?.id])
  assert.equal(reads, 5)
})
