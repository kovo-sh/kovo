/**
 * `browser_cswsh` round traffic (P0 78ab731fb5c4): the host hands the kernel every other HTTP exchange of the round on
 * the host clock, so neither the owner page's own HTTP write (an enrolled `crossSiteCdp` row the arm window exempts, or a
 * static / unsealed hop never enrolled) nor a script hop broadcasting a canary between the sockets can pass as the
 * socket's effect. Ledger hops are placed through their round ticks' clock; an unplaced hop fails the log closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { CROSS_SITE_WITNESS_BUDGET } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import {
  mergeCrossSiteWireLogs,
  type CrossSiteRecordedWireExchange,
} from '../src/server/core/ports/browser-witness.ts'
import {
  attachCrossSiteWireRecorder,
  type CrossSiteWireRecorder,
} from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type {
  PlaywrightBrowserContext,
  PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'
import { cswshRoundTraffic } from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { CROSS_SITE_CDP_TAG } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  newRoundOrderClock,
  nextHostTick,
  recordHostOrder,
  roundHostClockSpan,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire } from './helpers/cross-site-session-fake.ts'

const CANARY = 'https://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'https://app-a.example'

const row = (exchangeId: string, roleTag?: string) =>
  ({ exchangeId, roleTag }) as unknown as RecordedProveExchange

const hop = (url: string, resourceType: string, sent: number, done: number) =>
  ({
    exchange: { url, resourceType, sealed: resourceType !== 'image', hostSpan: { sent, done } },
    redirectFollowUp: false,
  }) as unknown as CrossSiteRecordedWireExchange

const page = (hops: readonly CrossSiteRecordedWireExchange[]) =>
  ({
    origin: CANARY,
    targetOrigin: TARGET,
    session: { wireLog: losslessWire(hops) },
    actions: () => [],
  }) as unknown as CrossSitePageRecord

describe('browser_cswsh round traffic (P0 78ab731fb5c4)', () => {
  it('places a ledger hop on the host clock of its round ticks', () => {
    const state = {
      hostClock: newRoundOrderClock(),
      exchanges: [],
      seq: 0,
    } as unknown as RoundState
    const sent = nextHostTick(state)
    const done = nextHostTick(state)
    recordHostOrder(state, 'x1', sent, done)
    const span = roundHostClockSpan(state, 'x1')
    assert.ok(span !== null && Number.isFinite(span.sent) && span.sent <= span.done)
    assert.equal(roundHostClockSpan(state, 'never-dispatched'), null)
  })

  it("counts the owner page's own target writes (enrolled or not), never its host-served origin", () => {
    const owner = page([
      hop(`${CANARY}/page`, 'document', 1, 2),
      hop('data:text/plain,x', 'fetch', 2, 2),
      hop(`${TARGET}/api/email`, 'fetch', 25.5, 25.8),
      hop(`${TARGET}/api/delete?id=1`, 'image', 26, 26.2),
    ])
    const ledger = [row('setup'), row('cdp-copy', CROSS_SITE_CDP_TAG)]
    const traffic = cswshRoundTraffic(ledger, [owner, owner], ex =>
      ex.exchangeId === 'setup' ? { sent: 0, done: 0.5 } : null,
    )
    assert.deepEqual(traffic, {
      kind: 'lossless',
      requests: [
        { hostSpan: { sent: 0, done: 0.5 } },
        { hostSpan: { sent: 25.5, done: 25.8 } },
        { hostSpan: { sent: 26, done: 26.2 } },
      ],
    })
  })

  it('fails the log closed on a ledger hop or page request the host clock never placed', () => {
    assert.deepEqual(
      cswshRoundTraffic([row('ws-hop')], [], () => null),
      { kind: 'unplaced', count: 1 },
    )
    const inFlight = page([hop(`${TARGET}/api/broadcast`, 'fetch', 30, Number.NaN)])
    assert.deepEqual(
      cswshRoundTraffic([], [inFlight], () => null),
      { kind: 'unplaced', count: 1 },
    )
  })
})

/** The real recorder over a fake CDP session (the Chromium process edge): `emit` replays one CDP event. */
async function recorderOverFakeCdp(): Promise<{
  recorder: CrossSiteWireRecorder
  emit: (event: string, params: Record<string, unknown>) => void
}> {
  const listeners = new Map<string, (p: unknown) => void>()
  const cdp = {
    send: async (method: string) =>
      method === 'Page.getFrameTree'
        ? { frameTree: { frame: { id: 'F', url: `${CANARY}/page` } } }
        : {},
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const context = { newCDPSession: async () => cdp } as unknown as PlaywrightBrowserContext
  const recorder = await attachCrossSiteWireRecorder(
    context,
    {} as unknown as PlaywrightLivePage,
    'ctx-1',
    Buffer.alloc(32, 1),
    () => null,
  )
  return { recorder, emit: (event, params) => listeners.get(event)?.(params) }
}

const issue = (
  emit: (e: string, p: Record<string, unknown>) => void,
  id: string,
  url: string,
  postData?: string,
) =>
  emit('Network.requestWillBeSent', {
    requestId: id,
    frameId: 'F',
    type: 'Fetch',
    request: { url, method: 'POST', headers: {}, ...(postData !== undefined && { postData }) },
  })

const recordedPage = (recorder: CrossSiteWireRecorder) =>
  ({
    origin: CANARY,
    targetOrigin: TARGET,
    session: recorder,
    actions: () => [],
  }) as unknown as CrossSitePageRecord

describe('browser_cswsh round traffic over an overflowed wire log (P0 pmr-c17e1776b579)', () => {
  it("still counts the owner page's own target write while the log is whole (P0 598f1bbf5c path)", async () => {
    const { recorder, emit } = await recorderOverFakeCdp()
    issue(emit, 'r-0', `${TARGET}/api/email`)
    assert.equal(recorder.wireLog().kind, 'lossless')
    const traffic = cswshRoundTraffic([], [recordedPage(recorder)], () => null)
    // The in-flight owner write is counted (unplaced until the host clock places it), never dropped silently.
    assert.deepEqual(traffic, { kind: 'unplaced', count: 1 })
  })

  it('fails the log closed when the page dropped requests past the retention ceiling', async () => {
    const { recorder, emit } = await recorderOverFakeCdp()
    const kept = 3
    for (let i = 0; i < kept; i += 1) issue(emit, `r-${i}`, `${CANARY}/asset-${i}`)
    assert.equal(recorder.wireLog().kind, 'lossless')
    assert.deepEqual(
      cswshRoundTraffic([], [recordedPage(recorder)], () => null),
      {
        kind: 'lossless',
        requests: [],
      },
    )
    // The dropped request is the owner's own write inside the bracket: it must never vanish into a lossless log.
    issue(
      emit,
      'r-dropped',
      `${TARGET}/api/delete?id=1`,
      'x'.repeat(CROSS_SITE_WITNESS_BUDGET.maxRetainedBytes),
    )
    const log = recorder.wireLog()
    assert.equal(log.kind, 'overflow')
    assert.equal(log.exchanges.length, kept)
    assert.deepEqual(
      cswshRoundTraffic([], [recordedPage(recorder)], () => null),
      {
        kind: 'unplaced',
        count: 1,
      },
    )
  })

  it('merges per-recorder logs: any overflowed recorder overflows the page', () => {
    const kept = [hop(`${TARGET}/api/a`, 'fetch', 1, 2)]
    assert.deepEqual(mergeCrossSiteWireLogs([{ kind: 'lossless', exchanges: kept }]), {
      kind: 'lossless',
      exchanges: kept,
    })
    assert.deepEqual(
      mergeCrossSiteWireLogs([
        { kind: 'lossless', exchanges: kept },
        { kind: 'overflow', exchanges: [], omitted: 3, since: 7 },
      ]),
      { kind: 'overflow', exchanges: kept, omitted: 3, since: 7 },
    )
  })
})
