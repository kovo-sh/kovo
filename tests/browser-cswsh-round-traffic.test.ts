/**
 * `browser_cswsh` round traffic (P0 78ab731fb5c4): the host hands the kernel every other HTTP exchange of the round on
 * the host clock, so neither the owner page's own HTTP write (an enrolled `crossSiteCdp` row the arm window exempts, or a
 * static / unsealed hop never enrolled) nor a script hop broadcasting a canary between the sockets can pass as the
 * socket's effect. Ledger hops are placed through their round ticks' clock; an unplaced hop fails the log closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CrossSiteRecordedWireExchange } from '../src/server/boundary/browser/cross-site-wire-recorder.ts'
import { cswshRoundTraffic } from '../src/server/verify/coding-prove/prove-cross-site-cswsh.ts'
import type { CrossSitePageRecord } from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'
import { CROSS_SITE_CDP_TAG } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  nextHostTick,
  recordHostOrder,
  roundHostClockSpan,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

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
    session: { exchanges: () => hops },
    actions: () => [],
  }) as unknown as CrossSitePageRecord

describe('browser_cswsh round traffic (P0 78ab731fb5c4)', () => {
  it('places a ledger hop on the host clock of its round ticks', () => {
    const state = { exchanges: [], seq: 0 } as unknown as RoundState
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
