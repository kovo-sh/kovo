/**
 * A `guarded` (render-sweep) visit withholds a page WebSocket message it cannot prove read-only, and never reports it to
 * `consult` as a `WS` write: the sweep's consult vetoes the whole visit on its first unsafe event, so reporting a frame
 * the guard already withholds would abort a read-only render (an HTML-rendered sink is then never seen). The frame
 * itself stays refused, so nothing unjudged leaves (the clean-twin half).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { WsConnectPermits } from '../src/server/boundary/browser/ws-connect-permits.ts'
import {
  admitVisitHop,
  type BrowserRequestGuard,
  type BrowserWireGuardEvent,
} from '../src/server/boundary/browser/wire-tap-request-guard.ts'

const UPGRADE = new URL('http://127.0.0.1:4000/live/websocket?vsn=2.0.0')

/** The render sweep's guard: every event is recorded, and the first one that is not a safe read vetoes the visit. */
function sweepGuard() {
  const events: BrowserWireGuardEvent[] = []
  const vetoes: BrowserWireGuardEvent[] = []
  const guard: BrowserRequestGuard = {
    kind: 'guarded',
    consult: event => {
      events.push(event)
      if (event.method === 'GET') return 'proceed'
      vetoes.push(event)
      return 'abort'
    },
  }
  return { guard, events, vetoes }
}

const frame = (text: string, negotiatedSubprotocol: string | null = null) =>
  ({
    kind: 'ws_c2s_frame',
    opcode: 'text',
    payload: Buffer.from(text),
    upgradeUrl: UPGRADE,
    negotiatedSubprotocol,
  }) as const

test('an unproven subscribe frame is withheld without vetoing the sweep visit', async () => {
  const { guard, events, vetoes } = sweepGuard()
  const permits = new WsConnectPermits()
  await admitVisitHop(guard, permits, { kind: 'ws_upgrade', url: UPGRADE })
  await assert.rejects(
    admitVisitHop(guard, permits, frame(JSON.stringify({ subscribe: 'room:1' }))),
    /request_guard_refused/,
    'the frame itself never leaves',
  )
  assert.deepEqual(vetoes, [], 'a withheld frame is never put to the sweep as a write')
  assert.deepEqual(events, [{ method: 'GET', url: UPGRADE.href }])
})

test('a real write request on the same visit still reaches consult and vetoes it', async () => {
  const { guard, vetoes } = sweepGuard()
  const url = new URL('http://127.0.0.1:4000/api/rooms/1')
  await assert.rejects(
    admitVisitHop(guard, new WsConnectPermits(), { kind: 'request', method: 'POST', url }),
    /request_guard_refused/,
  )
  assert.deepEqual(vetoes, [{ method: 'POST', url: url.href }])
})
