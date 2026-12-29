/**
 * The Phase-0 probe record lists every request the origin received. A broker stop on a later hop (the redirect target
 * resolves to a private address) or on the answer itself (the 5xx opens the circuit) comes after the origin was asked,
 * so that request is listed; a stop before the first dispatch lists nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  probeOriginLiveness,
  type Phase0ProbeStopReason,
} from '../src/server/discovery/providers/phase0/root-probe.ts'

const ORIGIN = 'https://app.example'
const NEXT = 'https://next.example'

interface Case {
  readonly name: string
  /** Hosts that resolve to a private address, which the DNS pin refuses. */
  readonly privateHost: string | null
  readonly answer: { readonly status: number; readonly headers: Record<string, string> }
  readonly reason: Phase0ProbeStopReason
  readonly sent: readonly string[]
}

const redirect = { status: 302, headers: { location: `${NEXT}/login` } }

const CASES: readonly Case[] = [
  {
    name: 'an answered redirect whose next hop is denied is listed',
    privateHost: 'next.example',
    answer: redirect,
    reason: 'broker_denied',
    sent: [`${ORIGIN}/`],
  },
  {
    name: 'a denial before the first hop is not listed',
    privateHost: 'app.example',
    answer: redirect,
    reason: 'broker_denied',
    sent: [],
  },
  {
    name: 'an answer that opens the circuit is listed',
    privateHost: null,
    answer: { status: 502, headers: {} },
    reason: 'circuit_open',
    sent: [`${ORIGIN}/`],
  },
]

describe('Phase-0 probe record of a stopped exchange', () => {
  for (const c of CASES) {
    test(c.name, async () => {
      const sent: string[] = []
      const broker = new RequestBroker({
        circuit5xxThreshold: 1,
        resolve: async host => [
          { address: host === c.privateHost ? '10.0.0.7' : '93.184.216.34', family: 4 },
        ],
        transport: async url => {
          sent.push(url.href)
          return { ...c.answer, body: '' }
        },
      })
      try {
        const probe = await probeOriginLiveness(
          {
            broker,
            grant: {
              origin: ORIGIN,
              tier: 2,
              maxRpsPerOrigin: 100,
              canRead: o => o === ORIGIN || o === NEXT,
              audit: () => {},
            },
            signal: AbortSignal.timeout(5_000),
            runId: 'default',
            assignmentId: 'probe-record',
            onExchange: () => 'ex',
          },
          ORIGIN,
          { requestsUsed: 0, ceiling: 10, truncations: [] },
          5_000,
        )
        assert.ok(probe.kind === 'stopped')
        assert.equal(probe.reason, c.reason)
        assert.deepEqual(sent, c.sent)
        assert.deepEqual(
          probe.requests.map(r => [r.method, r.path, r.status]),
          c.sent.map(() => ['GET', '/', null]),
        )
      } finally {
        await broker.closeTransport()
      }
    })
  }
})
