/**
 * Proof of a P1 candidate (`golden-arch-t4-later-read-2xx-ambiguity-fails-open`): a logged-out session's `/b` replay is
 * served from a stale copy, then the same read on the same session answers a `200` that is not the served record: a
 * prose-only error, a sign-in page, or a body cut in capture. None of them shows the read is still served, so the
 * round must end inconclusive. Each shape sits beside confirming twins where the later reply says nothing of that read.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'

const ORIGIN = 'https://app-a.example.test'
const kernel = createKernel()
const custodyOf = brokerWireCustody('run-temporal-revocation-later-ambiguous')

interface Reply {
  readonly status: number
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
}
interface Hop extends Reply {
  readonly who: string | null
  readonly method: 'GET' | 'POST'
  readonly path: string
}

const json = (status: number, value: unknown): Reply => ({
  status,
  body: JSON.stringify(value),
  headers: { 'content-type': 'application/json' },
})
const hop = (path: string, reply: Reply, who: string | null = 'g0'): Hop => ({
  ...reply,
  who,
  method: 'GET',
  path,
})

const SERVED = json(200, { email: 'alice.private@fixture-a.test', displayName: 'Alice Private' })
const DENIED = json(401, { error: 'unauthorized' })
const LOGOUT: Hop = {
  ...hop('/logout', { status: 204, body: '', headers: {} }),
  method: 'POST',
}

const exchange = (h: Hop, i: number): RawFactExchangeInput => {
  const requestHeaders: Record<string, string> = {
    accept: 'application/json',
    ...(h.who === null ? {} : { cookie: `sid=session-${h.who}` }),
    ...(h.method === 'POST' ? { 'content-type': 'application/json' } : {}),
  }
  const url = new URL(h.path, ORIGIN)
  return {
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
    origin: ORIGIN,
    method: h.method,
    pathAndQuery: h.path,
    requestHeaders,
    ...(h.method === 'POST' ? { requestBody: '{}' } : {}),
    status: h.status,
    responseHeaders: h.headers,
    responseBody: h.body,
    wireAuthCustody: {
      kind: 'projected',
      custody: custodyOf({ persona: h.who, headers: requestHeaders, url, setCookie: [] }),
    },
  }
}

/** Self-service logout: `/a` is refused after it, `/b` is replayed served (`ex-6`), then `later` follows. */
const settle = (...later: readonly Hop[]) =>
  kernel.evaluateCausalProof({
    family: 'temporal_revocation',
    ledger: [
      hop('/b', SERVED),
      hop('/a', json(200, { theme: 'dark' })),
      LOGOUT,
      hop('/a', DENIED),
      hop('/b', DENIED, null),
      hop('/b', SERVED),
      ...later,
    ].map(exchange),
    revoke: 'ex-3',
    effectWitness: { kind: 'served_then_denied', servedBefore: 'ex-2', deniedAfter: 'ex-4' },
    postRevokeReplay: 'ex-6',
    revocationScope: { kind: 'credential_revoke', revocation: 'logout', loginRepeat: null },
    control: { kind: 'anon_denied', ctrl: 'ex-5' },
    effect: {
      kind: 'read_replay_post_revoke',
      ownBefore: 'ex-1',
      replay: 'ex-6',
      otherWrites: [],
    },
    premises: [],
  })

const confirms = (r: ReturnType<typeof settle>): void => assert.equal(r.ok, true, JSON.stringify(r))
const vetoes = (r: ReturnType<typeof settle>): void => {
  assert.equal(r.ok, false, 'a later 2xx that does not serve the read must not confirm')
  assert.ok(
    !r.ok && 'reason' in r.unsat && r.unsat.reason === 'revocation_denied_after_replay',
    JSON.stringify(r),
  )
}

const SIGN_IN_PAGE = `<!doctype html><html><body><form method="post" action="/login">
<input name="email"><input type="password" name="password"></form></body></html>`
const AMBIGUOUS: ReadonlyArray<readonly [string, Reply]> = [
  ['a prose-only error', json(200, { error: 'Please sign in again' })],
  [
    'a sign-in page',
    { status: 200, body: SIGN_IN_PAGE, headers: { 'content-type': 'text/html; charset=utf-8' } },
  ],
  [
    'a body shorter than its Content-Length',
    {
      status: 200,
      body: '{"error":"unauth',
      headers: { 'content-type': 'application/json', 'content-length': '24' },
    },
  ],
]

describe('temporal_revocation: a later 2xx that does not serve the replayed read (@kernel)', () => {
  test('TP twin: no later read, or a later read still served whole', () => {
    confirms(settle())
    confirms(settle(hop('/b', SERVED)))
  })
  for (const [name, reply] of AMBIGUOUS) {
    test(`FP: the same session's later read answers ${name}`, () => {
      vetoes(settle(hop('/b', reply)))
    })
    test(`TP twin: ${name} on another surface, another credential or an anonymous read`, () => {
      confirms(settle(hop('/a', reply)))
      confirms(settle(hop('/b', reply, 'g9')))
      confirms(settle(hop('/b', reply, null)))
    })
  }
})
