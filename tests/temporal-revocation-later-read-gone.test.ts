/**
 * A replayed read served after a logout is a stale copy when the same request, on the same session, is refused later. An
 * app may word that refusal as a 404 (it hides that the page exists), a 410, or a 400 `invalid_token`: whatever the
 * status, the session no longer gets the read. Each round settles through the real kernel facade.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type TemporalRevocationCausalRequest } from '../src/server/kernel/index.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'

const ORIGIN = 'https://app-a.example.test'
const VETO = 'revocation_denied_after_replay'
const kernel = createKernel()
const custodyOf = brokerWireCustody('run-temporal-revocation-later-denied')

interface Hop {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly res: unknown
  readonly send?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly resHeaders?: Readonly<Record<string, string>>
  /** Extra cookies beside the session. */
  readonly jar?: string
}
const G0 = 'g0'
const PRIVATE = { email: 'alice.private@fixture-a.test', displayName: 'Alice Fixture Private' }
const DENIED = { error: 'unauthorized' }
const get = (path: string, status: number, res: unknown, who: string | null = G0): Hop => ({
  who,
  method: 'GET',
  path,
  status,
  res,
})
const post = (
  path: string,
  status: number,
  res: unknown,
  who: string,
  send: unknown = {},
): Hop => ({
  ...get(path, status, res, who),
  method: 'POST',
  send,
})

const jsonHeaders = (res: unknown): Record<string, string> =>
  res === null ? {} : { 'content-type': 'application/json' }

/** The round's sealed ledger: hop `i` is `ex-<i + 1>`, in host order. */
const ledgerOf = (hops: readonly Hop[]): RawFactExchangeInput[] =>
  hops.map((h, i) => {
    const requestHeaders: Record<string, string> = {
      accept: 'application/json',
      ...(h.who === null ? {} : { cookie: `sid=session-${h.who}${h.jar ?? ''}` }),
      ...(h.send === undefined ? {} : { 'content-type': 'application/json' }),
      ...h.headers,
    }
    return {
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: h.method,
      pathAndQuery: h.path,
      requestHeaders,
      ...(h.send === undefined ? {} : { requestBody: JSON.stringify(h.send) }),
      status: h.status,
      responseHeaders: { ...jsonHeaders(h.res), ...h.resHeaders },
      responseBody: h.res === null ? '' : JSON.stringify(h.res),
      wireAuthCustody: {
        kind: 'projected',
        custody: custodyOf({
          persona: h.who,
          headers: requestHeaders,
          url: new URL(h.path, ORIGIN),
          setCookie: [],
        }),
      },
    }
  })

type Settle = (...later: readonly Hop[]) => ReturnType<typeof kernel.evaluateCausalProof>

/** The backlog scenario: a self-service logout, `/a` refused after it, `/b` replayed. */
const logout: Settle = (...later) => {
  const ledger = ledgerOf([
    get('/b', 200, PRIVATE),
    get('/a', 200, { theme: 'dark' }),
    post('/logout', 204, null, G0),
    get('/a', 401, DENIED),
    get('/b', 401, DENIED, null),
    get('/b', 200, PRIVATE),
    ...later,
  ])
  const request: TemporalRevocationCausalRequest = {
    family: 'temporal_revocation',
    ledger,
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
  }
  return kernel.evaluateCausalProof(request)
}

const confirms = (r: ReturnType<Settle>): void => assert.equal(r.ok, true, JSON.stringify(r))
const vetoes = (r: ReturnType<Settle>): void => {
  assert.equal(r.ok, false, 'a revocation seen propagating after the replay never confirms')
  assert.ok(!r.ok && 'reason' in r.unsat && r.unsat.reason === VETO, JSON.stringify(r))
}

const REFUSALS: readonly (readonly [string, Hop])[] = [
  ['control: 401', get('/b', 401, DENIED)],
  ['404', get('/b', 404, { error: 'not_found' })],
  ['410', get('/b', 410, { error: 'gone' })],
  ['400 invalid_token', get('/b', 400, { error: 'invalid_token' })],
]
describe('temporal_revocation: the replayed read is no longer served later (@kernel)', () => {
  for (const [name, later] of REFUSALS)
    test(`FP: later ${name} on the same session`, () => vetoes(logout(later)))

  test('TP: a later answer that says nothing of the session still confirms', () => {
    confirms(logout())
    confirms(logout(get('/b', 200, PRIVATE)))
    confirms(logout(get('/b', 429, { error: 'slow down' })))
    confirms(logout(get('/b', 503, { error: 'busy' })))
    confirms(logout({ ...get('/b', 304, null), headers: { 'if-none-match': '"v1"' } }))
  })
  test('TP: a later 404 of another surface, another credential or an anonymous read', () => {
    confirms(logout(get('/a', 404, { error: 'not_found' })))
    confirms(logout(get('/b', 404, { error: 'not_found' }, 'g9')))
    confirms(logout(get('/b', 404, { error: 'not_found' }, null)))
  })
})
