/**
 * `c60-50098b58e6` (R3-05 P1 FP): a revoked session's replay served `200` from a stale per-route cache, then the same
 * read on the same session refused `401` later in the same sealed round ledger, is a revocation still propagating, never
 * an unenforced one. The later read is cited by no role arm: only the ledger shows it. Every round settles through the
 * real kernel facade; each rejecting twin sits beside a confirming twin whose later exchange says nothing of G0's
 * replayed read.
 * `c60-dadd767f2b` / `c60-7737772b48`: the later refusal may also be a redirect to a page no auth-sink table names, or a
 * `2xx` stating a refusal beside a served record.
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
const LATER_DENIED = get('/b', 401, DENIED)
const bounce = (location: string, status = 302, who: string | null = G0, path = '/b'): Hop => ({
  ...get(path, status, null, who),
  resHeaders: { location },
})
const beside = (error: string, who: string | null = G0, path = '/b'): Hop =>
  get(path, 200, { error, data: { plan: 'free' } }, who)

describe('temporal_revocation: a later denial of the replayed read (@kernel)', () => {
  test('FP: the replayed read is refused later on the same session', () => {
    vetoes(logout(LATER_DENIED))
  })
  test('TP twin: the later identical read stays served', () => {
    confirms(logout(get('/b', 200, PRIVATE)))
  })
  test('TP: no later exchange at all', () => confirms(logout()))

  test('FP: a served read between the replay and the denial changes nothing', () => {
    vetoes(logout(get('/b', 200, PRIVATE), LATER_DENIED))
  })
  test('FP: a cache-busting header or an extra side cookie is still the same read of G0', () => {
    vetoes(logout({ ...LATER_DENIED, headers: { 'cache-control': 'no-cache' } }))
    vetoes(logout({ ...LATER_DENIED, jar: '; lb=node-2' }))
  })
  test('TP: a later refusal of another surface, another credential or an anonymous read', () => {
    confirms(logout(get('/a', 401, DENIED)))
    confirms(logout(get('/b', 401, DENIED, 'g9')))
    confirms(logout(get('/b', 401, DENIED, null)))
  })
  test('TP: a later server error is no refusal of the session', () => {
    confirms(logout(get('/b', 503, { error: 'busy' })))
  })

  test('FP c60-dadd767f2b: the dead session is bounced to a page no auth-sink table names', () => {
    vetoes(logout(bounce('/')))
    vetoes(logout(bounce('/welcome', 303)))
    vetoes(logout(bounce('https://www.app-a.example.test/', 307)))
    vetoes(logout(get('/b', 200, PRIVATE), bounce('/')))
  })
  test('FP: the dead cookie is cleared by a redirect back to the same page', () => {
    vetoes(logout(bounce('/b')))
  })
  test('TP: a later redirect of another surface, another credential or an anonymous read', () => {
    confirms(logout(bounce('/', 302, G0, '/a')))
    confirms(logout(bounce('/', 302, 'g9')))
    confirms(logout(bounce('/', 302, null)))
  })
  test('TP: a later 304 revalidation still serves the read', () => {
    const revalidated = { ...get('/b', 304, null), headers: { 'if-none-match': '"v1"' } }
    confirms(logout({ ...revalidated, resHeaders: { etag: '"v1"' } }))
  })

  test('FP c60-7737772b48: a later 2xx states the refusal beside a served record', () => {
    vetoes(logout(beside('unauthorized')))
    vetoes(logout(beside('forbidden')))
    vetoes(logout(get('/b', 200, PRIVATE), beside('unauthorized')))
  })
  test('TP: a refusal beside data on another surface, another credential or an anonymous read', () => {
    confirms(logout(beside('unauthorized', G0, '/a')))
    confirms(logout(beside('unauthorized', 'g9')))
    confirms(logout(beside('unauthorized', null)))
  })
  test('TP: a later served record whose error member states no refusal', () => {
    confirms(logout(get('/b', 200, { ...PRIVATE, error: null })))
  })

  test('FP c60-da3d07e7d4: any later 4xx but a 429 refuses the read, whatever its wording', () => {
    for (const status of [
      400, 401, 402, 403, 404, 405, 406, 409, 410, 419, 422, 440, 451, 498, 499,
    ])
      vetoes(logout(get('/b', status, { message: 'no' })))
    vetoes(logout(get('/b', 200, PRIVATE), get('/b', 404, null)))
  })
  test('TP: a later throttle or server error says nothing of the session', () => {
    for (const status of [429, 500, 502, 503, 504])
      confirms(logout(get('/b', status, { message: 'no' })))
  })
  test('TP: a later 4xx of another surface, another credential or an anonymous read', () => {
    for (const status of [400, 404, 410, 422]) {
      confirms(logout(get('/a', status, { message: 'no' })))
      confirms(logout(get('/b', status, { message: 'no' }, 'g9')))
      confirms(logout(get('/b', status, { message: 'no' }, null)))
    }
  })

  test('FP: a later 2xx answers in another media type than the served record, or carries no data', () => {
    for (const type of ['text/plain', 'text/html'])
      vetoes(logout({ ...get('/b', 200, 'Welcome'), resHeaders: { 'content-type': type } }))
    vetoes(logout(get('/b', 200, {})))
    vetoes(logout(get('/b', 204, null)))
  })
  test('TP: a later served record whose values or media type parameters changed', () => {
    const charset = { 'content-type': 'application/json; charset=utf-8' }
    confirms(logout({ ...get('/b', 200, PRIVATE), resHeaders: charset }))
    confirms(logout(get('/b', 200, { ...PRIVATE, displayName: 'Alice Renamed' })))
  })

  test('the code is inconclusive: the round is neither a finding nor a refutation', () => {
    assert.equal(classifyKernelRejectCode(VETO), 'inconclusive')
  })
})
