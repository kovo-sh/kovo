// @kernel @fixes ORACLE-SHAPE-7-STATUS-DIFF-AND-BOOLEAN
/**
 * Oracle Shape #7 (R3-05): generalized status-boolean contrast in `assessInjectionImpact`.
 *  - `server_error`: benign 2xx + tautology 2xx + an identical 5xx contradiction CONFIRMS only with a second round
 *    that re-instantiates both predicates (swapped or equal lengths) and reproduces every arm status.
 *  - `redirect_tautology`: a same-origin 302/303 tautology vs. the benign arm's own non-redirect outcome on the
 *    contradiction CONFIRMS only under the same second-round rule.
 *  - Negative controls (0% FP): bare 500 crash on malformed input, single-round 500, re-cited round, transient
 *    crash, unstable 5xx, length-budget crash, validation/throttle/auth 4xx, login-sink redirect, cross-origin hop.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures over stub handlers only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  assessInjectionImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.example.test'
const viewer: ActorIdentity = {
  handle: 'viewer_a',
  role: 'viewer',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}

type Reply = { status: number; json?: unknown; body?: string; location?: string }
type Handler = (value: string) => Reply

function stepFor(
  id: string,
  arm: 'control' | 'probe',
  value: string,
  handler: Handler,
  carrier: 'query' | 'form',
): ImpactStep {
  const reply = handler(value)
  const responseHeaders: Record<string, string> = {
    'content-type': reply.json === undefined ? 'text/html' : 'application/json',
  }
  if (reply.location) responseHeaders.location = reply.location
  const base: ImpactStep = {
    id,
    arm,
    method: carrier === 'query' ? 'GET' : 'POST',
    route: carrier === 'query' ? '/api/items' : '/login',
    pathAndQuery: carrier === 'query' ? `/api/items?id=${encodeURIComponent(value)}` : '/login',
    status: reply.status,
    actor: viewer,
    origin: ORIGIN,
    responseHeaders,
    ...(reply.json === undefined ? {} : { json: reply.json }),
    ...(reply.body === undefined ? {} : { body: reply.body }),
  }
  if (carrier === 'form') {
    base.requestBody = `user=alice&password=${encodeURIComponent(value)}`
    base.requestHeaders = { 'content-type': 'application/x-www-form-urlencoded' }
  }
  return base
}

interface Round {
  readonly base: string
  readonly t: string
  readonly f: string
}

function assess(
  handler: Handler,
  primary: Round,
  second: Round | null,
  opts: { carrier?: 'query' | 'form'; reuseIds?: boolean } = {},
) {
  const carrier = opts.carrier ?? 'query'
  const param = carrier === 'query' ? 'id' : 'password'
  const benign = stepFor('b1', 'control', primary.base, handler, carrier)
  const tautology = stepFor('t1', 'probe', primary.t, handler, carrier)
  const contradiction = stepFor('f1', 'probe', primary.f, handler, carrier)
  const suffix = opts.reuseIds ? '1' : '2'
  const swappedRound = second
    ? {
        benign: stepFor(`b${suffix}`, 'control', second.base, handler, carrier),
        tautology: stepFor(`t${suffix}`, 'probe', second.t, handler, carrier),
        contradiction: stepFor(`f${suffix}`, 'probe', second.f, handler, carrier),
        param,
      }
    : null
  return assessInjectionImpact({
    impactClass: 'injection',
    steps: [benign, tautology, contradiction],
    injection: {
      family: 'sqli',
      param,
      statusBoolean: { benign, tautology, contradiction, param, swappedRound },
    },
  })
}

/** Tiny predicate evaluator for the vulnerable stubs: `<base> AND a=b` (numeric) or `<base>' OR 'x'='y` (quoted). */
function predicateTruth(value: string): boolean | null {
  const numeric = /^\d+ AND (\d+)=(\d+)$/.exec(value)
  if (numeric) return numeric[1] === numeric[2]
  const quoted = /^[a-z]+' OR '([a-z]+)'='([a-z]+)$/.exec(value)
  if (quoted) return quoted[1] === quoted[2]
  return null
}

const ROW = { id: 42, name: 'Widget' }
// Vulnerable lookup: the predicate reaches the query; a false predicate yields no row and the handler crashes (500).
const crashOnEmptyRow: Handler = value => {
  if (value === '42') return { status: 200, json: ROW }
  const truth = predicateTruth(value)
  if (truth === null) return { status: 500, json: { error: 'Internal Server Error' } }
  return truth
    ? { status: 200, json: ROW }
    : { status: 500, json: { error: 'Internal Server Error' } }
}
// Vulnerable login: a true OR-predicate authenticates (PRG to the dashboard); otherwise the form re-renders (200).
const loginBypass: Handler = value => {
  const truth = predicateTruth(value)
  return truth
    ? { status: 302, location: '/dashboard', body: '' }
    : { status: 200, body: '<form action="/login">Invalid credentials</form>' }
}

const PRIMARY_SWAP: Round = { base: '42', t: '42 AND 1=1', f: '42 AND 1=10' } // true shorter
const SECOND_SWAP: Round = { base: '42', t: '42 AND 10=10', f: '42 AND 1=2' } // true longer
const PRIMARY_EQ: Round = { base: '42', t: '42 AND 3=3', f: '42 AND 3=4' }
const SECOND_EQ: Round = { base: '42', t: '42 AND 5=5', f: '42 AND 5=6' }
const LOGIN_PRIMARY: Round = { base: 'wrongpw', t: "wrongpw' OR 'a'='a", f: "wrongpw' OR 'a'='b" }
const LOGIN_SECOND: Round = { base: 'wrongpw', t: "wrongpw' OR 'b'='b", f: "wrongpw' OR 'b'='c" }

describe('Oracle Shape #7: server_error contrast (200 vs stable 5xx)', () => {
  test('2-round swapped-length 200-vs-500 conditional triangle confirms', () => {
    const res = assess(crashOnEmptyRow, PRIMARY_SWAP, SECOND_SWAP)
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusContrast, 'server_error')
  })

  test('2-round equal-length re-instantiated 200-vs-500 triangle confirms', () => {
    const res = assess(crashOnEmptyRow, PRIMARY_EQ, SECOND_EQ)
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusContrast, 'server_error')
  })

  test('single-round (non-swapped) 200-vs-500 triangle rejects', () => {
    assert.equal(assess(crashOnEmptyRow, PRIMARY_EQ, null).satisfied, false)
    assert.equal(assess(crashOnEmptyRow, PRIMARY_SWAP, null).satisfied, false)
  })

  test('a re-cited second round (same exchanges or same predicate values) rejects', () => {
    assert.equal(
      assess(crashOnEmptyRow, PRIMARY_EQ, PRIMARY_EQ, { reuseIds: true }).satisfied,
      false,
    )
    assert.equal(assess(crashOnEmptyRow, PRIMARY_EQ, PRIMARY_EQ).satisfied, false)
  })

  test('bare 500 crash on malformed input (no predicate pair) rejects', () => {
    const malformed: Round = { base: '42', t: '42', f: "42'" }
    assert.equal(assess(crashOnEmptyRow, malformed, malformed).satisfied, false)
    const quoteOnly: Round = { base: '42', t: '42 AND 1=1', f: "42 AND 1=1'" }
    assert.equal(assess(crashOnEmptyRow, quoteOnly, quoteOnly).satisfied, false)
  })

  test('transient crash that does not reproduce in round 2 rejects', () => {
    let calls = 0
    const flaky: Handler = value => {
      calls += 1
      return calls === 3 ? { status: 500, json: { error: 'boom' } } : { status: 200, json: ROW }
    }
    assert.equal(assess(flaky, PRIMARY_EQ, SECOND_EQ).satisfied, false)
  })

  test('unstable 5xx across rounds (500 then 502) rejects', () => {
    let crashes = 0
    const drifting: Handler = value => {
      const truth = value === '42' ? true : predicateTruth(value)
      if (truth) return { status: 200, json: ROW }
      crashes += 1
      return { status: crashes === 1 ? 500 : 502, json: { error: 'upstream' } }
    }
    assert.equal(assess(drifting, PRIMARY_EQ, SECOND_EQ).satisfied, false)
  })

  test('R3-05 review: positional gateway/load-shed 502/503/504 on every third request rejects', () => {
    for (const status of [502, 503, 504]) {
      let calls = 0
      const loadShed: Handler = () => {
        calls += 1
        return calls % 3 === 0
          ? { status, body: 'Service Unavailable' }
          : { status: 200, json: ROW }
      }
      assert.equal(assess(loadShed, PRIMARY_EQ, SECOND_EQ).satisfied, false, `status ${status}`)
    }
  })

  test('length-budget crash (500 above a length cap) fails swapped-length symmetry', () => {
    const lengthCrash: Handler = value =>
      value.length <= 10 ? { status: 200, json: ROW } : { status: 500, json: { error: 'overflow' } }
    assert.equal(assess(lengthCrash, PRIMARY_SWAP, SECOND_SWAP).satisfied, false)
    assert.equal(assess(lengthCrash, PRIMARY_SWAP, PRIMARY_SWAP).satisfied, false)
  })

  test('validation 400/422, auth 401, and throttle 429 contradictions reject even with a second round', () => {
    for (const status of [400, 401, 422, 429]) {
      const refusing: Handler = value => {
        const truth = value === '42' ? true : predicateTruth(value)
        return truth ? { status: 200, json: ROW } : { status, json: { error: 'refused' } }
      }
      assert.equal(assess(refusing, PRIMARY_SWAP, SECOND_SWAP).satisfied, false, `status ${status}`)
    }
  })

  test('clean twin (parameterized literal lookup) rejects', () => {
    const cleanTwin: Handler = value =>
      value === '42' ? { status: 200, json: ROW } : { status: 500, json: { error: 'no row' } }
    assert.equal(assess(cleanTwin, PRIMARY_SWAP, SECOND_SWAP).satisfied, false)
    assert.equal(assess(cleanTwin, PRIMARY_EQ, SECOND_EQ).satisfied, false)
  })

  test('R3-05 review3: diverging tautology 2xx (200 vs 204) rejects (0 FP)', () => {
    const divergingTautology: Handler = value => {
      if (value === '42') return { status: 200, json: ROW }
      return predicateTruth(value)
        ? { status: 204, body: '' }
        : { status: 500, json: { error: 'boom' } }
    }
    assert.equal(assess(divergingTautology, PRIMARY_EQ, SECOND_EQ).satisfied, false)
  })

  test('R3-05 review4: cross-round method, exact pathname, or skeleton mismatch rejects (0 FP)', () => {
    const mk = (
      id: string,
      arm: 'control' | 'probe',
      value: string,
      method: string,
      path: string,
    ): ImpactStep => ({
      ...stepFor(id, arm, value, crashOnEmptyRow, 'query'),
      method,
      route: path,
      pathAndQuery: `${path}?id=${encodeURIComponent(value)}`,
    })
    const r1 = {
      benign: mk('b1', 'control', PRIMARY_EQ.base, 'GET', '/api/items/1001'),
      tautology: mk('t1', 'probe', PRIMARY_EQ.t, 'GET', '/api/items/1001'),
      contradiction: mk('f1', 'probe', PRIMARY_EQ.f, 'GET', '/api/items/1001'),
    }
    for (const [label, method, path, t2, f2] of [
      ['method mismatch', 'POST', '/api/items/1001', SECOND_EQ.t, SECOND_EQ.f],
      ['concrete path mismatch', 'GET', '/api/items/2002', SECOND_EQ.t, SECOND_EQ.f],
      ['skeleton mismatch', 'GET', '/api/items/1001', "42' OR 'a'='a", "42' OR 'a'='b"],
    ] as const) {
      const h2: Handler = value =>
        value === '42' || value === t2
          ? { status: 200, json: ROW }
          : { status: 500, json: { error: 'boom' } }
      const s2 = (id: string, arm: 'control' | 'probe', value: string): ImpactStep => ({
        ...stepFor(id, arm, value, h2, 'query'),
        method,
        route: path,
        pathAndQuery: `${path}?id=${encodeURIComponent(value)}`,
      })
      const res = assessInjectionImpact({
        impactClass: 'injection',
        steps: [r1.benign, r1.tautology, r1.contradiction],
        injection: {
          family: 'sqli',
          param: 'id',
          statusBoolean: {
            ...r1,
            param: 'id',
            swappedRound: {
              benign: s2('b2', 'control', '42'),
              tautology: s2('t2', 'probe', t2),
              contradiction: s2('f2', 'probe', f2),
              param: 'id',
            },
          },
        },
      })
      assert.equal(res.satisfied, false, label)
    }
  })

  test('legacy single-round 403/404 lookup_denial shape still confirms', () => {
    const notFoundOnFalse: Handler = value => {
      const truth = value === '42' ? true : predicateTruth(value)
      return truth ? { status: 200, json: ROW } : { status: 404, json: { error: 'not found' } }
    }
    const res = assess(notFoundOnFalse, PRIMARY_EQ, null)
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusContrast, 'lookup_denial')
  })
})

describe('Oracle Shape #7: redirect_tautology contrast (302/303 vs benign form)', () => {
  test('2-round 302-vs-200 login-form redirect contrast confirms', () => {
    const res = assess(loginBypass, LOGIN_PRIMARY, LOGIN_SECOND, { carrier: 'form' })
    assert.equal(res.satisfied, true, res.reason)
    assert.equal(res.evidence?.statusContrast, 'redirect_tautology')
  })

  test('single-round redirect contrast rejects', () => {
    assert.equal(assess(loginBypass, LOGIN_PRIMARY, null, { carrier: 'form' }).satisfied, false)
  })

  test('re-cited redirect round rejects', () => {
    const res = assess(loginBypass, LOGIN_PRIMARY, LOGIN_PRIMARY, { carrier: 'form' })
    assert.equal(res.satisfied, false)
  })

  test('login-sink, cross-origin, and 301 redirects never count as a tautology redirect', () => {
    for (const reply of [
      { status: 302, location: '/login?error=1' },
      { status: 302, location: 'https://evil.example.test/home' },
      { status: 301, location: '/dashboard' },
    ]) {
      const sink: Handler = value =>
        predicateTruth(value)
          ? { ...reply, body: '' }
          : { status: 200, body: '<form action="/login">Invalid credentials</form>' }
      const res = assess(sink, LOGIN_PRIMARY, LOGIN_SECOND, { carrier: 'form' })
      assert.equal(res.satisfied, false, `${reply.status} ${reply.location}`)
    }
  })

  test('contradiction that diverges from the benign outcome (or also redirects) rejects', () => {
    const contradictionErrors: Handler = value => {
      const truth = predicateTruth(value)
      if (truth) return { status: 302, location: '/dashboard', body: '' }
      return truth === false
        ? { status: 500, body: 'error' }
        : { status: 200, body: '<form></form>' }
    }
    const res = assess(contradictionErrors, LOGIN_PRIMARY, LOGIN_SECOND, { carrier: 'form' })
    assert.equal(res.satisfied, false)
    const alwaysRedirect: Handler = () => ({ status: 302, location: '/dashboard', body: '' })
    const all = assess(alwaysRedirect, LOGIN_PRIMARY, LOGIN_SECOND, { carrier: 'form' })
    assert.equal(all.satisfied, false)
  })

  test('clean-twin login (literal password compare) rejects', () => {
    const cleanLogin: Handler = value =>
      value === 'correct-horse'
        ? { status: 302, location: '/dashboard', body: '' }
        : { status: 200, body: '<form action="/login">Invalid credentials</form>' }
    assert.equal(
      assess(cleanLogin, LOGIN_PRIMARY, LOGIN_SECOND, { carrier: 'form' }).satisfied,
      false,
    )
  })
})
