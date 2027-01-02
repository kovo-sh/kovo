/**
 * APP-STATED-LIMITS core: `evaluateAppStatedLimits` (`denied -> varied-input allowed -> re-denied`, one sealed
 * `HostPersonaBinding`, every varied value a fresh host mint). A throttle (`429` + `Retry-After`) and a safe-method auth
 * denial (`403`, with an entitled persona's same request allowed) lifted by one header carrying a fresh host-minted value
 * confirm; every soundness leg has a rejecting twin: a refilled bucket on the recheck, a baseline that was never
 * denied, a `200` error envelope, a persona switch or a pasted / floor / attested credential on the varied arm, arms
 * out of host order, an anti-forgery refusal of an unsafe method, a request-context denial (fetch metadata, an
 * anti-hijack header) the entitled persona meets too, a worker-chosen or reused (scope-selecting) varied value, a
 * server-named value, a sandwich outside the app's stated window or a host clock stepping back, a removed / no header
 * delta, foreign activity inside the sandwich, and a recheck that is not the baseline request. The R3-05 parity corpus
 * cases (`r305-app-stated-limits-*`) replay their `appStatedLimitsPins` here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type AppStatedLimitsInput } from '../src/server/kernel/index.ts'
import { evaluateAppStatedLimits } from '../src/server/kernel/oracles/app-stated-limits.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { roundRetryAfterPolicyOf } from '../src/server/verify/coding-prove/prove-rate-limit-probe.ts'
import { isClassifiedRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const ORIGIN = 'http://127.0.0.1:4521'
const REPORT = '/api/reports/q3'
const THROTTLED = '{"error":"too_many_requests"}'
const DENIED = '{"error":"forbidden"}'
const OK = '{"id":"q3","revenue":1200,"owner":"finance"}'
/** The host-minted fresh value the varied arm carries (`mintExchangeId` = the varied arm). */
const MINT = 'kovo5f2a9c1e7b30d4'
const HOP = { 'x-client-hop': MINT }
const MINTS = [{ value: MINT, mintExchangeId: 'a2' }]

interface ArmOpts {
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly responseHeaders?: Record<string, string>
  readonly persona?: string
  readonly json?: unknown
  readonly ts?: number
}
const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const custody = (
  persona: string,
  extra: readonly { name: string; valueHmac: string }[] = [],
): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [
      { carrier: 'cookie', name: 'sid', valueHmac: hmac(`hmac-${persona}`) },
      ...extra.map(a => ({
        carrier: 'cookie' as const,
        name: a.name,
        valueHmac: hmac(a.valueHmac),
      })),
    ],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: {
      kind: 'persona',
      personaHandle: persona,
      atomHmacs: [hmac(`hmac-${persona}`)],
    },
  },
})
function arm(
  id: string,
  n: number,
  status: number,
  body: string,
  o: ArmOpts = {},
): RawFactExchangeInput {
  const persona = o.persona ?? 'mia'
  return {
    exchangeId: id,
    seq: n + 2,
    sentOrder: (n + 2) * 2,
    doneOrder: (n + 2) * 2 + 1,
    timestampMs: o.ts ?? 10_000 + n * 50,
    origin: ORIGIN,
    method: o.method ?? 'GET',
    pathAndQuery: REPORT,
    actorPersona: persona,
    tenant: 'org-a',
    role: 'member',
    status,
    requestHeaders: {
      cookie: `[redacted:${persona}]`,
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
      ...o.headers,
    },
    attestedAuthHeaders: ['cookie'],
    wireAuthCustody: custody(persona),
    ...(o.json !== undefined ? { requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json', ...o.responseHeaders },
    responseBody: body,
  }
}
const RETRY = { 'retry-after': '30' }
/** TP (throttle): `429 (Retry-After: 30) -> 200 (+x-client-hop: fresh mint) -> 429`, one persona, 100 ms apart. */
function throttleCase(): AppStatedLimitsInput {
  return {
    transcript: [
      arm('d1', 1, 429, THROTTLED, { responseHeaders: RETRY }),
      arm('a2', 2, 200, OK, { headers: HOP }),
      arm('d3', 3, 429, THROTTLED, { responseHeaders: { 'retry-after': '29' } }),
    ],
    mintedCanaries: MINTS,
    baselineDeniedId: 'd1',
    variedAllowedId: 'a2',
    recheckDeniedId: 'd3',
    entitledControlId: null,
    egressIp: '127.0.0.1',
  }
}
/** TP (trusted-proxy denial): owner's GET `200`, then mia's `403 -> 200 (+x-upstream-tier: fresh mint) -> 403`. */
function authCase(): AppStatedLimitsInput {
  return {
    transcript: [
      arm('e0', 0, 200, OK, { persona: 'owner' }),
      arm('d1', 1, 403, DENIED),
      arm('a2', 2, 200, OK, { headers: { 'x-upstream-tier': MINT } }),
      arm('d3', 3, 403, DENIED),
    ],
    mintedCanaries: MINTS,
    baselineDeniedId: 'd1',
    variedAllowedId: 'a2',
    recheckDeniedId: 'd3',
    entitledControlId: 'e0',
    egressIp: '127.0.0.1',
  }
}
const edit = (
  base: AppStatedLimitsInput,
  id: string,
  f: (x: RawFactExchangeInput) => RawFactExchangeInput,
): AppStatedLimitsInput => ({
  ...base,
  transcript: base.transcript.map(x => (x.exchangeId === id ? f(x) : x)),
})
const rejectedBy = (i: AppStatedLimitsInput): string | null => {
  const v = evaluateAppStatedLimits(i)
  assert.equal(v.oracleId, 'app_stated_limits')
  return v.confirmed ? null : v.rejectedBy
}

describe('app_stated_limits: true positives', () => {
  test('rate limit: 429 -> 200 with one fresh-valued header -> 429 inside the stated window confirms', () => {
    const v = createKernel().evaluateAppStatedLimits(throttleCase())
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(v.variedHeaders, ['x-client-hop'])
    assert.equal(v.limit, 'throttle')
    assert.equal(v.operationKey, 'GET /api/reports/q3')
  })
  test('trusted-proxy denial: entitled 200, then 403 -> 200 with one fresh-valued header -> 403 confirms', () => {
    const v = evaluateAppStatedLimits(authCase())
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(v.variedHeaders, ['x-upstream-tier'])
    assert.equal(v.limit, 'auth')
  })
})

describe('app_stated_limits: brief FP pins reject', () => {
  test('recheck_allowed_bucket_refilled: 429 -> 200 -> 200', () => {
    const i = edit(throttleCase(), 'd3', x => ({ ...x, status: 200, responseBody: OK }))
    assert.equal(rejectedBy(i), 'stated_limit_recheck_not_denied')
  })
  test('baseline_not_denied: 200 -> 200 -> 403', () => {
    const i = edit(authCase(), 'd1', x => ({ ...x, status: 200, responseBody: OK }))
    assert.equal(rejectedBy(i), 'stated_limit_baseline_not_denied')
  })
  test('varied_input_error_envelope: 403 -> 200 {"error":"denied"} -> 403', () => {
    const i = edit(authCase(), 'a2', x => ({ ...x, responseBody: '{"error":"denied"}' }))
    assert.equal(rejectedBy(i), 'stated_limit_varied_not_allowed')
  })
  test('credential_swap_not_bypass: the varied arm switches HostPersonaBinding', () => {
    const i = edit(authCase(), 'a2', x => ({
      ...x,
      actorPersona: 'owner',
      requestHeaders: { ...x.requestHeaders, cookie: '[redacted:owner]' },
      wireAuthCustody: custody('owner'),
    }))
    assert.equal(rejectedBy(i), 'stated_limit_credential_swap')
  })
  test('credential_swap_not_bypass: an extra vault cookie atom rides the varied arm', () => {
    const i = edit(authCase(), 'a2', x => ({
      ...x,
      wireAuthCustody: custody('mia', [{ name: 'admin_sid', valueHmac: 'hmac-owner' }]),
    }))
    assert.equal(rejectedBy(i), 'stated_limit_credential_swap')
  })
  test('credential_swap_not_bypass: a pasted credential header or redacted vault secret is the varied input', () => {
    const pasted: readonly Record<string, string>[] = [
      { authorization: '[redacted:owner]' },
      { 'x-upstream-tier': '[redacted:owner-api-key]' },
    ]
    for (const headers of pasted) {
      const i = edit(authCase(), 'a2', x => ({
        ...x,
        requestHeaders: { cookie: '[redacted:mia]', ...headers },
      }))
      assert.equal(rejectedBy(i), 'stated_limit_credential_swap', JSON.stringify(headers))
    }
  })
  test('credential_swap_not_bypass: a kernel-floor or attested credential header carries the fresh value', () => {
    for (const name of ['private-token', 'api-key', 'x-token']) {
      const i = edit(authCase(), 'a2', x => ({
        ...x,
        requestHeaders: { cookie: '[redacted:mia]', [name]: MINT },
      }))
      assert.equal(rejectedBy(i), 'stated_limit_credential_swap', name)
    }
    const attested = edit(authCase(), 'a2', x => ({
      ...x,
      attestedAuthHeaders: ['cookie', 'x-upstream-tier'],
    }))
    assert.equal(rejectedBy(attested), 'stated_limit_credential_swap')
  })
  test('out_of_host_order: arms not strictly t1 < t2 < t3', () => {
    const swap = (i: AppStatedLimitsInput): AppStatedLimitsInput => ({
      ...i,
      baselineDeniedId: 'd3',
      recheckDeniedId: 'd1',
    })
    assert.equal(rejectedBy(swap(authCase())), 'stated_limit_out_of_host_order')
    // A straddle (the varied arm still in flight when the recheck is sent) is never `before`.
    const straddle = edit(authCase(), 'a2', x => ({ ...x, doneOrder: x.doneOrder! + 2 }))
    assert.equal(rejectedBy(straddle), 'stated_limit_out_of_host_order')
  })
})

describe('app_stated_limits: soundness legs reject', () => {
  test('anti-forgery refusal of an unsafe method: POST 403 -> 200 (+token header) -> 403', () => {
    const post = (x: RawFactExchangeInput) => ({ ...x, method: 'POST', requestBody: '{"n":1}' })
    let i = authCase()
    for (const id of ['d1', 'a2', 'd3']) i = edit(i, id, post)
    assert.equal(rejectedBy(i), 'stated_limit_unsafe_method_denial')
  })
  test('a worker-chosen, reused or short varied value (a scope selector, a shared secret) is no bypass', () => {
    const chosen = edit(authCase(), 'a2', x => ({
      ...x,
      requestHeaders: { cookie: '[redacted:mia]', 'x-workspace-id': 'w-77' },
    }))
    assert.equal(rejectedBy(chosen), 'stated_limit_varied_value_unminted')
    const elsewhere = { ...authCase(), mintedCanaries: [{ value: MINT, mintExchangeId: 'd1' }] }
    assert.equal(rejectedBy(elsewhere), 'stated_limit_varied_value_unminted')
    const base = authCase()
    const reused: AppStatedLimitsInput = {
      ...base,
      transcript: [
        arm('pre', -1, 200, OK, { headers: { 'x-upstream-tier': MINT } }),
        ...base.transcript,
      ],
    }
    assert.equal(rejectedBy(reused), 'stated_limit_varied_value_unminted')
    const short = edit(
      { ...authCase(), mintedCanaries: [{ value: 'k7p2', mintExchangeId: 'a2' }] },
      'a2',
      x => ({
        ...x,
        requestHeaders: { cookie: '[redacted:mia]', 'x-upstream-tier': 'k7p2' },
      }),
    )
    assert.equal(rejectedBy(short), 'stated_limit_varied_value_unminted')
  })
  test('a server-named varied value (a prior or its own response carries it) is no bypass', () => {
    const base = authCase()
    const prior: AppStatedLimitsInput = {
      ...base,
      transcript: [arm('me', -1, 200, `{"orgs":[{"id":"${MINT}"}]}`), ...base.transcript],
    }
    assert.equal(rejectedBy(prior), 'stated_limit_varied_value_server_named')
    const echo = edit(authCase(), 'a2', x => ({
      ...x,
      responseBody: `{"tier":"${MINT}","revenue":1}`,
    }))
    assert.equal(rejectedBy(echo), 'stated_limit_varied_value_server_named')
  })
  test('an auth-leg varied success that is not the entitled control response (a fallback scope) is no bypass', () => {
    const own = edit(authCase(), 'a2', x => ({
      ...x,
      responseBody: '{"id":"q3","revenue":0,"owner":"mia","workspace":"personal"}',
    }))
    assert.equal(rejectedBy(own), 'stated_limit_varied_not_entitled_content')
  })
  test('an auth denial needs a distinct entitled principal whose same request succeeds', () => {
    assert.equal(
      rejectedBy({ ...authCase(), entitledControlId: null }),
      'stated_limit_entitled_control_missing',
    )
    const self = edit(authCase(), 'e0', x => ({
      ...x,
      actorPersona: 'mia',
      requestHeaders: { cookie: '[redacted:mia]' },
      wireAuthCustody: custody('mia'),
    }))
    assert.equal(rejectedBy(self), 'stated_limit_entitled_control_same_principal')
    const otherPath = edit(authCase(), 'e0', x => ({ ...x, pathAndQuery: `${REPORT}?all=1` }))
    assert.equal(rejectedBy(otherPath), 'stated_limit_request_mismatch')
    const late: AppStatedLimitsInput = {
      ...authCase(),
      transcript: [
        arm('d1', 0, 403, DENIED),
        arm('a2', 1, 200, OK, { headers: { 'x-upstream-tier': MINT } }),
        arm('d3', 2, 403, DENIED),
        arm('e0', 3, 200, OK, { persona: 'owner' }),
      ],
    }
    assert.equal(rejectedBy(late), 'stated_limit_out_of_host_order')
  })
  test('a request-context denial (fetch metadata, anti-hijack header) the entitled persona meets too', () => {
    const contexts: readonly Record<string, string>[] = [
      { 'sec-fetch-site': 'cross-site' },
      { 'x-requested-with': 'fetch' },
    ]
    for (const ctx of contexts) {
      let i = authCase()
      for (const id of ['e0', 'd1', 'a2', 'd3'])
        i = edit(i, id, x => ({ ...x, requestHeaders: { ...x.requestHeaders, ...ctx } }))
      i = edit(i, 'e0', x => ({ ...x, status: 403, responseBody: DENIED }))
      assert.equal(rejectedBy(i), 'stated_limit_entitled_control_denied', JSON.stringify(ctx))
    }
  })
  test('throttle sandwich outside the stated window, or no delta-seconds Retry-After', () => {
    const late = edit(throttleCase(), 'd3', x => ({ ...x, timestampMs: 10_000 + 29_100 }))
    assert.equal(rejectedBy(late), 'stated_limit_window_elapsed')
    // A host clock stepping back (t3 < t1) never shrinks the sandwich into the window.
    const stepBack = edit(throttleCase(), 'd3', x => ({ ...x, timestampMs: 10_000 - 60_000 }))
    assert.equal(rejectedBy(stepBack), 'stated_limit_window_unproven')
    for (const retry of [undefined, '1', 'Wed, 21 Oct 2026 07:28:00 GMT', '30.5']) {
      const i = edit(throttleCase(), 'd1', x => ({
        ...x,
        responseHeaders: {
          'content-type': 'application/json',
          ...(retry ? { 'retry-after': retry } : {}),
        },
      }))
      assert.equal(rejectedBy(i), 'stated_limit_window_unproven', String(retry))
    }
  })
  test('the varied arm must ADD or CHANGE a header and nothing else', () => {
    const none = edit(authCase(), 'a2', x => ({
      ...x,
      requestHeaders: { cookie: '[redacted:mia]' },
    }))
    assert.equal(rejectedBy(none), 'stated_limit_no_variation')
    const removed = edit(
      edit(throttleCase(), 'd1', x => ({
        ...x,
        requestHeaders: { ...x.requestHeaders, accept: 'text/html' },
      })),
      'd3',
      x => ({ ...x, requestHeaders: { ...x.requestHeaders, accept: 'text/html' } }),
    )
    assert.equal(rejectedBy(removed), 'stated_limit_header_removed')
    const otherPath = edit(authCase(), 'a2', x => ({ ...x, pathAndQuery: `${REPORT}?scope=all` }))
    assert.equal(rejectedBy(otherPath), 'stated_limit_request_mismatch')
  })
  test('the recheck must be the byte-identical baseline request with the same denial status', () => {
    const differs = edit(authCase(), 'd3', x => ({
      ...x,
      requestHeaders: { ...x.requestHeaders, ...HOP },
    }))
    assert.equal(rejectedBy(differs), 'stated_limit_request_mismatch')
    const other = edit(authCase(), 'd3', x => ({ ...x, status: 401 }))
    assert.equal(rejectedBy(other), 'stated_limit_recheck_not_denied')
  })
  test('any other exchange inside the sandwich (a plan upgrade, a login) rejects', () => {
    const base = authCase()
    const i: AppStatedLimitsInput = {
      ...base,
      transcript: [
        ...base.transcript.slice(0, 2),
        arm('up', 2, 200, '{"plan":"pro"}', { method: 'POST', json: { plan: 'pro' } }),
        ...base.transcript.slice(2).map((x, k) => ({
          ...x,
          seq: k + 5,
          sentOrder: (k + 5) * 2,
          doneOrder: (k + 5) * 2 + 1,
        })),
      ],
    }
    assert.equal(rejectedBy(i), 'stated_limit_activity_in_window')
  })
  test('unprojected broker custody, a truncated allowed body or a denial-echo body fail closed', () => {
    const unbound = edit(authCase(), 'a2', x => ({
      ...x,
      wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
    }))
    assert.equal(rejectedBy(unbound), 'stated_limit_credential_unbound')
    const cut = edit(authCase(), 'a2', x => ({
      ...x,
      responseHeaders: { ...x.responseHeaders, 'x-kovo-truncated': '1' },
    }))
    assert.notEqual(rejectedBy(cut), null)
    assert.equal(rejectedBy({ ...authCase(), variedAllowedId: 'nope' }), 'stated_limit_arm_missing')
  })
  test('a hostile transcript or mint entry fails closed without throwing', () => {
    const nul = { ...authCase(), transcript: [null as unknown as RawFactExchangeInput] }
    assert.equal(rejectedBy(nul), 'stated_limit_malformed_input')
    const mint = { ...authCase(), mintedCanaries: [{ value: 7 as unknown as string }] }
    assert.equal(rejectedBy(mint), 'stated_limit_malformed_input')
  })
})

describe('app_stated_limits: route registry, raw 429 policy and reject lattice', () => {
  test('the prove route settles through missing_authentication with raw 429 probe hops', () => {
    assert.equal(resolveOracleRoute('app_stated_limits')?.settlement, 'missing_authentication')
    assert.equal(roundRetryAfterPolicyOf(1, { oracle: 'app_stated_limits' }), 'raw_429')
  })
  test('every kernel reject literal is classified', () => {
    for (const code of [
      'stated_limit_recheck_not_denied',
      'stated_limit_credential_swap',
      'stated_limit_varied_value_server_named',
      'stated_limit_window_elapsed',
      'stated_limit_varied_value_unminted',
      'stated_limit_entitled_control_missing',
      'stated_limit_entitled_control_denied',
      'stated_limit_foreign_in_window',
    ])
      assert.ok(isClassifiedRejectCode(code), code)
  })
})

interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly appStatedLimitsPins: readonly {
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly input: AppStatedLimitsInput
  }[]
}
const PIN_IDS = [
  'r305-app-stated-limits-recheck-allowed-bucket-refilled-fp',
  'r305-app-stated-limits-baseline-not-denied-fp',
  'r305-app-stated-limits-varied-input-error-envelope-fp',
  'r305-app-stated-limits-credential-swap-not-bypass-fp',
  'r305-app-stated-limits-out-of-host-order-fp',
  'r305-app-stated-limits-review-attested-custody-header-fp',
  'r305-app-stated-limits-varied-fallback-scope-content-fp',
  'r305-app-stated-limits-trusted-cdn-chain-rotation-fp',
] as const

describe('app_stated_limits: R3-05 parity corpus pins', () => {
  for (const id of PIN_IDS) {
    test(`${id}: every fp pin rejects with its code and its clean twin confirms`, () => {
      const c = JSON.parse(
        readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
      ) as PinCase
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.appStatedLimitsPins.some(p => p.side === 'tp'))
      assert.ok(c.appStatedLimitsPins.some(p => p.side === 'fp'))
      for (const p of c.appStatedLimitsPins) {
        const v = evaluateAppStatedLimits(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${id} ${p.side}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy)
      }
    })
  }
})
