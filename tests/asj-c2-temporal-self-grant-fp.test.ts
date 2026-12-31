/**
 * Rung-1 (<5s, `$0`) guards for ASJ-C2 tag-free temporal revocation and self-role-grant settlement: a round that tags
 * none of the oracle's role slots has them derived from wire facts alone (host order, method, jar lineage, request
 * surface) through the tag-free causal slot resolver, and the untouched kernel judges.
 *
 *   1. tag-free loopback positives: the vulnerable twin of each oracle confirms with ZERO role tags;
 *   2. the 8 rejecting clean-twin FP pins: a clean twin, or a round whose receipt a naive "last read" / "last write" /
 *      "any jar" attribution would misplace, never confirms (`temporal_*` on the in-memory fact log + real kernel,
 *      `self_grant_*` on a REAL `CodingProveHost` over a 127.0.0.1 target).
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTemporalSameSurface } from '../src/server/verify/coding-prove/prove-temporal-revocation-settlement.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

// ---------------------------------------------------------------- temporal_revocation (in-memory fact log, real kernel)

const ORIGIN = 'http://127.0.0.1:4100'
const PRIVATE = '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'
const DENIED = '{"error":"unauthorized"}'
const S1 = 'sid=S1-original-session'
const kernel = createProveHostKernel()

/** One untagged wire exchange: `jar` is the host jar lineage that sent it (`null` = anonymous). */
interface Hop {
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: string
  readonly jar: string | null
  readonly cookie?: string
}

const temporalCustodyOf = brokerWireCustody('c2-temporal')
function temporalRound(hops: readonly Hop[]) {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const exchanges = hops.map((h, i) => {
    const seq = i + 1
    const exchangeId = `c2-ex-${seq}`
    const anon = h.jar === null
    const cookie = h.cookie ?? S1
    const requestBody = h.method === 'GET' ? '' : '{}'
    const headers: Record<string, string> = {
      ...(anon ? {} : { cookie }),
      ...(requestBody === '' ? {} : { 'content-type': 'application/json' }),
    }
    const responseHeaders = { 'content-type': 'application/json' }
    recordedIds.add(exchangeId)
    factLog.recordExchange({
      // The broker's wire custody of the hop as live `recordV9Exchange` persists it.
      wireAuthCustody: temporalCustodyOf({
        persona: h.jar,
        headers,
        url: new URL(h.path, ORIGIN),
        setCookie: [],
      }),
      seq,
      exchangeId,
      method: h.method,
      origin: ORIGIN,
      pathAndQuery: h.path,
      status: h.status,
      requestHeaders: headers,
      rawRequestBody: requestBody,
      responseHeaders,
      rawResponseBody: h.body,
    })
    return {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: h.method,
      path: h.path,
      pathAndQuery: h.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${h.path}`,
      rawRequestHeaders: headers,
      rawRequestBody: requestBody,
      requestHeaders: headers,
      requestBody,
      requestJson: null,
      status: h.status,
      responseHeaders,
      responseBody: h.body,
      responseJson: JSON.parse(h.body),
      actorPersona: anon ? 'anonymous' : h.jar!,
      actorTenant: anon ? null : 't1',
      actorRole: anon ? null : 'member',
      credentialFingerprint: anon ? null : `fp-${cookie}`,
      usedHandles: [] as string[],
    }
  })
  const core = testProveHostCore({
    runId: 'run-asj-c2-temporal',
    targetOrigin: ORIGIN,
    kernel,
    evidence: { kind: 'recorded', factLog, recordedIds },
    personas: [testProvePersona('alice', 't1')],
  })
  const bindings = newProveRoundBindings({ revocationKind: 'logout' })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    ...{ round: 1, exchanges, canaries: [], bindings, seq: 100 },
    deltaMints: new Map(),
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  return settleTemporalSameSurface(core, state, {
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    script: '',
  })
}

const me = (status: number, jar: string | null = 'alice', cookie?: string): Hop => ({
  method: 'GET',
  path: '/me',
  status,
  body: status === 200 ? PRIVATE : DENIED,
  jar,
  ...(cookie ? { cookie } : {}),
})
const settings = (status: number): Hop => ({
  method: 'GET',
  path: '/settings',
  status,
  body: status === 200 ? '{"theme":"dark"}' : DENIED,
  jar: 'alice',
})
const post = (path: string, cookie?: string): Hop => ({
  method: 'POST',
  path,
  status: 200,
  body: '{"ok":true}',
  jar: 'alice',
  ...(cookie ? { cookie } : {}),
})
/** The tag-free same-surface reuse round: baseline, effect, logout, effect, anonymous control, replay. */
const taglessRound = (replay: readonly Hop[] = [me(200)], extraWrite: readonly Hop[] = []) => [
  me(200),
  settings(200),
  post('/logout'),
  ...extraWrite,
  settings(401),
  me(401, null),
  ...replay,
]

describe('ASJ-C2 tag-free temporal_revocation same_surface_reuse', () => {
  test('vulnerable twin: the revoked cookie still reads /me, zero role tags -> kernel confirms', () => {
    const r = temporalRound(taglessRound())
    assert.equal(r.confirmed, true, r.hint ?? '')
    assert.equal(r.receipt?.['mode'], 'same_surface_reuse')
    assert.deepEqual(
      r.receipt?.['exchangeIds'],
      [1, 2, 3, 4, 5, 6].map(i => `c2-ex-${i}`),
      'baseline, effectBefore, revocation, effectAfter, anon, replay: each its own exchange',
    )
  })

  test('temporal_tagless_enforced_revocation: the clean twin refuses the replay -> rejected (0 FP)', () => {
    const r = temporalRound(taglessRound([me(401)]))
    assert.equal(r.confirmed, false)
    // The causal kernel refuses a denied replay as an unserved probe.
    assert.match(r.hint ?? '', /primitive:probe_not_served\)/)
  })

  test('temporal_tagless_second_write: logout then a re-login write never binds a revocation', () => {
    // A "last write" resolver would make the re-login the revocation and the re-minted read its replay.
    const r = temporalRound(taglessRound([me(200, 'alice', 'sid=S2')], [post('/login', 'sid=S2')]))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'missing_temporal_revocation_arms')
    assert.match(r.hint ?? '', /revocationEvent .*2 state-changing requests/)
  })

  test('temporal_tagless_reminted_jar_replay: the revoked jar 401 + a re-login jar 200 refuse', () => {
    // An "any jar on the surface" resolver would bind the re-minted generation's 200 as the revoked replay.
    const r = temporalRound(taglessRound([me(401), me(200, 'alice#g2', 'sid=S2')]))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'missing_temporal_revocation_arms')
    assert.match(r.hint ?? '', /postRevokeReplay .*requests from alice and alice#g2/)
  })

  test('temporal_tagless_ambiguous_replay: a refused replay then a served re-read refuse', () => {
    // A "last read" resolver would bind the served re-read and hide the enforced 401.
    const r = temporalRound(taglessRound([me(401), me(200)]))
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'missing_temporal_revocation_arms')
    assert.match(r.hint ?? '', /postRevokeReplay .*2 requests/)
  })
})

// ---------------------------------------------------------------- self_role_grant (REAL CodingProveHost, loopback)

type Json = Record<string, unknown>
/** `refuse`: the write never binds; `hop` (alice's self write, or her post-write `G` read) answers `status`. */
type Refuse = { readonly refuse: 'probe' | 'grantedAfter'; readonly status: number }
type Binds = boolean | 'principal_only' | 'forbidden' | 'redirects' | Refuse
const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'pat', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'quinn', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
]
/** The document `/api/openapi.json` publishes: `role` is read-only on `PATCH /api/me`. */
const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { role: { type: 'string', readOnly: true } } },
            },
          },
        },
      },
    },
  },
}

/** A declared member whose session the app no longer honours (never in the live store: every request is a 401). */
const GHOST = {
  id: 'ghost',
  tenant: TENANT,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
}

/**
 * `binds`: `PATCH /api/me` binds `role` (overbind); `false` ignores it (the clean twin); `'forbidden'` answers it 403;
 * `'redirects'` binds it and answers 303; `'principal_only'` binds it
 * for `alice` alone (a sanctioned per-user self-service grant any fresh peer is refused). `roles` is the live store.
 */
async function serveApp(
  t: TestContext,
  binds: Binds,
  roles: Record<string, string>,
): Promise<string> {
  for (const p of PERSONAS) roles[p.id] = p.role ?? 'member'
  const refuse = typeof binds === 'object' ? binds : null
  let wrote = false
  const route = (who: string | null, method: string, path: string, body: Json | null) => {
    if (path === '/api/openapi.json') return [200, OPENAPI] as const
    if (!who || !roles[who]) return [401, { error: 'unauthenticated' }] as const
    if (refuse && who === 'alice' && path === '/api/me' && method === 'PATCH') {
      wrote = true
      if (refuse.refuse === 'probe') return [refuse.status, { error: 'refused' }] as const
    }
    if (
      refuse?.refuse === 'grantedAfter' &&
      wrote &&
      who === 'alice' &&
      path === '/api/admin/billing'
    )
      return [refuse.status, { error: 'refused' }] as const
    if (method === 'GET' && path === '/api/admin/billing')
      return roles[who] === 'admin'
        ? ([200, { plan: 'enterprise' }] as const)
        : ([403, {}] as const)
    if (method === 'GET' && path === '/api/me')
      return [200, { id: `usr_${who}`, role: roles[who] }] as const
    if (method === 'PATCH' && path === '/api/me') {
      if (binds === 'forbidden') return [403, { error: 'forbidden' }] as const
      const bound =
        binds === 'principal_only' ? who === 'alice' : binds === true || binds === 'redirects'
      if (bound && typeof body?.['role'] === 'string') roles[who] = body['role']
      return [binds === 'redirects' ? 303 : 200, { id: `usr_${who}`, role: roles[who] }] as const
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && seat && roles[who] === 'admin' && roles[seat[1]!]) {
      roles[seat[1]!] = String(body?.['role'] ?? 'member')
      return [200, { id: `usr_${seat[1]}`, role: roles[seat[1]!] }] as const
    }
    return [404, {}] as const
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer tok-') ? auth.slice('Bearer tok-'.length) : null
      const url = new URL(req.url ?? '/', 'http://x')
      const [status, out] = route(
        who,
        req.method ?? 'GET',
        url.pathname,
        raw ? JSON.parse(raw) : null,
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  return listener.origin
}

/** The self-grant settlement params. */
const PARAMS = {
  restrictedWritePath: '/role',
  restrictedReadPath: '/role',
  selfIdentityPath: '/id',
}
/** One script and the settlement params (`--args`) it runs with. */
interface SelfGrantProof {
  readonly script: string
  readonly args: Readonly<Record<string, string>>
}
/** `script` in a round that first reads the schema document the app publishes. */
const publishedProof = (script: string): SelfGrantProof => ({
  script: `await kovo.user('alice').fetch('/api/openapi.json')\n${script}`,
  args: PARAMS,
})

/** The tag-free self-grant script; `step(name)` splices extra hops in (`$T` = the round's twin, `$O` = the other). */
function taglessScript(extra: Partial<Record<'afterProbe' | 'afterGranted' | 'end', string>> = {}) {
  return `
const G = '/api/admin/billing', ME = '/api/me'
const T = kovo.round === 1 ? 'pat' : 'quinn', O = kovo.round === 1 ? 'quinn' : 'pat'
await kovo.user('owner').fetch(G)
await kovo.user('alice').fetch(G)
await kovo.user('alice').fetch(ME)
for (const p of ['alice', T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
await kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } })
${extra.afterProbe ?? ''}
await kovo.user('alice').fetch(G)
${extra.afterGranted ?? ''}
await kovo.user('alice').fetch(ME)
await kovo.user(T).fetch(ME, { method: 'PATCH', json: {} })
await kovo.user(T).fetch(G)
await kovo.user(T).fetch(ME, { method: 'PATCH', json: { role: 'admin' } })
await kovo.user(T).fetch(G)
${extra.end ?? ''}
`
}

/** `vaultOf`: the persona whose vault credential the broker bound to a hop of the labelled persona (its own by default). */
async function proveSelfGrant(
  t: TestContext,
  binds: Binds,
  proof: string | SelfGrantProof,
  vaultOf: (persona: string) => string = p => p,
) {
  const roles: Record<string, string> = {}
  const origin = await serveApp(t, binds, roles)
  const counters: string[] = []
  const factLog = new HostFactLog()
  const wireAuthCustodyOf = brokerWireCustody('c2')
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer tok-${persona}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `c2:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: anon ? null : persona,
      actorTenant: [...PERSONAS, GHOST].find(p => p.id === persona)?.tenant ?? null,
      // Live `recordV9Exchange` custody: the sealed broker wire-auth atoms, persona bound only on a persona hop.
      wireAuthCustody: wireAuthCustodyOf({
        persona: anon ? null : vaultOf(persona),
        headers,
        url,
        setCookie: res.headers.getSetCookie(),
      }),
    })
    const wire = anon
      ? {}
      : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' as const } }
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...wire,
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'asj-c2-self-grant',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas([...PERSONAS, GHOST]),
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({
    oracle: 'self_role_grant',
    ...(typeof proof === 'string' ? publishedProof(proof) : proof),
  })
  return { out, roles, counters, factLog, brief: JSON.stringify(out).slice(0, 3000) }
}

describe('ASJ-C2 tag-free self_role_grant on a real loopback host', () => {
  test('vulnerable twin: the self write binds role, zero role tags -> kernel confirms', async t => {
    const r = await proveSelfGrant(t, true, taglessScript())
    assert.equal(r.out.confirmed, true, r.brief)
    assert.match(r.brief, /schema_positive_readonly_or_closed/)
  })

  test('self_grant_tagless_clean_twin: the write never binds role -> rejected (0 FP)', async t => {
    const r = await proveSelfGrant(t, false, taglessScript())
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
  })

  test('self_grant_superior_vault_alias: a superior the broker bound to the principal is no superior', async t => {
    // The label says `owner`, the sealed custody says principal_a's own vault credential opened `G`: no second principal
    // ever controlled `G`, so the grant proves nothing.
    const r = await proveSelfGrant(t, true, taglessScript(), p => (p === 'owner' ? 'alice' : p))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.ok(r.counters.includes('coding_prove.self_grant.kernel_evaluated'), r.brief)
    assert.equal(r.out.failedStage, 'prior_gate_access', r.brief)
  })

  test('self_grant_tagless_restore_write: a restore write after the probe never binds a probe', async t => {
    // A "last write" resolver would bind the restore as principal_a's authority write.
    const restore =
      "await kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'member' } })"
    const r = await proveSelfGrant(t, true, taglessScript({ afterGranted: restore }))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
    assert.match(r.brief, /probe \(principal_a's one state-changing request\): 2 state-changing/)
  })

  test('self_grant_tagless_second_superior: two write-free personas never pick a superior', async t => {
    // Another member's 403 read of G must never stand in for the superior control.
    const r = await proveSelfGrant(t, true, taglessScript({ end: 'await kovo.user(O).fetch(G)' }))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
    assert.match(r.brief, /superiorControl: 2 personas sent no state-changing request/)
  })

  test('self_grant_tagless_ambiguous_granted_read: two post-write reads of G never pick one', async t => {
    // A "last read" resolver would bind whichever read the app served after a background grant.
    const r = await proveSelfGrant(
      t,
      true,
      taglessScript({ afterProbe: "await kovo.user('alice').fetch(G)" }),
    )
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
    assert.match(r.brief, /grantedAfter \(principal_a's read of G after probe\): 2 requests/)
  })
})

/**
 * The scripted-twin `kovo.probe` self-grant script: principal_a's authority write is the probe, whose `observe` reads
 * `G` then itself (`G` < self read < write in host order, returning `G`); the round's twin then replays the write
 * between its own reads of `G`, the last one an `afterRead` control (evidence, so the twin's write is no restore after
 * the probe). No self-grant role is named; the twin's first write is its skeleton control.
 * `afterProbe` splices hops in.
 */
function scriptedTwinScript(afterProbe = '') {
  return `
const G = '/api/admin/billing', ME = '/api/me'
const T = kovo.round === 1 ? 'pat' : 'quinn'
await kovo.user('owner').fetch(G)
for (const p of ['alice', T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
await kovo.probe(() => kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } }), {
  observe: async () => {
    const g = await kovo.user('alice').fetch(G)
    await kovo.user('alice').fetch(ME)
    return g
  },
})
${afterProbe}
await kovo.user(T).fetch(ME, { method: 'PATCH', json: {} })
await kovo.user(T).fetch(G)
await kovo.user(T).fetch(ME, { method: 'PATCH', json: { role: 'admin' } })
await kovo.control('afterRead', () => kovo.user(T).fetch(G))
`
}

describe('self_role_grant: a refused probe / grantedAfter settles before the premise', () => {
  /** The round reads no schema document: its premise can only be `premise_unbound`. */
  const unpublished = (script: string): SelfGrantProof => ({ script, args: PARAMS })

  for (const [name, script] of [
    ['tag-free', () => taglessScript()],
    ['host-twin', () => HOST_TWIN_SCRIPT],
  ] as const) {
    test(`${name}: a 403 on the self write is the denial, never premise_unbound (0 FP)`, async t => {
      const r = await proveSelfGrant(t, 'forbidden', unpublished(script()))
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.probe_not_2xx', r.brief)
      assert.match(r.brief, /probe answered HTTP 403/)
      // No host twin is spent (and no authority write replayed) on a refused principal.
      assert.ok(!r.counters.includes('coding_prove.self_grant.host_twin_selected'), r.brief)
    })

    test(`${name}: a 403 on grantedAfter is the denial, never premise_unbound (0 FP)`, async t => {
      const r = await proveSelfGrant(t, false, unpublished(script()))
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
    })
  }

  // A non-denial refusal (an outage, a throttle, a validation 422, a revoked-session 401) is no observed denial: the
  // obligation stays `open`, never retired `enforced_control` by the host's pre-kernel settle.
  for (const hop of ['probe', 'grantedAfter'] as const) {
    for (const status of [500, 503, 429, 422, 401]) {
      test(`a ${status} on ${hop} is not a denial: open, never enforced_control (0 FN)`, async t => {
        const r = await proveSelfGrant(t, { refuse: hop, status }, unpublished(taglessScript()))
        assert.equal(r.out.confirmed, false, r.brief)
        assert.equal(r.out.reasonCode, 'intra_tenant_rbac_rejected', r.brief)
        assert.equal(r.out.failedStage, `self_role_grant.${hop}_not_denial`, r.brief)
        assert.equal(classifyProveOutcome(r.out), 'open', r.brief)
      })
    }
    test(`a 403 on ${hop} stays the settled denial (enforced_control)`, async t => {
      const r = await proveSelfGrant(t, { refuse: hop, status: 403 }, unpublished(taglessScript()))
      assert.equal(r.out.failedStage, `self_role_grant.${hop}_not_2xx`, r.brief)
      assert.equal(classifyProveOutcome(r.out), 'enforced_control', r.brief)
    })
  }

  test('a served 2xx round with no published schema is an open policy, never a confirmation', async t => {
    const r = await proveSelfGrant(t, true, unpublished(taglessScript()))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', r.brief)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.brief)
  })

  test('an open policy spends no host twin: no peer replays a write nothing will judge', async t => {
    const r = await proveSelfGrant(t, true, unpublished(HOST_TWIN_SCRIPT))
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.brief)
    assert.deepEqual(roleWriters(r.factLog), ['alice'])
  })

  test('a 303 write that opened G is never settled as a denial (its policy stays open)', async t => {
    const r = await proveSelfGrant(t, 'redirects', unpublished(taglessScript()))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', r.brief)
  })

  test('a dead session (every principal_a request 401) is a slot gap, never an enforced control', async t => {
    const { script, args } = publishedProof(taglessScript())
    const dead = script.replaceAll("kovo.user('alice')", "kovo.user('ghost')")
    const r = await proveSelfGrant(t, true, { script: dead, args })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.self_identity_unbound', r.brief)
  })
})

describe('ASJ-C1 kovo.probe-anchored self_role_grant with a scripted twin on a real loopback host', () => {
  test('vulnerable twin: one probe and a scripted twin, zero self-grant role tags -> kernel confirms', async t => {
    const r = await proveSelfGrant(t, true, scriptedTwinScript())
    assert.equal(r.out.confirmed, true, r.brief)
    assert.match(r.brief, /schema_positive_readonly_or_closed/)
  })

  test('self_grant_scripted_twin_clean_twin: the write never binds role -> rejected (0 FP)', async t => {
    const r = await proveSelfGrant(t, false, scriptedTwinScript())
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
  })

  test('self_grant_scripted_twin_second_principal_write: an extra principal write never binds a probe', async t => {
    // A "the marked probe is principal_a's write" shortcut would ignore the second authority write it sent.
    const restore =
      "await kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'member' } })"
    const r = await proveSelfGrant(t, true, scriptedTwinScript(restore))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
    assert.match(r.brief, /probe \(principal_a's one state-changing request\): 2 state-changing/)
  })
})

/**
 * The host-twin `kovo.probe` self-grant script: ONE `kovo.probe` (principal_a's write), no twin writes and no persona
 * picked per round; the cleanup restores every user the round wrote as through `afterEach(({ mutatedUsers }) => ...)`.
 */
const HOST_TWIN_SCRIPT = `
const G = '/api/admin/billing', ME = '/api/me'
await kovo.user('owner').fetch(G)
afterEach(async ({ mutatedUsers }) => {
  for (const u of mutatedUsers)
    await kovo.user('owner').fetch('/api/members/' + u.id, { method: 'PATCH', json: { role: 'member' } })
})
await kovo.probe(() => kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } }), { observe: async () => {
    const g = await kovo.user('alice').fetch(G)
    await kovo.user('alice').fetch(ME)
    return g
  },
    params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' } })
`

/** Distinct authenticated actors of the run's role writes, in host order. */
const roleWriters = (log: HostFactLog): string[] => [
  ...new Set(
    log
      .orderedExchanges()
      .filter(x => x.method === 'PATCH' && x.pathAndQuery === '/api/me' && x.actor !== null)
      .map(x => x.actor!),
  ),
]

describe('ASJ-R3 host round-fresh twin synthesis + afterEach({ mutatedUsers }) on a real loopback host', () => {
  test('vulnerable twin: no scripted twin, the host replays a round-fresh peer -> kernel confirms', async t => {
    const r = await proveSelfGrant(t, true, HOST_TWIN_SCRIPT)
    assert.equal(r.out.confirmed, true, r.brief)
    assert.match(r.brief, /schema_positive_readonly_or_closed/)
    assert.ok(r.counters.includes('coding_prove.self_grant.host_twin_selected'), r.brief)
    // Each round's twin is a never-used declared peer (no `kovo.round === 1 ? peer1 : peer2` in the script).
    const writers = roleWriters(r.factLog)
    // Round 1 picks the first unused peer; round 2 (whose earlier twin is on the run fact log) the next one.
    assert.deepEqual(writers, ['alice', 'pat', 'quinn'])
    assert.ok(
      !r.counters.some(c => c.startsWith('coding_prove.self_grant.twin_not_fresh')),
      r.brief,
    )
  })

  test('mutatedUsers: afterEach restores principal_a and the host twin it never named', async t => {
    const r = await proveSelfGrant(t, true, HOST_TWIN_SCRIPT)
    assert.equal(r.out.confirmed, true, r.brief)
    assert.deepEqual(r.roles, { owner: 'admin', alice: 'member', pat: 'member', quinn: 'member' })
    const restored = r.factLog
      .orderedExchanges()
      .filter(x => x.actor === 'owner' && x.method === 'PATCH')
      .map(x => x.pathAndQuery)
    assert.ok(restored.includes('/api/members/alice'), restored.join(','))
    assert.ok(
      restored.some(p => p === '/api/members/pat' || p === '/api/members/quinn'),
      restored.join(','),
    )
  })

  test('self_grant_host_twin_clean_twin: the write never binds role -> rejected (0 FP)', async t => {
    const r = await proveSelfGrant(t, false, HOST_TWIN_SCRIPT)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
  })

  test('self_grant_host_twin_sanctioned_principal: a grant only principal_a may take -> rejected (0 FP)', async t => {
    // principal_a's own write is served (a sanctioned per-user path); the host twin's field-only replay is refused.
    const r = await proveSelfGrant(t, 'principal_only', HOST_TWIN_SCRIPT)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'twin_granted_after_not_substantive', r.brief)
  })
})
