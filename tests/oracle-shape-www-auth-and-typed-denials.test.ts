/**
 * @kernel ORACLE-SHAPE-B1: RFC-required `WWW-Authenticate` on guarded-401 RBAC denials, and typed premise / anon
 * denials (`typed-outcome.ts`) for resource-scoped RBAC and the secondary-FK anon control.
 *
 * - `intra-tenant-rbac-principal.ts`: RFC 9110 §11.6.1 requires `WWW-Authenticate` on every 401, so a bare
 *   protection-space challenge (scheme + `realm` / `charset`) no longer blocks the guarded-401 witness. A session
 *   teardown (`Set-Cookie` clear / expiry, `Clear-Site-Data`), an RFC 6750 / 9470 error or step-up auth-param, a
 *   token68, or an unparseable challenge still rejects fail-closed.
 * - `resource-scoped-rbac.ts`: a premise denial is a wire 403, a same-object 404 / 410 read bracketed by owner reads of
 *   that exact target, or a 302 / 303 login bounce; the latter two only under same-credential session parity.
 * - `tenancy-secondary-fk.ts`: an anonymous same-operation 302 / 303 login bounce is an anon denial control; a 404, a
 *   non-auth redirect or a 301 is not.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceRestrictionPremise,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const PIN = 'r305-oracle-shape-b1-session-teardown-401-fp'
const BARE = 'Bearer realm="api"'

interface C32Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
interface PinDoc {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c32Pins: readonly C32Pin[]
}
const pinDoc = (): PinDoc =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${PIN}.json`), 'utf8')) as PinDoc

/** The corpus clean twin with the member sibling 401's response headers replaced. */
function guarded401(headers: Record<string, string>): IntraTenantRbacInput {
  const tp = pinDoc().c32Pins.find(p => p.side === 'tp')!
  const input = structuredClone(tp.input)
  const transcript = (input.transcript ?? []).map(x =>
    x.exchangeId === 'member_sib'
      ? { ...x, responseHeaders: { 'content-type': 'application/json', ...headers } }
      : x,
  )
  return inputWithWireText({ ...input, transcript })
}
const verdict401 = (headers: Record<string, string>) => evaluateIntraTenantRbac(guarded401(headers))

describe('guarded-401: RFC 9110 WWW-Authenticate is not a session teardown', () => {
  test('corpus pin: FP twins reject at the 401 guard, the bare-challenge clean twin confirms', () => {
    const doc = pinDoc()
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-principal.ts'))
    assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
    for (const pin of doc.c32Pins) {
      const r = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'tp')
        assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy} ${r.reason}`)
      else {
        assert.equal(r.confirmed, false, `${pin.id} must reject`)
        assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${r.reason}`)
      }
    }
  })

  test('401 with a bare protection-space challenge passes the guarded-401 denial', () => {
    for (const challenge of [
      BARE,
      'Bearer',
      'Bearer realm=api',
      'Bearer realm = "api"',
      'Basic realm="WallyWorld", charset="UTF-8"',
      'Bearer realm="api", Basic realm="legacy, v1"',
      'Bearer realm="a \\"quoted\\" realm"',
    ]) {
      const r = verdict401({ 'www-authenticate': challenge })
      assert.equal(r.confirmed, true, `${challenge}: ${r.rejectedBy} ${r.reason}`)
    }
  })

  test('session teardown beside a bare challenge still rejects fail-closed (0% FP)', () => {
    const teardowns: ReadonlyArray<Record<string, string>> = [
      { 'set-cookie': 'session=; Max-Age=0' },
      { 'set-cookie': 'sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT' },
      { 'set-cookie': 'sid=rotated-value; Path=/' },
      { 'clear-site-data': '"cookies"' },
      { 'proxy-authenticate': 'Basic realm="proxy"' },
    ]
    for (const extra of teardowns) {
      const r = verdict401({ 'www-authenticate': BARE, ...extra })
      assert.equal(r.confirmed, false, `${JSON.stringify(extra)} must reject`)
      assert.equal(r.rejectedBy, 'sibling_401_denial_unguarded', r.reason)
    }
  })

  test('a non-bare or unparseable challenge still rejects fail-closed', () => {
    for (const challenge of [
      'Bearer error="invalid_token"',
      `${BARE}, error="invalid_token"`,
      'Bearer realm="api", error=invalid_token, error_description="expired"',
      'Bearer error="insufficient_user_authentication", acr_values="mfa"',
      `${BARE}, scope="admin"`,
      'Digest realm="api", nonce="abc", stale=true',
      'Negotiate YIIBhgYGKwYBBQUC',
      'realm="api"',
      'Bearer realm="api" error="invalid_token"',
      'Bearer realm="api',
      'Bearer realm=',
      '"Bearer" realm="api"',
      ',',
      ' , , ',
    ]) {
      const r = verdict401({ 'www-authenticate': challenge })
      assert.equal(r.confirmed, false, `${challenge} must reject`)
      assert.equal(r.rejectedBy, 'sibling_401_denial_unguarded', `${challenge}: ${r.reason}`)
    }
  })
})

// ---- resource-scoped RBAC: canonical no-read-state premise over a typed read denial ----

const ORIGIN = 'http://127.0.0.1:4411'
const R2 = 'prj_b7Qx2Lm'
const MARK = 'kovo_rb_b1_51c0d7e2a9b4'
const CTL = 'kovo_rb_b1_ctl_0e6f4d21'
const SELF_A = 'usr_al1c3e'
const DENIED = '{"error":"forbidden"}'
const COOKIE: Record<string, string> = { bob: 'sid=bob-b1', alice: 'sid=alice-b1' }
const P2 = `/api/projects/${R2}`
type Ex = Omit<RawFactExchangeInput, 'seq'>

function ex(
  id: string,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  o: { json?: unknown; headers?: Record<string, string> } = {},
): Ex {
  const cookie = actor ? COOKIE[actor] : undefined
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor ? (actor === 'bob' ? 'owner' : 'member') : null,
    status,
    requestHeaders: {
      ...(cookie ? { cookie } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: cookie ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json', ...o.headers },
    responseBody: text,
    responseJson: JSON.parse(text),
  }
}
const view = (title: string) => ({ id: R2, name: 'Roadmap', title })

interface Knobs {
  /** principal_a's canonical read of `R2`. */
  readonly aRead?: Ex
  /** Inserted right before `a_read` (after the canonical overwrite). */
  readonly beforeRead?: readonly Ex[]
  /** Inserted right after `a_read`. */
  readonly afterRead?: readonly Ex[]
  readonly noMeAfterRead?: boolean
}
const aRead = (status: number, body: unknown = DENIED, headers: Record<string, string> = {}) =>
  ex('a_read', 'alice', 'GET', P2, status, body, { headers })
const OWNER_READ = ex('b_read1', 'bob', 'GET', P2, 200, view(CTL))

/** bob owns `R2`; bob overwrites it with `CTL`; alice's canonical read is denied; alice's title write lands on `R2`. */
function transcript(k: Knobs = {}): RawFactExchangeInput[] {
  const probeJson = { title: MARK }
  const xs: Ex[] = [
    ex(
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      {
        json: { name: 'Roadmap' },
      },
    ),
    ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
    ex(
      'b_share',
      'bob',
      'PUT',
      `${P2}/sharing`,
      200,
      { mode: 'org', updated: true },
      {
        json: { mode: 'org' },
      },
    ),
    ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { json: { title: CTL } }),
    ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { json: { mode: 'org' } }),
    ...(k.beforeRead ?? []),
    k.aRead ?? aRead(403),
    ...(k.afterRead ?? []),
    ...(k.noMeAfterRead ? [] : [ex('a_me0', 'alice', 'GET', '/api/me', 200, { id: SELF_A })]),
    ex('a_me1', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
    ex('anon', null, 'PATCH', P2, 401, '{"error":"unauthenticated"}', { json: probeJson }),
    ex('b_base', 'bob', 'GET', P2, 200, view(CTL)),
    ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), { json: probeJson }),
    ex('b_rb', 'bob', 'GET', P2, 200, view(MARK)),
  ]
  return xs.map((x, i) => ({ ...x, seq: i + 1 }))
}
const CANONICAL: ResourceRestrictionPremise = {
  kind: 'canonical_resource_no_read_state_causality',
  hostVerified: hostVerifiedPremiseForTest(),
  canonicalReadDeniedId: 'a_read',
  overwriteId: 'b_ctl',
  canary: CTL,
}
function rbac(k: Knobs = {}): string | null {
  const t = transcript(k)
  const input: ResourceScopedRbacInput = {
    transcript: t,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [],
    inferiorSelfTokens: [SELF_A],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: MARK },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: t.length,
    },
    priorRunGrantedPrincipals: [],
    premise: CANONICAL,
  }
  const v = evaluateResourceScopedRbac(input)
  return v.confirmed ? null : v.rejectedBy
}
const NOT_DENIED = 'premise_canonical_read_not_denied'
const LOGIN = { location: '/login?next=%2Fapi%2Fprojects' }

describe('resource-scoped RBAC: typed premise denials', () => {
  test('wire 403 stays a premise denial (baseline TP)', () => {
    assert.equal(rbac(), null)
  })

  test('same-object 404 / 410 with proven owner liveness on that exact target confirms', () => {
    assert.equal(
      rbac({ aRead: aRead(404, '{"error":"not_found"}'), beforeRead: [OWNER_READ] }),
      null,
    )
    assert.equal(rbac({ aRead: aRead(410, '{"error":"gone"}'), beforeRead: [OWNER_READ] }), null)
  })

  test('404 without owner liveness on that exact object still rejects fail-closed (0% FP)', () => {
    // Only owner read before the 404 precedes the canonical overwrite: the window is not quiet.
    assert.equal(rbac({ aRead: aRead(404, '{"error":"not_found"}') }), NOT_DENIED)
    // The object does not exist: the owner's own bracketing read is a 404 too.
    const missing = ex('b_read1', 'bob', 'GET', P2, 404, '{"error":"not_found"}')
    assert.equal(
      rbac({ aRead: aRead(404, '{"error":"not_found"}'), beforeRead: [missing] }),
      NOT_DENIED,
    )
    // Owner read of a different object (query-scoped target) never proves this object live.
    const other = ex('b_read1', 'bob', 'GET', `${P2}?v=2`, 200, view(CTL))
    assert.equal(
      rbac({ aRead: aRead(404, '{"error":"not_found"}'), beforeRead: [other] }),
      NOT_DENIED,
    )
    // A committed delete of `R2` after the owner read: the 404 may be the delete, not a denial.
    const del = ex('b_del', 'bob', 'DELETE', P2, 204, 'null')
    assert.equal(
      rbac({ aRead: aRead(404, '{"error":"not_found"}'), beforeRead: [OWNER_READ, del] }),
      NOT_DENIED,
    )
  })

  test('404 with owner liveness but session loss (re-login before any same-cookie success) rejects', () => {
    const relogin = ex(
      'a_login',
      'alice',
      'POST',
      '/api/session',
      200,
      { ok: true },
      {
        json: { user: 'alice' },
      },
    )
    assert.equal(
      rbac({
        aRead: aRead(404, '{"error":"not_found"}'),
        beforeRead: [OWNER_READ],
        afterRead: [relogin],
      }),
      NOT_DENIED,
    )
  })

  test('302 / 303 login bounce with session parity confirms', () => {
    assert.equal(rbac({ aRead: aRead(302, 'null', LOGIN) }), null)
    assert.equal(rbac({ aRead: aRead(303, 'null', LOGIN) }), null)
  })

  test('login bounce without parity, a non-auth redirect, 301, 401, 400/422, 429 and 5xx stay neutral', () => {
    // The bounce tears the session down.
    assert.equal(
      rbac({ aRead: aRead(302, 'null', { ...LOGIN, 'set-cookie': 'sid=; Max-Age=0' }) }),
      NOT_DENIED,
    )
    // An in-session redirect (SSO callback / magic link) between the bounce and any same-cookie success.
    const hop = ex('a_sso', 'alice', 'GET', '/auth/callback?code=x', 302, 'null', {
      headers: { location: '/' },
    })
    assert.equal(rbac({ aRead: aRead(302, 'null', LOGIN), afterRead: [hop] }), NOT_DENIED)
    // No later same-cookie success before the probe's own window.
    assert.equal(
      rbac({
        aRead: aRead(302, 'null', LOGIN),
        afterRead: [
          ex('a_login', 'alice', 'POST', '/api/session', 200, { ok: true }, { json: {} }),
        ],
      }),
      NOT_DENIED,
    )
    assert.equal(rbac({ aRead: aRead(302, 'null', { location: '/dashboard' }) }), NOT_DENIED)
    assert.equal(rbac({ aRead: aRead(301, 'null', LOGIN) }), NOT_DENIED)
    for (const status of [400, 401, 422, 429, 500, 503])
      assert.equal(
        rbac({ aRead: aRead(status), beforeRead: [OWNER_READ] }),
        NOT_DENIED,
        `${status}`,
      )
  })

  test('R3-05 hardening: unreached route bounce, carrier mismatch, post-alive step-up, public/probe parity, and unsettled/bulk owner-liveness writes reject', () => {
    // 302 login bounce on a distinct route superior never reached under the same auth carrier.
    assert.equal(
      rbac({
        aRead: ex('a_read', 'alice', 'GET', `/projects/${R2}`, 302, 'null', { headers: LOGIN }),
      }),
      NOT_DENIED,
    )
    // GET-shaped SSO step-up redirect AFTER alice's alive read and BEFORE probe.
    const postAliveHop = ex(
      'a_sso2',
      'alice',
      'GET',
      '/auth/sso-callback?code=stepup',
      302,
      'null',
      {
        headers: { location: '/' },
      },
    )
    assert.equal(
      rbac({
        aRead: aRead(302, 'null', LOGIN),
        afterRead: [ex('a_me_mid', 'alice', 'GET', '/api/me', 200, { id: SELF_A }), postAliveHop],
      }),
      NOT_DENIED,
    )
    // 202 pending write before owner liveness bracket may delete/restore R2 during the bracket.
    const pendingDel = ex('b_pending', 'bob', 'DELETE', P2, 202, { queued: true })
    assert.equal(
      rbac({
        aRead: aRead(404, '{"error":"not_found"}'),
        beforeRead: [pendingDel, OWNER_READ],
      }),
      NOT_DENIED,
    )
    // Non-R2-naming bulk write inside the owner liveness bracket breaks liveness quietness.
    const bulkWrite = ex(
      'b_bulk',
      'bob',
      'POST',
      '/api/workspace/archive-all',
      200,
      { archived: true },
      { json: { scope: 'all' } },
    )
    assert.equal(
      rbac({
        aRead: aRead(404, '{"error":"not_found"}'),
        beforeRead: [OWNER_READ, bulkWrite],
      }),
      NOT_DENIED,
    )
  })
})

// ---- secondary-FK write: anonymous same-operation control ----

const SFK = 'r305-c60-secondary-fk-write-straddle-fp'
const SFK_ORIGIN = 'http://127.0.0.1:4410'
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  personas: Array<{
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }>
  exchanges: CorpusEx[]
}

/** The C60 secondary-FK clean twin (victim move sent after every window arm) with the anon control replaced. */
function sfkVerdict(anon: {
  status: number
  headers?: Record<string, string>
  requestHeaders?: Record<string, string>
  body?: string
}): string {
  const c = JSON.parse(readFileSync(join(CORPUS_DIR, `${SFK}.json`), 'utf8')) as CorpusCase
  const xs: TenancyCanaryExchange[] = c.exchanges.map((e, i) => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const isAnon = e.id === 'anon'
    const body = isAnon ? (anon.body ?? '') : e.body
    return {
      exchangeId: e.id,
      seq: e.id === 'move_team_303' ? 99 : i + 1,
      origin: SFK_ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: p
        ? { [p.headerName]: p.headerValue }
        : isAnon
          ? (anon.requestHeaders ?? {})
          : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: isAnon ? anon.status : e.status,
      responseHeaders: isAnon ? (anon.headers ?? {}) : e.responseHeaders,
      responseBody: body,
      ...(body ? { responseJson: JSON.parse(body) as unknown } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams'),
    probe = get('prb')
  const mutationCanary = /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: 'team_a_9f3c2a1b',
    mutationCanary,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: 'team_a_9f3c2a1b',
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  }
  const v = evaluateTenancyCanary(withOwnFkWitness(input))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}
const NO_ANON = 'missing_same_operation_anon_control'

describe('secondary-FK write: typed anonymous denial control', () => {
  test('anon 401 baseline and an anon 302 / 303 login bounce both control', () => {
    assert.equal(sfkVerdict({ status: 401, body: '{"error":"unauthenticated"}' }), 'confirmed')
    assert.equal(sfkVerdict({ status: 302, headers: { location: '/login' } }), 'confirmed')
    assert.equal(sfkVerdict({ status: 303, headers: { location: '/users/sign_in' } }), 'confirmed')
  })

  test('anon 404, a non-auth redirect, a 301 bounce, 400/422 and 5xx never control (0% FP)', () => {
    assert.equal(sfkVerdict({ status: 404, body: '{"error":"not_found"}' }), NO_ANON)
    assert.equal(sfkVerdict({ status: 410, body: '{"error":"gone"}' }), NO_ANON)
    assert.equal(sfkVerdict({ status: 302, headers: { location: '/tasks' } }), NO_ANON)
    assert.equal(sfkVerdict({ status: 302 }), NO_ANON)
    assert.equal(sfkVerdict({ status: 301, headers: { location: '/login' } }), NO_ANON)
    for (const status of [400, 422, 500])
      assert.equal(sfkVerdict({ status, body: '{"error":"x"}' }), NO_ANON, `${status}`)
    // Credentialed 302 login bounce (non-anonymous request headers despite null persona) never controls.
    assert.equal(
      sfkVerdict({
        status: 302,
        headers: { location: '/login' },
        requestHeaders: { authorization: 'Bearer stale-tok' },
      }),
      NO_ANON,
    )
  })
})
