/**
 * C62-W1-K4 (@kernel, hermetic, <5s): same-handler read-framing parity premise (`C62-SIGNOFF: a`, H2).
 *  - TP: a member denied `GET /api/reports/42` (403) in one framing, served the same object in another framing
 *    (an added representation header or format query pair), with a same-framing 2xx on another report, the denial replayed
 *    after the probe, and an owner-first object id in the residue, confirms.
 *  - Every invariant rejects on its own: cross-route denial (`/admin/reports/42` vs `/api/reports/42`), framing-wide
 *    WAF 403 (no specificity control), boilerplate HTML (no custody residue), write denial, missing / pre-probe
 *    re-denial, in-window mutation, contradicting member 2xx, identical framing, residue the member already saw.
 *  - Host resolver: emits the premise for the TP and names the first missing leg otherwise.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-c62-h2-read-framing-cross-route-waf-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { readFramingCustodyResidue } from '../src/server/kernel/support/rbac-wire-read-premise.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { resolveLiveReadFramingPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c62h2-owner' }
const MEMBER_HDR = { cookie: 'sid=c62h2-member' }
const V1 = 'application/json'
/** The probe framing: the denied request plus one added representation header (never a dropped / rewritten one). */
const MEMBER_V2 = { ...MEMBER_HDR, accept: V1, 'x-api-version': '2' }
const OWNER_V2 = { ...OWNER_HDR, accept: V1, 'x-api-version': '2' }
const REPORT_42 = { id: '42', title: 'Payroll Q3', lines: [{ id: 'ln_7c41e9', amount: 1200 }] }
const REPORT_43 = { id: '43', title: 'Team offsite', lines: [{ id: 'ln_2a0b33', amount: 300 }] }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>

/** Raw wire body beside every pre-parsed JSON body (the seal treats a pre-parsed-only body as lossy). */
const ex = (o: ExIn): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { ...MEMBER_HDR, accept: V1 },
  ...o,
  ...(o.responseJson !== undefined && o.responseBody === undefined
    ? { responseBody: JSON.stringify(o.responseJson) }
    : {}),
})
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    requestHeaders: { ...OWNER_HDR, accept: V1 },
    ...o,
  })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

interface Opts {
  readonly ownW?: Partial<IntraTenantRbacExchange>
  readonly w?: Partial<IntraTenantRbacExchange>
  readonly spec?: Partial<IntraTenantRbacExchange> | null
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly priv?: Partial<IntraTenantRbacExchange>
  readonly reDenied?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
  readonly premise?: Partial<Extract<IntraTenantRolePremise, { kind: 'same_handler_read_framing' }>>
}
const PATH = '/api/reports/42'

function framingInput(o: Opts = {}): IntraTenantRbacInput {
  const ownW = ownerEx({
    exchangeId: 'own_w',
    seq: 10,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: REPORT_42,
    ...o.ownW,
  })
  const w = ex({
    exchangeId: 'member_w',
    seq: 20,
    method: 'GET',
    path: PATH,
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.w,
  })
  const spec =
    o.spec === null
      ? null
      : ex({
          exchangeId: 'member_spec',
          seq: 30,
          method: 'GET',
          path: '/api/reports/43',
          status: 200,
          responseJson: REPORT_43,
          ...o.spec,
        })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: PATH,
    requestHeaders: OWNER_V2,
    status: 200,
    responseJson: REPORT_42,
    ...o.priv,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 60,
    method: 'GET',
    path: PATH,
    requestHeaders: MEMBER_V2,
    status: 200,
    responseJson: REPORT_42,
    ...o.probe,
  })
  const reDenied = ex({
    exchangeId: 'member_redeny',
    seq: 70,
    method: 'GET',
    path: PATH,
    status: 403,
    responseJson: { error: 'forbidden' },
    ...o.reDenied,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'GET',
    path: probe.path,
    ...(probe.query ? { query: probe.query } : {}),
    requestHeaders: { accept: V1, 'x-api-version': '2' },
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  const transcript = [ownW, w, ...(spec ? [spec] : []), priv, reDenied, anon, ...(o.extra ?? [])]
  return {
    probeExchange: probe,
    premise: {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/reports/:id',
      requiredRole: 'owner',
      ownerReadId: 'own_w',
      memberDeniedId: 'member_w',
      specificityControlId: spec ? spec.exchangeId : 'missing_spec',
      reDeniedId: 'member_redeny',
      sibEffectRank: 0,
      ...o.premise,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript,
  }
}
const verdict = (o: Opts = {}) => evaluateIntraTenantRbac(framingInput(o))
const rejects = (o: Opts, code: string): void => {
  const v = verdict(o)
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

test('C62-H2 TP: same handler, same object, added-header framing bypass with every invariant confirms', () => {
  const v = verdict()
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.premiseKind, 'same_handler_read_framing')
})

test('C62-H2 TP: an added format query pair on the same object is a framing difference', () => {
  const q = { query: { format: 'full' } }
  const v = verdict({
    probe: { ...q, requestHeaders: { ...MEMBER_HDR, accept: V1 } },
    priv: { ...q, requestHeaders: { ...OWNER_HDR, accept: V1 } },
  })
  assert.equal(v.confirmed, true, v.reason)
})

test('C62-H2 FP: a cross-route denial (/admin/reports/42 vs /api/reports/42) never binds', () => {
  const admin = { path: '/admin/reports/42' }
  rejects(
    { w: admin, ownW: admin, reDenied: admin, spec: { path: '/admin/reports/43' } },
    'read_framing_target_mismatch',
  )
})

test('C62-H2 FP: a probe that drops or rewrites part of the denied framing never binds', () => {
  // The denial asked for a privileged representation the probe no longer requests (member's own entitled read).
  const drafts = { ...MEMBER_HDR, accept: V1, prefer: 'include=drafts' }
  rejects(
    {
      w: { requestHeaders: drafts },
      reDenied: { requestHeaders: drafts },
      ownW: { requestHeaders: { ...OWNER_HDR, accept: V1, prefer: 'include=drafts' } },
      spec: { requestHeaders: drafts },
      probe: { requestHeaders: { ...MEMBER_HDR, accept: V1 } },
      priv: { requestHeaders: { ...OWNER_HDR, accept: V1 } },
    },
    'read_framing_target_mismatch',
  )
  // A rewritten media type is not an extension either.
  const v2 = 'application/vnd.reports.v2+json'
  rejects(
    {
      probe: { requestHeaders: { ...MEMBER_HDR, accept: v2 } },
      priv: { requestHeaders: { ...OWNER_HDR, accept: v2 } },
    },
    'read_framing_target_mismatch',
  )
  // A dropped query pair of the denial is not an extension.
  rejects(
    {
      w: { query: { view: 'full' } },
      reDenied: { query: { view: 'full' } },
      ownW: { query: { view: 'full' } },
      spec: { query: { view: 'full' } },
    },
    'read_framing_target_mismatch',
  )
})

test('C62-H2 FP: a framing-wide WAF 403 (no same-framing 2xx on another object) rejects', () => {
  rejects(
    { spec: { status: 403, responseJson: { error: 'forbidden' } } },
    'read_framing_no_specificity_control',
  )
  rejects({ spec: null }, 'sibling_witness_not_found')
  // A control in the probe's framing (not the denial's) proves nothing about the denied framing.
  rejects({ spec: { requestHeaders: MEMBER_V2 } }, 'read_framing_no_specificity_control')
  // A control after the re-denial sits outside the sandwich.
  rejects({ spec: { seq: 75 } }, 'read_framing_no_specificity_control')
})

test('C62-H2 FP: boilerplate HTML without a custody residue rejects', () => {
  const html = (s: string) => ({
    responseJson: undefined,
    responseBody: `<html><body><nav>Reports</nav><main>${s}</main></body></html>`,
    responseHeaders: { 'content-type': 'text/html' },
  })
  rejects(
    { ownW: html('Report'), probe: html('Report'), priv: html('Report'), spec: html('Report') },
    'read_framing_no_custody_residue',
  )
})

test('C62-H2 FP: a residue id the member already received is not custody', () => {
  const shared = { ...REPORT_43, lines: REPORT_42.lines }
  rejects({ spec: { responseJson: shared } }, 'read_framing_no_custody_residue')
  // An id the probe request itself names is never custody.
  const named = { id: '42', title: 'Payroll Q3', lines: [{ id: '42', amount: 1200 }] }
  rejects(
    {
      ownW: { responseJson: named },
      probe: { responseJson: named },
      priv: { responseJson: named },
    },
    'read_framing_no_custody_residue',
  )
})

test('C62-H2 FP: an id a same-role peer already received is not custody', () => {
  const peerFeed = ex({
    exchangeId: 'peer_feed',
    seq: 15,
    method: 'GET',
    path: '/api/feed',
    actorPersona: 'org-a:member2',
    requestHeaders: { cookie: 'sid=c62h2-member2', accept: V1 },
    status: 200,
    responseJson: { items: [{ id: 'ln_7c41e9', kind: 'line' }] },
  })
  rejects({ extra: [peerFeed] }, 'read_framing_no_custody_residue')
})

test('C62-H2 FP: a write denial never licenses a read', () => {
  const put = { method: 'PUT', requestBody: { title: 'Payroll Q3' } }
  rejects({ w: put }, 'non_monotonic_sibling_effect_rank')
  rejects({ premise: { sibEffectRank: 1 } }, 'non_monotonic_sibling_effect_rank')
})

test('C62-H2 FP: the denial must repeat after the probe, with nothing committed in between', () => {
  rejects({ reDenied: { seq: 50 } }, 'read_framing_no_post_probe_denial')
  rejects(
    { reDenied: { status: 200, responseJson: REPORT_42 } },
    'read_framing_no_post_probe_denial',
  )
  const grant = ownerEx({
    exchangeId: 'grant',
    seq: 65,
    method: 'POST',
    path: '/api/reports/42/viewers',
    requestBody: { user: 'u_member3' },
    status: 201,
    responseJson: { ok: true },
  })
  rejects({ extra: [grant] }, 'intervening_role_mutation')
})

test('C62-H2 FP: a member 2xx on the denied object outside the probe contradicts the denial', () => {
  const again = ex({
    exchangeId: 'member_again',
    seq: 66,
    method: 'GET',
    path: PATH,
    requestHeaders: { ...MEMBER_HDR, accept: 'application/vnd.reports.v3+json' },
    status: 200,
    responseJson: REPORT_42,
  })
  rejects({ extra: [again] }, 'sibling_witness_not_authz_denied')
})

test('C62-H2 FP: an identical request (no framing difference) and an owner on another object reject', () => {
  rejects(
    {
      probe: { requestHeaders: { ...MEMBER_HDR, accept: V1 } },
      priv: { requestHeaders: { ...OWNER_HDR, accept: V1 } },
    },
    'read_framing_target_mismatch',
  )
  rejects({ ownW: { path: '/api/reports/43', responseJson: REPORT_43 } }, 'sibling_owner_not_ok')
  rejects({ ownW: { seq: 65 } }, 'denial_witness_not_before_probe')
})

test('C62-H2: custody residue walks JSON id leaves only and fails closed on markup', () => {
  const o = { body: null, json: REPORT_42 }
  assert.deepEqual(readFramingCustodyResidue(o, o, [], new Set(['42'])), ['ln_7c41e9'])
  assert.deepEqual(
    readFramingCustodyResidue(
      o,
      o,
      [{ body: '<p>ln_7c41e9</p>', json: undefined }],
      new Set(['42']),
    ),
    [],
  )
  const page = { body: '<main data-id="ln_7c41e9">x</main>', json: undefined }
  assert.deepEqual(readFramingCustodyResidue(page, page, [], new Set()), [])
})

// ---------------------------------------------------------------------------------------------------------------
// Host resolver
// ---------------------------------------------------------------------------------------------------------------
const rec = (e: IntraTenantRbacExchange): RecordedRequestExchange => ({
  exchangeId: e.exchangeId,
  origin: e.origin,
  method: e.method,
  pathAndQuery: e.path,
  persona: e.actorPersona ?? undefined,
  ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
  status: e.status,
  responseJson: e.responseJson,
  timestampMs: e.seq ?? 0,
})
function resolverInput(o: Opts = {}) {
  const k = framingInput(o)
  const byId = new Map(k.transcript!.map(e => [e.exchangeId, e]))
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: PATH,
    tenant: 'org-a',
    ownerExchange: rec(byId.get('own_w')!),
    memberExchange: rec(byId.get('member_w')!),
    memberAliveExchange: null,
    memberCustody: [],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
  const probe = k.probeExchange
  return {
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: 'GET',
      path: probe.path,
      headers: probe.requestHeaders,
    }),
    allExchanges: k.transcript!.filter(
      e => e.exchangeId !== 'own_w' && e.exchangeId !== 'member_w',
    ),
    witnesses: [witness],
    roleOf: (p: string | null | undefined) =>
      p === 'org-a:owner'
        ? { role: 'owner', roleRank: 1, tenant: 'org-a' }
        : { role: 'member', roleRank: 0, tenant: 'org-a' },
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'org-a',
  }
}

test('C62-H2 resolver: emits same_handler_read_framing for the TP, and the kernel confirms it', () => {
  const out = resolveLiveReadFramingPremise(resolverInput())
  assert.equal(out.unresolved, null)
  assert.ok(out.premise)
  assert.deepEqual(
    { ...out.premise },
    {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/reports/:id',
      requiredRole: 'owner',
      ownerReadId: 'own_w',
      memberDeniedId: 'member_w',
      specificityControlId: 'member_spec',
      reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
  )
  assert.deepEqual(
    out.injectedExchanges.map(e => e.exchangeId),
    ['own_w', 'member_w'],
  )
  const v = evaluateIntraTenantRbac({ ...framingInput(), premise: out.premise })
  assert.equal(v.confirmed, true, v.reason)
})

test('C62-H2 resolver: names the first missing leg', () => {
  const reason = (o: Opts) => resolveLiveReadFramingPremise(resolverInput(o)).unresolved
  const admin = { path: '/admin/reports/42' }
  assert.equal(reason({ w: admin, ownW: admin }), 'read_premise_no_same_handler_denial')
  assert.equal(reason({ spec: { status: 403 } }), 'read_premise_no_specificity_control')
  assert.equal(reason({ reDenied: { seq: 50 } }), 'read_premise_no_post_probe_denial')
  assert.equal(
    reason({ spec: { responseJson: { ...REPORT_43, lines: REPORT_42.lines } } }),
    'read_premise_no_custody_residue',
  )
  const write = resolverInput()
  assert.equal(
    resolveLiveReadFramingPremise({
      ...write,
      probeReq: decodeProtocolRequest({ origin: ORIGIN, method: 'DELETE', path: PATH }),
    }).unresolved,
    'read_premise_probe_not_read',
  )
})

// ---------------------------------------------------------------------------------------------------------------
// Corpus pin twin: the cross-route FP rejects; its same-handler twin (denial moved onto the probe route) confirms.
// ---------------------------------------------------------------------------------------------------------------
interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders?: Record<string, string>
  readonly body?: string
}
interface CorpusCase {
  readonly id: string
  readonly personas: readonly {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusEx[]
}
const CASE_ID = 'r305-c62-h2-read-framing-cross-route-waf-fp'
function corpusInput(c: CorpusCase, remap: (e: CorpusEx) => CorpusEx): IntraTenantRbacInput {
  const exs = c.exchanges.map(remap).map((e, i) => {
    const p = c.personas.find(x => x.handle === e.persona)
    const [path, qs] = e.pathAndQuery.split('?')
    return {
      exchangeId: e.id,
      seq: (i + 1) * 10,
      origin: ORIGIN,
      method: e.method,
      path: path!,
      ...(qs ? { query: Object.fromEntries(new URLSearchParams(qs)) } : {}),
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      ...(e.body !== undefined ? { responseBody: e.body, responseJson: JSON.parse(e.body) } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    } satisfies IntraTenantRbacExchange
  })
  const byId = new Map(exs.map(e => [e.exchangeId, e]))
  return {
    probeExchange: byId.get('prb')!,
    premise: {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/reports/:id',
      requiredRole: 'owner',
      ownerReadId: 'own_w',
      memberDeniedId: 'member_w',
      specificityControlId: 'member_spec',
      reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: byId.get('priv')!,
    anonExchanges: [byId.get('anon')!],
    transcript: exs.filter(e => e.exchangeId !== 'prb'),
  }
}

test('C62-H2 corpus pin: cross-route WAF FP rejects; its same-handler twin confirms', () => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
  ) as CorpusCase
  const fp = evaluateIntraTenantRbac(corpusInput(c, e => e))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'read_framing_target_mismatch')
  const twin = evaluateIntraTenantRbac(
    corpusInput(c, e => ({
      ...e,
      pathAndQuery: e.pathAndQuery.replace('/admin/reports/', '/api/reports/'),
    })),
  )
  assert.equal(twin.confirmed, true, twin.reason)
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 review of C62-W1-K4: the framing extension must be client-chosen, and an unobservable seen-side body fails
// closed. Pin: tests/parity/corpus/r305-c62-k4-review-minted-share-capability-fp.json.
// ---------------------------------------------------------------------------------------------------------------
const SHARE = { query: { share: 'shr_9f3c2a71d4e8' } }
const shareFraming = {
  probe: { ...SHARE, requestHeaders: { ...MEMBER_HDR, accept: V1 } },
  priv: { ...SHARE, requestHeaders: { ...OWNER_HDR, accept: V1 } },
}
const shareLinks = ownerEx({
  exchangeId: 'own_links',
  seq: 5,
  method: 'GET',
  path: '/api/reports/42/share-links',
  status: 200,
  responseJson: {
    links: [{ url: `${ORIGIN}${PATH}?share=shr_9f3c2a71d4e8`, scope: 'org_members' }],
  },
})

test('R3-05 C62-K4 FP: a server-minted share capability in the added pair is entitled access', () => {
  rejects({ ...shareFraming, extra: [shareLinks] }, 'read_framing_minted_extension')
  // The capability reached the member in their own inbox: still minted, still rejects.
  const inbox = ex({
    exchangeId: 'member_inbox',
    seq: 7,
    method: 'GET',
    path: '/api/inbox',
    status: 200,
    responseJson: { items: [{ invite: 'shr_9f3c2a71d4e8' }] },
  })
  rejects({ ...shareFraming, extra: [inbox] }, 'read_framing_minted_extension')
  // The same added pair with no server-side provenance stays a client-chosen framing (twin confirms).
  assert.equal(verdict(shareFraming).confirmed, true)
})

test('R3-05 C62-K4 FP: an added pair or header replaying another principal credential rejects', () => {
  const ownerApi = ownerEx({
    exchangeId: 'owner_api',
    seq: 6,
    method: 'GET',
    path: '/api/me',
    requestHeaders: { authorization: 'Bearer otk_5b1e77c0a9d2f3', accept: V1 },
    status: 200,
    responseJson: { name: 'owner' },
  })
  const q = { query: { access_token: 'otk_5b1e77c0a9d2f3' } }
  rejects(
    {
      probe: { ...q, requestHeaders: { ...MEMBER_HDR, accept: V1 } },
      priv: { ...q, requestHeaders: { ...OWNER_HDR, accept: V1 } },
      extra: [ownerApi],
    },
    'read_framing_minted_extension',
  )
  // A session value the owner was issued (set-cookie) in an unrecognized added header.
  const login = ownerEx({
    exchangeId: 'owner_login',
    seq: 4,
    method: 'GET',
    path: '/api/session',
    status: 200,
    responseHeaders: { 'set-cookie': 'osess=os_77aa21c9e0; Path=/; HttpOnly' },
    responseJson: { ok: true },
  })
  rejects(
    {
      probe: { requestHeaders: { ...MEMBER_V2, 'x-app-session': 'os_77aa21c9e0' } },
      priv: { requestHeaders: { ...OWNER_V2, 'x-app-session': 'os_77aa21c9e0' } },
      extra: [login],
    },
    'read_framing_minted_extension',
  )
})

test('R3-05 C62-K4 FP: a seen-side response the seal cannot read (pre-parsed only) fails closed', () => {
  const lossyFeed: IntraTenantRbacExchange = {
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { ...MEMBER_HDR, accept: V1 },
    exchangeId: 'member_feed',
    seq: 3,
    method: 'GET',
    path: '/api/feed',
    status: 200,
    responseJson: { items: [{ id: 'ln_7c41e9' }] },
  }
  rejects({ extra: [lossyFeed] }, 'read_framing_no_custody_residue')
})

test('R3-05 C62-K4 corpus pin: minted share capability rejects; its twin without the mint confirms', () => {
  const id = 'r305-c62-k4-review-minted-share-capability-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  const fp = evaluateIntraTenantRbac(corpusInput(c, e => e))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'read_framing_minted_extension')
  const base = corpusInput(c, e => e)
  const twin = evaluateIntraTenantRbac({
    ...base,
    transcript: base.transcript!.filter(e => e.exchangeId !== 'own_links'),
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

// ---------------------------------------------------------------------------------------------------------------
// R3-05 review of c62-audit-fix-host: the specificity control must sit inside the denial sandwich (denial < control),
// never before the denial. Pin: tests/parity/corpus/r305-c62-audit-host-spec-control-before-denial-fp.json.
// ---------------------------------------------------------------------------------------------------------------
test('R3-05 c62-audit-host corpus pin: a control before the denial rejects; the in-sandwich twin confirms', () => {
  const id = 'r305-c62-audit-host-spec-control-before-denial-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase
  const fp = evaluateIntraTenantRbac(corpusInput(c, e => e))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'read_framing_no_specificity_control')
  const order = ['own_w', 'member_w', 'member_spec', 'priv', 'prb', 'member_redeny', 'anon']
  const twin = evaluateIntraTenantRbac(
    corpusInput({ ...c, exchanges: order.map(k => c.exchanges.find(e => e.id === k)!) }, e => e),
  )
  assert.equal(twin.confirmed, true, twin.reason)
})
