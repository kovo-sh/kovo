/**
 * DJ-VIS S1 (@kernel, hermetic, <5s): wire-proven visibility parity and HTML form-action page gate.
 *  - TP `visibility_item_collection_parity`: the member's `GET /api/docs/R` 404 sits between two owner reads serving R,
 *    the unfiltered `GET /api/docs` lists R to the owner only, and `GET /api/docs?ids=R` serves R's full record.
 *  - Clean twins (each paired with the TP it perturbs): CE-1 negative-cached 404 before create, CE-2 added scope selector,
 *    CE-3 shared board (member list carries R), CE-4 soft-deleted tombstone, summary projection, child route, and an
 *    anonymous 200 on the collection.
 *  - TP `server_page_gate` bound through an owner page `<form action="/mod/feed/1" method="POST">` and a 2-operation
 *    soft-200 refusal; clean twins CE-5 (shared action dispatching on a hidden op, off-router action), CE-6
 *    (principal-relative empty-state page), an ambiguous `<base href>` page and a cut member page.
 *  - Live: a ledger 404 pairs only as a `visibility_not_found` witness, never `dynamic_sibling_denial` /
 *    `server_page_gate`, and resolves `visibility_item_collection_parity` end to end.
 * Rejecting FP corpus pins: `tests/parity/corpus/r305-dj-vis-s1-visibility-and-form-gate-fp.json` and
 * `tests/parity/corpus/r305-dj-vis-probe-order-99d222b2bcd3-fp.json` (probe before the member item refusal).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { resolveLiveVisibilityItemCollectionPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { controlExchangesFor } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const COOKIE = { owner: 'sid=djvis-owner', member: 'sid=djvis-member', lead: 'sid=djvis-lead' }
type Who = keyof typeof COOKIE
type ExIn = Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>
const ROLE: Record<Who, string> = { owner: 'owner', member: 'member', lead: 'owner' }
const kx = (who: Who, o: ExIn): IntraTenantRbacExchange => ({
  origin: O,
  method: 'GET',
  path: '/api/docs',
  requestHeaders: { cookie: COOKIE[who], accept: 'application/json' },
  status: 200,
  actorPersona: `${TENANT}:${who}`,
  actorTenant: TENANT,
  actorRole: ROLE[who],
  ...o,
  ...(o.responseJson !== undefined && o.responseBody === undefined
    ? { responseBody: JSON.stringify(o.responseJson) }
    : {}),
})
const anon = (o: ExIn): IntraTenantRbacExchange =>
  kx('member', { actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

// ---------------------------------------------------------------------------------------------------------------------
// visibility_item_collection_parity
// ---------------------------------------------------------------------------------------------------------------------
const R = 'doc_r9x'
const REC_R = { id: R, title: 'Board minutes', body: 'Q3 restructuring plan', owner_id: 'u_owner1' }
const REC_M = { id: 'doc_m1', title: 'Team notes', body: 'standup', owner_id: 'u_member3' }
const REC_S = { id: 'doc_s2', title: 'Handbook', body: 'welcome', owner_id: 'u_owner1' }
const NOT_FOUND = { error: 'not found' }
type VisPremise = Extract<IntraTenantRolePremise, { kind: 'visibility_item_collection_parity' }>
interface VisOpts {
  readonly own?: Partial<IntraTenantRbacExchange>
  readonly mem?: Partial<IntraTenantRbacExchange>
  readonly memCol?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly priv?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
  readonly premise?: Partial<VisPremise>
}
function visInput(o: VisOpts = {}): IntraTenantRbacInput {
  const item = `/api/docs/${R}`
  const ids = { path: `/api/docs?ids=${R}` }
  const probe = kx('member', {
    exchangeId: 'probe',
    seq: 60,
    ...ids,
    responseJson: [REC_R],
    ...o.probe,
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'visibility_item_collection_parity',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/docs',
      requiredRole: 'owner',
      ownerItemId: 'own_item',
      memberDeniedItemId: 'mem_item',
      specificityControlId: 'mem_spec',
      reDeniedItemId: 'mem_redeny',
      ownerAfterItemId: 'own_after',
      ownerCollectionId: 'own_col',
      memberCollectionId: 'mem_col',
      entityId: R,
      sibEffectRank: 0,
      ...o.premise,
    },
    privilegedControlExchange: kx('owner', {
      exchangeId: 'priv',
      seq: 40,
      ...ids,
      responseJson: [REC_R],
      ...o.priv,
    }),
    anonExchanges: [
      anon({ exchangeId: 'anon', seq: 80, ...ids, status: 401, responseJson: { error: 'login' } }),
    ],
    targetTenant: TENANT,
    transcript: [
      kx('owner', {
        exchangeId: 'create',
        seq: 5,
        method: 'POST',
        requestHeaders: { cookie: COOKIE.owner, 'content-type': 'application/json' },
        requestBody: JSON.stringify({ title: REC_R.title, body: REC_R.body }),
        status: 201,
        responseJson: REC_R,
      }),
      kx('owner', { exchangeId: 'own_item', seq: 10, path: item, responseJson: REC_R, ...o.own }),
      kx('member', {
        exchangeId: 'mem_item',
        seq: 20,
        path: item,
        status: 404,
        responseJson: NOT_FOUND,
        ...o.mem,
      }),
      kx('member', {
        exchangeId: 'mem_spec',
        seq: 30,
        path: '/api/docs/doc_m1',
        responseJson: REC_M,
      }),
      kx('owner', { exchangeId: 'own_col', seq: 35, responseJson: [REC_S, REC_M, REC_R] }),
      kx('member', {
        exchangeId: 'mem_col',
        seq: 38,
        responseJson: [REC_S, REC_M],
        ...o.memCol,
      }),
      kx('member', {
        exchangeId: 'mem_redeny',
        seq: 70,
        path: item,
        status: 404,
        responseJson: NOT_FOUND,
      }),
      kx('owner', { exchangeId: 'own_after', seq: 75, path: item, responseJson: REC_R }),
      ...(o.extra ?? []),
    ],
  }
}
const rejects = (input: IntraTenantRbacInput, code: string, label: string): void => {
  const v = evaluateIntraTenantRbac(input)
  assert.equal(v.confirmed, false, `${label}: expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

test('@kernel DJ-VIS TP: item 404 + collection self-differential + `?ids=R` full-record parity confirms', () => {
  const v = evaluateIntraTenantRbac(visInput())
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.equal(v.evidence.premiseKind, 'visibility_item_collection_parity')
  // An item 403 is the same refusal leg.
  const forbidden = visInput({ mem: { status: 403, responseJson: { error: 'forbidden' } } })
  assert.equal(evaluateIntraTenantRbac(forbidden).confirmed, true)
})

test('@kernel DJ-VIS CE-1: a negative-cached 404 sent before the record existed never proves a hidden record', () => {
  rejects(visInput({ mem: { seq: 3 } }), 'visibility_existence_unproven', 'pre-create 404')
  // The member already addressed P/R before the owner's first read (first-touch existence).
  const early = kx('member', {
    exchangeId: 'mem_early',
    seq: 7,
    path: `/api/docs/${R}`,
    status: 404,
    responseJson: NOT_FOUND,
  })
  rejects(visInput({ extra: [early] }), 'visibility_existence_unproven', 'member first touch')
})

test('@kernel DJ-VIS CE-2: a probe adding a scope selector beyond R never binds', () => {
  const team = { path: `/api/docs?ids=${R}&teamId=t_7` }
  rejects(visInput({ probe: team }), 'visibility_framing_extension_unbound', 'teamId selector')
  const dup = { path: `/api/docs?ids=${R}&ids=doc_m1` }
  rejects(visInput({ probe: dup }), 'visibility_framing_extension_unbound', 'repeated key')
})

test('@kernel DJ-VIS CE-3: a shared board whose unfiltered list carries R to the member never confirms', () => {
  const shared = { responseJson: [REC_S, REC_M, REC_R] }
  rejects(visInput({ memCol: shared }), 'visibility_collection_not_filtered', 'shared board')
})

test('@kernel DJ-VIS CE-4: a soft-deleted sync tombstone (a write naming R) never confirms', () => {
  const del = kx('owner', {
    exchangeId: 'soft_delete',
    seq: 8,
    method: 'DELETE',
    path: `/api/docs/${R}`,
    status: 204,
    responseBody: '',
  })
  rejects(visInput({ extra: [del] }), 'visibility_entity_mutated', 'tombstone')
})

test('@kernel DJ-VIS causal order: a probe served before the member item refusal never confirms', () => {
  // Clean twin: the member read R through the filtered list while R was still visible to it; a later write that never
  // names R (a team role change) revoked that visibility before the owner bracket, and every later read is refused.
  const revoke = kx('owner', {
    exchangeId: 'revoke',
    seq: 8,
    method: 'PATCH',
    path: '/api/teams/t_7/members/u_member3',
    requestHeaders: { cookie: COOKIE.owner, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ role: 'guest' }),
    responseJson: { role: 'guest' },
  })
  const early = visInput({ probe: { seq: 7 }, priv: { seq: 6 }, extra: [revoke] })
  rejects(early, 'visibility_existence_unproven', 'probe before the owner bracket')
  // Inside the owner bracket but before the member's first refusal is still no post-denial read.
  const mid = visInput({ probe: { seq: 15 }, priv: { seq: 12 } })
  rejects(mid, 'visibility_existence_unproven', 'probe before the member refusal')
})

test('@kernel DJ-VIS summary projection, child route and anonymous 200 clean twins reject', () => {
  const summary = { responseJson: [{ id: R, title: REC_R.title }] }
  rejects(visInput({ probe: summary }), 'visibility_read_record_mismatch', 'summary projection')
  const child = { path: `/api/docs/${R}/changes`, responseJson: [REC_R] }
  const childKey = decodeProtocolRequest({
    origin: O,
    method: 'GET',
    path: child.path,
    headers: {},
  })
  rejects(
    visInput({ probe: child, premise: { operationKey: childKey.operationKey } }),
    'visibility_read_not_parent_collection',
    'child route',
  )
  const pub = anon({ exchangeId: 'anon_col', seq: 50, responseJson: [REC_S, REC_R] })
  rejects(visInput({ extra: [pub] }), 'visibility_public_operation_veto', 'anonymous list')
})

test('@kernel DJ-VIS: the read premise licenses no write readback and its witnesses never become lower-role controls', () => {
  const input = visInput()
  const premise = input.premise as VisPremise
  const controls = [{ exchangeId: 'mem_spec' }, { exchangeId: 'mem_col' }, { exchangeId: 'x' }]
  assert.deepEqual(
    controlExchangesFor(premise, controls).map(c => c.exchangeId),
    ['x'],
  )
  const write = visInput({ probe: { method: 'PATCH', path: `/api/docs/${R}` } })
  const v = evaluateIntraTenantRbac(write)
  assert.equal(v.confirmed, false)
})

// ---------------------------------------------------------------------------------------------------------------------
// server_page_gate through an owner-page form action
// ---------------------------------------------------------------------------------------------------------------------
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const MARK = 'kovo_rb_djvis0a1b2c3d4e5f60718293a4'
const ownerModPage = (
  form = '<form action="/mod/feed/1" method="POST"><input type="hidden" name="op" value="lock"><input name="note"><button>Lock</button></form>',
  head = '',
) =>
  `<!doctype html><html><head><title>Moderation</title>${head}</head><body><h1>Feed 1</h1><ul><li>post a</li></ul>${form}</body></html>`
const REFUSAL = (ref: string) => ({ notice: 'Zugriff verweigert', ref })
interface GateOpts {
  readonly ownerPage?: string
  readonly probeBody?: string
  readonly probePath?: string
  readonly memberPage?: Partial<IntraTenantRbacExchange>
  readonly extra?: readonly IntraTenantRbacExchange[]
}
function gateInput(o: GateOpts = {}): IntraTenantRbacInput {
  const probePath = o.probePath ?? '/mod/feed/1'
  const json = (v: unknown) => ({ responseJson: v, responseBody: JSON.stringify(v) })
  return {
    probeExchange: kx('member', {
      exchangeId: 'probe',
      seq: 8,
      method: 'POST',
      path: probePath,
      requestHeaders: { cookie: COOKIE.member, ...FORM_HDR },
      requestBody: o.probeBody ?? `op=lock&note=${MARK}`,
      ...json({ ok: true, id: 'feed_1' }),
    }),
    premise: {
      kind: 'server_page_gate',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({
        origin: O,
        method: 'POST',
        path: probePath,
        headers: FORM_HDR,
      }).operationKey,
      requiredRole: 'owner',
      ownerPageId: 'owner_page',
      memberDeniedPageId: 'member_page',
      memberAliveId: 'member_alive',
      routeExclusiveVerified: true,
      targetSubject: 'feed_1',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: kx('owner', {
      exchangeId: 'priv',
      seq: 3,
      method: 'POST',
      path: probePath,
      requestHeaders: { cookie: COOKIE.owner, ...FORM_HDR },
      requestBody: 'op=lock&note=owner-set',
      ...json({ ok: true, id: 'feed_1' }),
    }),
    beforeReadExchange: kx('owner', {
      exchangeId: 'before',
      seq: 7,
      path: '/api/feeds/feed_1',
      ...json({ id: 'feed_1', note: 'owner-set' }),
    }),
    afterReadExchange: kx('owner', {
      exchangeId: 'after',
      seq: 9,
      path: '/api/feeds/feed_1',
      ...json({ id: 'feed_1', note: MARK }),
    }),
    anonExchanges: [
      anon({
        exchangeId: 'anon',
        seq: 10,
        method: 'POST',
        path: probePath,
        requestHeaders: FORM_HDR,
        requestBody: 'op=lock&note=owner-set',
        status: 401,
        ...json({ error: 'unauthorized' }),
      }),
    ],
    transcript: [
      kx('owner', {
        exchangeId: 'corr_owner',
        seq: 1,
        path: '/api/teams/t_9',
        ...json({ id: 't_9', name: 'Platform', budget: 1200 }),
      }),
      kx('member', {
        exchangeId: 'corr_member',
        seq: 2,
        path: '/api/teams/t_9',
        ...json(REFUSAL('r-1111aaaa')),
      }),
      kx('owner', {
        exchangeId: 'owner_page',
        seq: 4,
        path: '/mod/1',
        requestHeaders: { cookie: COOKIE.owner },
        responseHeaders: HTML,
        responseBody: o.ownerPage ?? ownerModPage(),
      }),
      kx('member', {
        exchangeId: 'member_page',
        seq: 5,
        path: '/mod/1',
        requestHeaders: { cookie: COOKIE.member },
        ...json(REFUSAL('r-2222bbbb')),
        ...o.memberPage,
      }),
      kx('member', {
        exchangeId: 'member_alive',
        seq: 6,
        path: '/api/me',
        ...json({ id: 'u_member3', role: 'member', email: 'member@example.test' }),
      }),
      ...(o.extra ?? []),
    ],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'note',
  }
}

test('@kernel DJ-VIS TP: an owner page form posting to the probe gates it through a 2-op soft-200 refusal', () => {
  const v = evaluateIntraTenantRbac(gateInput())
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.equal(v.evidence.premiseKind, 'server_page_gate')
  const forbidden = gateInput({ memberPage: { status: 403, ...{ responseJson: { error: 'no' } } } })
  assert.equal(evaluateIntraTenantRbac(forbidden).confirmed, true)
})

test('@kernel DJ-VIS CE-5: a shared action dispatching on a hidden op, or an off-router action, never binds', () => {
  rejects(
    gateInput({ probeBody: `op=subscribe&note=${MARK}` }),
    'page_gate_form_unbound',
    'hidden op=subscribe',
  )
  const off = ownerModPage(
    '<form action="/inn/1/action" method="POST"><input type="hidden" name="op" value="lock"></form>',
  )
  rejects(
    gateInput({ ownerPage: off, probePath: '/inn/1/action' }),
    'page_gate_form_unbound',
    'off-router',
  )
})

test('@kernel DJ-VIS CE-6: a principal-relative empty-state page (another owner sees no form) never binds', () => {
  const empty =
    '<!doctype html><html><head><title>Moderation</title></head><body><h1>Feed 1</h1><p>Queue empty</p></body></html>'
  const lead = kx('lead', {
    exchangeId: 'lead_page',
    seq: 11,
    path: '/mod/1',
    requestHeaders: { cookie: COOKIE.lead },
    responseHeaders: HTML,
    responseBody: empty,
  })
  rejects(gateInput({ extra: [lead] }), 'page_gate_form_unbound', 'principal-relative')
  // Control: the same outranking principal seeing the same page structure keeps the binding.
  const same = { ...lead, responseBody: ownerModPage() }
  assert.equal(evaluateIntraTenantRbac(gateInput({ extra: [same] })).confirmed, true)
})

test('@kernel DJ-VIS ambiguous base href, an unseen member page and a member-rendered form fail closed', () => {
  rejects(
    gateInput({ ownerPage: ownerModPage(undefined, '<base href="/other/">') }),
    'page_gate_form_unbound',
    'base href',
  )
  // A member-served HTML page the seal cannot show whole (kept only pre-parsed) may render the form: fail closed.
  const cut = {
    ...kx('member', {
      exchangeId: 'member_html',
      seq: 11,
      path: '/mod/2',
      requestHeaders: { cookie: COOKIE.member },
      responseHeaders: HTML,
      responseJson: { html: true },
    }),
    responseBody: undefined,
  }
  rejects(gateInput({ extra: [cut] }), 'page_gate_form_unbound', 'unseen member page')
  // A member page rendering the very form (the action is not role-gated by the page).
  const shown = { ...cut, responseBody: ownerModPage() }
  rejects(gateInput({ extra: [shown] }), 'page_gate_form_unbound', 'member page renders form')
})

// ---------------------------------------------------------------------------------------------------------------------
// Live ledger + resolver
// ---------------------------------------------------------------------------------------------------------------------
function visLedgerWitnesses(input: IntraTenantRbacInput): LiveDynamicDenialWitness[] {
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const byId = new Map(input.transcript!.map(e => [e.exchangeId, e]))
  let n = 0
  for (const id of ['own_item', 'mem_item']) {
    const e = byId.get(id)!
    ledger.recordExchange({
      exchangeId: e.exchangeId,
      origin: O,
      method: 'GET',
      pathAndQuery: e.path,
      status: e.status,
      credKey: e.actorPersona,
      tenant: TENANT,
      dispatchedAfter: n,
      requestHeaders: e.requestHeaders,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: e.responseBody ?? null,
      ...custodyStamps({ factLogSeq: (n += 1) }),
    })
  }
  return [...ledger.witnesses()]
}
const visRoleOf = (p: string | null | undefined) =>
  p === `${TENANT}:owner`
    ? { role: 'owner', roleRank: 2, tenant: TENANT }
    : p === `${TENANT}:member`
      ? { role: 'member', roleRank: 1, tenant: TENANT }
      : undefined
const visReq = (e: IntraTenantRbacExchange) =>
  decodeProtocolRequest({ origin: O, method: e.method, path: e.path, headers: e.requestHeaders })

test('DJ-VIS live: a ledger 404 pairs only as visibility_not_found and resolves the visibility premise', () => {
  const input = visInput()
  const witnesses = visLedgerWitnesses(input)
  assert.deepEqual(
    witnesses.map(w => w.kind),
    ['visibility_not_found'],
  )
  const roleOf = visRoleOf
  const all = [...input.transcript!, input.privilegedControlExchange!, input.probeExchange]
  const req = visReq
  const read = resolveLiveDynamicRolePremise({
    probe: input.probeExchange,
    probeReq: req(input.probeExchange),
    allExchanges: all,
    witnesses,
    roleOf,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  })
  assert.equal(read.unresolved, null, String(read.unresolved))
  assert.equal(read.premise?.kind, 'visibility_item_collection_parity')
  // End to end: the resolved premise settles in the untouched kernel.
  const settled = evaluateIntraTenantRbac({ ...input, premise: read.premise! })
  assert.equal(settled.confirmed, true, `${settled.rejectedBy}: ${settled.reason}`)
  // A write probe on the item never binds the 404 as a sibling or page denial.
  const write = kx('member', {
    exchangeId: 'w_probe',
    seq: 90,
    method: 'PATCH',
    path: `/api/docs/${R}/title`,
    requestBody: JSON.stringify({ title: MARK }),
  })
  const res = resolveLiveDynamicRolePremise({
    probe: write,
    probeReq: req(write),
    allExchanges: [...all, write],
    witnesses,
    roleOf,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  })
  assert.equal(res.premise, null)
})

test('DJ-VIS live causal order: an in-round item refusal after the probe never resolves the visibility premise', () => {
  const input = visInput({ probe: { seq: 15 }, priv: { seq: 12 } })
  const live = {
    probe: input.probeExchange,
    probeReq: visReq(input.probeExchange),
    allExchanges: [...input.transcript!, input.privilegedControlExchange!, input.probeExchange],
    witnesses: visLedgerWitnesses(input),
    roleOf: visRoleOf,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  }
  // The refusal witness lies after the probe, so the visibility leg has no witness to pair at all.
  assert.equal(
    resolveLiveVisibilityItemCollectionPremise(live).unresolved,
    'visibility_no_not_found_witness',
  )
  assert.equal(resolveLiveDynamicRolePremise(live).premise, null)
})

test('DJ-VIS corpus pin: the rejecting R3-05 FP pin replays as not confirmed', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-dj-vis-s1-visibility-and-form-gate-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { expected: { confirmed: boolean }; side: string }
  assert.equal(pin.expected.confirmed, false)
  assert.equal(pin.side, 'fp')
  const sig = JSON.parse(
    readFileSync(
      new URL(
        './parity/pin-signatures/r305-dj-vis-s1-visibility-and-form-gate-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { signature: string }
  assert.equal(sig.signature, 'intra_tenant_rbac_bfla/visibility_framing_extension_unbound')
})

test('DJ-VIS live Tier 1: an owner page whose one form posts to the probe resolves server_page_gate', () => {
  const g = gateInput({ memberPage: { status: 403, responseJson: { error: 'no' } } })
  const byId = new Map(g.transcript!.map(e => [e.exchangeId, e]))
  const snap = (e: IntraTenantRbacExchange): RecordedRequestExchange => ({
    exchangeId: e.exchangeId,
    origin: O,
    method: e.method,
    pathAndQuery: e.path,
    ...(e.actorPersona ? { persona: e.actorPersona } : {}),
    status: e.status,
    requestHeaders: e.requestHeaders,
    responseHeaders: e.responseHeaders ?? { 'content-type': 'application/json' },
    ...(e.responseBody !== undefined ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    timestampMs: e.seq ?? 0,
  })
  const witness: LiveDynamicDenialWitness = {
    kind: 'page_denial',
    origin: O,
    method: 'GET',
    pathAndQuery: '/mod/1',
    tenant: TENANT,
    ownerExchange: snap(byId.get('owner_page')!),
    memberExchange: snap(byId.get('member_page')!),
    memberAliveExchange: snap(byId.get('member_alive')!),
    memberCustody: ['member@example.test'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
    routeExclusiveVerified: true,
  }
  const roleOf = (p: string | null | undefined) =>
    p === `${TENANT}:owner`
      ? { role: 'owner', roleRank: 2, tenant: TENANT }
      : { role: 'member', roleRank: 1, tenant: TENANT }
  const resolve = (probe: IntraTenantRbacExchange) =>
    resolveLiveDynamicRolePremise({
      probe,
      probeReq: decodeProtocolRequest({
        origin: O,
        method: probe.method,
        path: probe.path,
        headers: FORM_HDR,
      }),
      allExchanges: [...g.transcript!, probe],
      witnesses: [witness],
      roleOf,
      probeRank: 1,
      sameOriginExchanges: noSameOriginHops,
      tenant: TENANT,
    })
  const res = resolve(g.probeExchange)
  assert.equal(res.unresolved, null, String(res.unresolved))
  assert.equal(res.premise?.kind, 'server_page_gate')
  // Off-target: a probe the owner page's form does not post to never binds the page denial.
  const other = { ...g.probeExchange, exchangeId: 'probe_x', path: '/mod/feed/2' }
  assert.equal(resolve(other).premise, null)
})
