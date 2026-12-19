/**
 * C60-1FILE-RBAC-PRINCIPAL: `intra-tenant-rbac-principal.ts` reads principal-read response bodies and the guarded-`401`
 * window order only through a sealed `EvidenceView`. A complete raw-wire read anchors as before. A pre-parsed-only
 * (lossy) body, a truncated envelope, or a peer body that repeats a JSON key is unseen and fails closed. An exchange the
 * view cannot place counts as inside the `401` window.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  guarded401DenialGap,
  principalSelfIdentity,
  principalShadow,
} from '../src/server/kernel/oracles/intra-tenant-rbac-principal.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const CUSTODY = ['member@example.test']
const EXCLUDED = ['org-a']
const MEMBER_ME = '{"id":"u_member3","role":"member","email":"member@example.test"}'
const OWNER_ME = '{"id":"u_owner1","email":"owner@example.test"}'
/** The owner's wire body repeats `email`; a last-wins fold shows only the owner's own address. */
const OWNER_ME_REPEATED =
  '{"id":"u_owner1","email":"member@example.test","email":"owner@example.test"}'

type Row = Partial<RawFactExchangeInput> & {
  readonly exchangeId: string
  readonly seq: number
  readonly actor: 'member' | 'owner'
}
function graph(rows: readonly Row[]): readonly FactExchange[] {
  return buildEvidenceFactGraph({
    exchanges: rows.map(({ actor, ...r }) => ({
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      actorPersona: `org-a:${actor}`,
      tenant: 'org-a',
      requestHeaders: { cookie: `sid=c60-${actor}` },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      ...r,
    })),
  }).exchanges
}
const byId = (all: readonly FactExchange[], id: string): FactExchange =>
  all.find(f => f.exchangeId === id)!
const selfOf = (member: Partial<Row>, owner: Partial<Row> | null) => {
  const all = graph([
    { exchangeId: 'member_me', seq: 1, actor: 'member', ...member },
    ...(owner ? [{ exchangeId: 'owner_me', seq: 2, actor: 'owner' as const, ...owner }] : []),
  ])
  return principalSelfIdentity(byId(all, 'member_me'), all, CUSTODY, EXCLUDED)
}

test('@kernel c60 rbac-principal: complete raw-wire principal reads anchor (custody-only and differential)', () => {
  const solo = selfOf({ responseBody: MEMBER_ME }, null)
  assert.ok(solo.kind === 'anchored' && solo.mode === 'custody_only', JSON.stringify(solo))
  const diff = selfOf({ responseBody: MEMBER_ME }, { responseBody: OWNER_ME })
  assert.ok(diff.kind === 'anchored' && diff.mode === 'differential', JSON.stringify(diff))
  assert.ok(diff.ids.has('u_member3') && diff.anchors.has('member@example.test'))
})

test('@kernel c60 rbac-principal: lossy, truncated or repeated-key bodies are unseen and fail closed', () => {
  const unseen = { kind: 'unanchored', reason: 'response_undecodable' }
  const lossyOwn = { responseJson: JSON.parse(MEMBER_ME) as unknown }
  assert.deepEqual(selfOf(lossyOwn, null), unseen, 'pre-parsed-only own read')
  const lossyPeer = { responseJson: JSON.parse(OWNER_ME) as unknown }
  assert.deepEqual(selfOf({ responseBody: MEMBER_ME }, lossyPeer), unseen, 'pre-parsed-only peer')
  const cut = { 'content-type': 'application/json', 'content-length': '9' }
  const truncated = { responseBody: MEMBER_ME, responseHeaders: cut }
  assert.deepEqual(selfOf(truncated, null), unseen, 'declared length != wire bytes')
  // The repeated key hides the member's anchor in the peer: a fold would call it injective.
  const repeated = selfOf({ responseBody: MEMBER_ME }, { responseBody: OWNER_ME_REPEATED })
  assert.deepEqual(repeated, unseen, 'repeated-key peer body')
})

test('@kernel c60 rbac-principal: shadow is empty only for no body, null for an unseen own read', () => {
  const shadow = (member: Partial<Row>) => {
    const all = graph([
      { exchangeId: 'member_me', seq: 1, actor: 'member', ...member },
      { exchangeId: 'owner_me', seq: 2, actor: 'owner', responseBody: OWNER_ME },
    ])
    return principalShadow(byId(all, 'member_me'), all, EXCLUDED)
  }
  assert.deepEqual(shadow({}), new Set(), 'no body carries no field')
  assert.equal(shadow({ responseJson: { id: 'u_member3' } }), null, 'lossy own read')
  assert.ok(shadow({ responseBody: MEMBER_ME })?.has('u_member3'))
  // R3-05 review: custody decoded a framed non-JSON wire; one opaque markup text leaf would drop `u_member3`.
  const framed = {
    responseBody: '0:["$@1"]\n1:{"id":"u_member3"}\n',
    responseHeaders: { 'content-type': 'text/x-component' },
    responseJson: { id: 'u_member3' },
  }
  assert.equal(shadow(framed), null, 'host-decoded record the wire cannot reproduce')
  assert.deepEqual(selfOf(framed, null), { kind: 'unanchored', reason: 'response_undecodable' })
})

test('@kernel c60 rbac-principal: a host-decoded self read on a framed wire rejects (R3-05 review)', () => {
  const framed = '0:["$@1"]\n1:{"project":"p_ops_17","owner":"u_member3"}\n'
  const read = (body: string, json?: unknown): Partial<IntraTenantRbacExchange> => ({
    responseBody: body,
    ...(json === undefined ? {} : { responseJson: json }),
  })
  const v = corpusVerdictWith(
    { owner_me: { responseBody: OWNER_ME } },
    read(framed, { project: 'p_ops_17', owner: 'u_member3' }),
  )
  assert.equal(v.confirmed, false, v.reason)
  const plain = corpusVerdictWith(
    { owner_me: { responseBody: OWNER_ME } },
    read('{"project":"p_ops_17","owner":"u_member3"}'),
  )
  assert.equal(plain.confirmed, false, 'the plain JSON self read already scopes the probe to self')
})

/** Owner allow, member wire 401, member alive read and member 2xx probe on one host timeline. */
function window401(extra: readonly Row[], alive: Partial<Row> = {}) {
  const all = graph([
    { exchangeId: 'own', seq: 1, actor: 'owner', pathAndQuery: '/api/admin', responseBody: '{}' },
    { exchangeId: 'mem', seq: 2, actor: 'member', pathAndQuery: '/api/admin', status: 401 },
    { exchangeId: 'alive', seq: 3, actor: 'member', responseBody: MEMBER_ME, ...alive },
    {
      exchangeId: 'pf',
      seq: 5,
      actor: 'member',
      method: 'PUT',
      pathAndQuery: '/api/admin',
      responseBody: '{}',
    },
    ...extra,
  ])
  const at = (id: string) => byId(all, id)
  return guarded401DenialGap(at('own'), at('mem'), at('alive'), at('pf'), all)
}

test('@kernel c60 rbac-principal: guarded 401 order and window come from the sealed view', () => {
  assert.equal(window401([]), null, 'clean ordered window')
  assert.match(window401([], { seq: 1 }) ?? '', /^\(c\)/, 'alive before the 401')
  const write = { actor: 'member' as const, method: 'POST', pathAndQuery: '/api/session' }
  assert.match(window401([{ exchangeId: 'w', seq: 4, ...write }]) ?? '', /^\(e\)/)
  assert.equal(window401([{ exchangeId: 'w', seq: 6, ...write }]), null, 'after the probe')
  // A host-stamped arm among unstamped ones cannot be placed: it may sit inside the window.
  const stamped = { exchangeId: 'w', seq: 6, ...write, sentOrder: 1, doneOrder: 2 }
  assert.match(window401([stamped]) ?? '', /^\(e\)/, 'unplaceable arm keeps the veto')
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
const CASE_ID = 'r305-c60-rbac-principal-lossy-body-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly exchanges: readonly CorpusExchange[] }
const PREMISE: IntraTenantRolePremise = {
  kind: 'dynamic_sibling_denial',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: 'DELETE /api/project/p_ops_17/cache',
  requiredRole: 'owner',
  scope: 'same_owner_entity',
  ownerSibId: 'owner_sib',
  memberSibId: 'member_sib',
  memberAliveId: 'member_alive',
  sibEffectRank: 1,
  probeEffectRank: 2,
  entityId: 'p_ops_17',
  actorSubject: 'u_member3',
  actorCustody: CUSTODY,
}
/** Evaluates the corpus transcript with `edit` applied to the named exchanges. */
function corpusVerdict(edit: Readonly<Record<string, Partial<IntraTenantRbacExchange>>>) {
  return corpusVerdictWith(edit, null)
}
/** A member same-credential id-free `GET /api/workspace` read recorded right after the owner's `/api/me`. */
const MEMBER_WS: CorpusExchange = {
  id: 'member_ws',
  method: 'GET',
  pathAndQuery: '/api/workspace',
  persona: 'member_a',
  status: 200,
  body: '',
}
/** `corpusVerdict` plus, when `ws` is given, the `MEMBER_WS` read (framed `text/x-component` wire) with `ws` applied. */
function corpusVerdictWith(
  edit: Readonly<Record<string, Partial<IntraTenantRbacExchange>>>,
  ws: Partial<IntraTenantRbacExchange> | null,
) {
  const at0 = corpus.exchanges.findIndex(e => e.id === 'owner_me') + 1
  const rows = ws
    ? [...corpus.exchanges.slice(0, at0), MEMBER_WS, ...corpus.exchanges.slice(at0)]
    : corpus.exchanges
  const edits: Readonly<Record<string, Partial<IntraTenantRbacExchange>>> = ws
    ? { ...edit, member_ws: { responseHeaders: { 'content-type': 'text/x-component' }, ...ws } }
    : edit
  const ex = rows.map((e, i): IntraTenantRbacExchange => {
    const role = e.persona === null ? null : e.persona.split('_')[0]!
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: role === null ? {} : { cookie: `sid=c32-${role}-session` },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: e.body,
      actorPersona: e.persona,
      actorTenant: role === null ? null : 'org-a',
      actorRole: role,
      ...edits[e.id],
    }
  })
  const at = (id: string) => ex.find(e => e.exchangeId === id)!
  const res = evaluateIntraTenantRbac({
    probeExchange: at('prb'),
    premise: PREMISE,
    privilegedControlExchange: at('priv'),
    beforeReadExchange: at('before'),
    afterReadExchange: at('after'),
    anonExchanges: [at('anon')],
    transcript: ex.filter(e => !['prb', 'priv', 'before', 'after', 'anon'].includes(e.exchangeId)),
    targetTenant: 'org-a',
  })
  return { confirmed: res.confirmed, rejectedBy: res.rejectedBy, reason: res.reason }
}

test('@kernel c60 rbac-principal: corpus FP rejects; its clean twin confirms; a lossy memberAlive rejects', () => {
  const fp = corpusVerdict({})
  assert.equal(fp.confirmed, false, fp.reason)
  assert.equal(fp.rejectedBy, 'sibling_entity_not_bound_by_probe', fp.reason)
  const twin = corpusVerdict({ owner_me: { responseBody: OWNER_ME } })
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
  const lossy = corpusVerdict({
    owner_me: { responseBody: OWNER_ME },
    member_alive: { responseBody: undefined, responseJson: JSON.parse(MEMBER_ME) as unknown },
  })
  assert.equal(lossy.confirmed, false, 'pre-parsed-only memberAlive never anchors')
})
