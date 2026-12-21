/**
 * FIX-C10V9-RBAC-SERIAL-ID-AND-HTML-ALIVE (@kernel, hermetic, <5s): intra-tenant RBAC premises.
 *  - Single-digit serial ids: one positive digit (`1`-`9`) is an eligible entity / primary id on the kernel and the host
 *    resolver alike (`isSerialEntityId`); `0` and a one-char non-digit never bind, and the actor's own single-digit id
 *    stays self (0 FP).
 *  - Custody-anchored 2-read HTML `memberAlive` (c68 W1 parity): an id-free markup self read anchors the actor only when
 *    its custody leaf is differential (a distinct principal's read of the page never shows it), stable (a second
 *    same-credential read repeats it at the same leaf path) and the actor's own record id is bound by another
 *    same-credential read. A single read, a nonce-only diff, a shared-chrome anchor, a peerless page or an unbound own
 *    record all reject.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-rbac-zero-id-and-nonce-html-alive-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  collectCollectionItemPrimaryIds,
  isSerialEntityId,
} from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { inputWithWireText, withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1'
const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const OWNER_HDR = { cookie: 'sid=c10v9-owner' }
const MEMBER_HDR = { cookie: 'sid=c10v9-member' }
const MEMBER_EMAIL = 'member@example.test'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
type SiblingPremise = Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>

const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })

/** SSR account page: per-read nonce attribute plus the viewer's rendered identity. */
const accountPage = (viewer: string, nonce: string, shared = ''): string =>
  `<html><head><meta name="csrf-token" content="${nonce}"></head><body><main><h1>Account</h1>` +
  `<dl><dt>Email</dt><dd>${viewer}</dd></dl>${shared}</main></body></html>`
type PageIn = Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'responseBody'>
const PAGE = { method: 'GET', path: '/account', status: 200, responseHeaders: HTML } as const
const memberPage = (o: PageIn): IntraTenantRbacExchange => ex({ ...PAGE, ...o })
const ownerPage = (o: PageIn): IntraTenantRbacExchange => ownerEx({ ...PAGE, ...o })

/** The fact graph's operation key for `x` (a numeric serial segment is templated `:id`). */
const operationKeyOf = (x: IntraTenantRbacExchange): string =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: x.exchangeId,
        seq: 0,
        origin: x.origin,
        method: x.method,
        pathAndQuery: x.path,
        status: x.status,
      },
    ],
  }).exchanges[0]!.operationKey

interface Opts {
  readonly entity?: string
  readonly memberAlive?: IntraTenantRbacExchange
  readonly extra?: readonly IntraTenantRbacExchange[]
  readonly premise?: Partial<SiblingPremise>
}

/** A member denied `PUT /api/project/E` (owner served it) deletes `/api/project/E/cache` (write-ancestor tier). */
function input(o: Opts = {}): IntraTenantRbacInput {
  const e = o.entity ?? '7'
  const target = `/api/project/${e}/cache`
  const sibPath = `/api/project/${e}`
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 10,
    method: 'PUT',
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 200,
    responseJson: { id: e, name: 'ops' },
  })
  const memberSib = ex({
    exchangeId: 'member_sib',
    seq: 20,
    method: 'PUT',
    path: sibPath,
    requestBody: { name: 'ops' },
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive =
    o.memberAlive ??
    ex({
      exchangeId: 'member_alive',
      seq: 30,
      method: 'GET',
      path: '/api/me',
      status: 200,
      responseJson: { id: 'u_member3', role: 'member', email: MEMBER_EMAIL },
    })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 50,
    method: 'GET',
    path: target,
    status: 200,
    responseJson: { id: 'cache_17', project: e, entries: 3 },
  })
  const anon = anonEx({ exchangeId: 'anon', seq: 60, method: 'DELETE', path: target, status: 401 })
  const probe = ex({
    exchangeId: 'probe',
    seq: 70,
    method: 'DELETE',
    path: target,
    status: 200,
    responseJson: { deleted: true },
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 80,
    method: 'GET',
    path: target,
    status: 404,
    responseJson: { error: 'not_found' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: operationKeyOf(probe),
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: memberAlive.exchangeId,
      sibEffectRank: 1,
      probeEffectRank: 2,
      entityId: e,
      actorSubject: 'u_member3',
      actorCustody: [MEMBER_EMAIL],
      ...o.premise,
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [ownerSib, memberSib, memberAlive, ...(o.extra ?? [])],
    targetTenant: 'org-a',
  }
}

const verdict = (i: IntraTenantRbacInput) => {
  const r = evaluateIntraTenantRbac(i)
  return { confirmed: r.confirmed, rejectedBy: r.rejectedBy, reason: r.reason }
}
const UNBOUND = [false, 'sibling_entity_not_bound_by_probe']

test('@kernel c10v9 isSerialEntityId: one positive digit binds; 0 and one-char non-digits never do', () => {
  for (const id of ['1', '7', '9', '10', 'ab', 'u_member3', 'x'.repeat(128)])
    assert.equal(isSerialEntityId(id), true, id)
  for (const id of ['', '0', 'a', '-', ' ', 'x'.repeat(129)])
    assert.equal(isSerialEntityId(id), false, id)
  assert.deepEqual(
    [
      ...collectCollectionItemPrimaryIds({
        items: [{ id: 3 }, { id: 0 }, { id: 'a' }, { node: { id: '9' } }],
      }),
    ],
    ['3', '9'],
  )
})

test('@kernel c10v9 single-digit serial entity E licenses the write-ancestor tier; 0 / one-char alpha reject', () => {
  const tp = verdict(input({ entity: '7' }))
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
  for (const entity of ['0', 'a']) {
    const fp = verdict(input({ entity }))
    assert.deepEqual([fp.confirmed, fp.rejectedBy], UNBOUND, entity)
  }
})

test("@kernel c10v9 the actor's own single-digit id stays self (alive row id or attested custody)", () => {
  const ownRow = ex({
    exchangeId: 'member_alive',
    seq: 30,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 7, role: 'member', email: MEMBER_EMAIL },
  })
  const viaRow = verdict(
    input({ entity: '7', memberAlive: ownRow, premise: { actorSubject: MEMBER_EMAIL } }),
  )
  const viaCustody = verdict(input({ entity: '7', premise: { actorCustody: [MEMBER_EMAIL, '7'] } }))
  // Both the alive row's own id `7` and single-digit attested custody `7` join the self set, so the owner's in-window
  // write on E names the actor itself.
  assert.deepEqual([viaRow.confirmed, viaRow.rejectedBy], [false, 'intervening_role_mutation'])
  assert.deepEqual(
    [viaCustody.confirmed, viaCustody.rejectedBy],
    [false, 'intervening_role_mutation'],
  )
})

/** Markup alive scenario: alive read + optional twin / peer / record-binding reads. */
function htmlAlive(o: {
  readonly twin?: string | null
  readonly peer?: string | null
  readonly aliveBody?: string
  readonly recordBinding?: boolean
}): IntraTenantRbacInput {
  const alive = memberPage({
    exchangeId: 'member_alive_html',
    seq: 30,
    responseBody: o.aliveBody ?? accountPage(MEMBER_EMAIL, 'n0nce1'),
  })
  const extra: IntraTenantRbacExchange[] = []
  if (o.twin !== null)
    extra.push(
      memberPage({
        exchangeId: 'member_twin',
        seq: 32,
        responseBody: o.twin ?? accountPage(MEMBER_EMAIL, 'n0nce2'),
      }),
    )
  if (o.peer !== null)
    extra.push(
      ownerPage({
        exchangeId: 'owner_page',
        seq: 34,
        responseBody: o.peer ?? accountPage('owner@example.test', 'n0nce3'),
      }),
    )
  if (o.recordBinding !== false)
    extra.push(
      ex({
        exchangeId: 'member_row',
        seq: 36,
        method: 'GET',
        path: '/api/members',
        status: 200,
        responseJson: { member: { id: 'u_member3', email: MEMBER_EMAIL } },
      }),
    )
  return input({ entity: '7', memberAlive: alive, extra, premise: { actorSubject: MEMBER_EMAIL } })
}

test('@kernel c10v9 custody-anchored 2-read stable differential HTML memberAlive anchors the actor (TP)', () => {
  const tp = verdict(htmlAlive({}))
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
})

test('@kernel c10v9 HTML memberAlive fails closed: single read, nonce-only diff, shared chrome, no peer, no row', () => {
  const cases: ReadonlyArray<readonly [string, Parameters<typeof htmlAlive>[0]]> = [
    ['single_read', { twin: null }],
    ['no_peer', { peer: null }],
    ['unbound_own_record', { recordBinding: false }],
    // Nonce-only diff: no custody value rendered, the two member reads differ only by their CSRF nonce.
    [
      'nonce_only',
      {
        aliveBody: accountPage('Member', 'n0nce1'),
        twin: accountPage('Member', 'n0nce2'),
        peer: accountPage('Owner', 'n0nce3'),
      },
    ],
    // The anchor renders once (flash): the twin carries only another nonce at that path.
    ['unstable_anchor', { twin: accountPage('Member', 'n0nce2') }],
    // Shared chrome: every viewer sees the member's address (member list), so it never anchors the actor.
    [
      'shared_chrome',
      {
        aliveBody: accountPage('Member', 'n0nce1', `<ul><li>${MEMBER_EMAIL}</li></ul>`),
        twin: accountPage('Member', 'n0nce2', `<ul><li>${MEMBER_EMAIL}</li></ul>`),
        peer: accountPage('Owner', 'n0nce3', `<ul><li>${MEMBER_EMAIL}</li></ul>`),
      },
    ],
  ]
  for (const [name, o] of cases) {
    const fp = verdict(htmlAlive(o))
    assert.deepEqual([fp.confirmed, fp.rejectedBy], UNBOUND, name)
  }
})

// Host resolver parity (`resolveLiveDynamicRolePremise`): the same gates decide the premise the kernel re-validates.
const H_ORIGIN = 'http://127.0.0.1:4100'
const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: H_ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: { ok: true },
  timestampMs: 1,
  ...over,
})
const roundEx = (
  id: string,
  persona: string,
  seq: number,
  body: string,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: H_ORIGIN,
  method: 'GET',
  path: '/account',
  requestHeaders: { cookie: `sid=${persona}` },
  status: 200,
  responseHeaders: HTML,
  responseBody: body,
  actorPersona: persona,
  actorTenant: 'tenant-a',
  actorRole: persona,
})
function hostResolve(
  entity: string,
  alive: RecordedRequestExchange,
  round: readonly IntraTenantRbacExchange[],
) {
  const probe: IntraTenantRbacExchange = {
    exchangeId: 'probe',
    origin: H_ORIGIN,
    method: 'POST',
    path: `${entity}/archive`,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{}',
    status: 200,
    responseJson: { ok: true },
    actorPersona: 'member',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    seq: 10,
  }
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: H_ORIGIN,
    method: 'GET',
    pathAndQuery: entity,
    tenant: 'tenant-a',
    ownerExchange: rec('w-owner', 'owner', { pathAndQuery: entity, responseJson: { name: 's' } }),
    memberExchange: rec('w-member', 'member', {
      pathAndQuery: entity,
      status: 403,
      responseJson: { error: 'forbidden' },
    }),
    memberAliveExchange: alive,
    memberCustody: ['member@tenant-a.test'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
  return resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: H_ORIGIN,
      method: probe.method,
      path: probe.path,
      headers: { 'content-type': 'application/json' },
      body: probe.requestBody,
    }),
    allExchanges: [...round, probe],
    witnesses: [witness],
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 1, tenant: 'tenant-a' }
        : p === 'member'
          ? { role: 'member', roleRank: 0, tenant: 'tenant-a' }
          : undefined,
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })
}
const jsonAlive = rec('w-alive', 'member', {
  pathAndQuery: '/api/me',
  responseJson: { id: 'u_member_7', email: 'member@tenant-a.test' },
})
const htmlAliveRec = rec('w-alive', 'member', {
  pathAndQuery: '/account',
  responseHeaders: HTML,
  responseJson: undefined,
  responseBody: accountPage('member@tenant-a.test', 'n0nce1'),
})

test('c10v9 host resolver: single-digit serial sibling ids resolve; 0 and one-char alpha never bind', () => {
  const ok = hostResolve('/api/projects/7', jsonAlive, [])
  assert.equal(ok.unresolved, null, String(ok.unresolved))
  assert.equal(ok.premise?.kind === 'dynamic_sibling_denial' && ok.premise.entityId, '7')
  for (const e of ['/api/projects/0', '/api/projects/a'])
    assert.equal(hostResolve(e, jsonAlive, []).unresolved, 'sibling_entity_id_ineligible', e)
})

test('c10v9 host resolver: 2-read stable differential HTML memberAlive anchors; single read / nonce-only fail closed', () => {
  const twin = roundEx('r-twin', 'member', 2, accountPage('member@tenant-a.test', 'n0nce2'))
  const peer = roundEx('r-peer', 'owner', 3, accountPage('owner@tenant-a.test', 'n0nce3'))
  const ok = hostResolve('/api/projects/prj_8f3a2c91', htmlAliveRec, [twin, peer])
  assert.equal(ok.unresolved, null, String(ok.unresolved))
  assert.equal(
    ok.premise && 'actorSubject' in ok.premise && ok.premise.actorSubject,
    'member@tenant-a.test',
  )
  const single = hostResolve('/api/projects/prj_8f3a2c91', htmlAliveRec, [peer])
  assert.equal(single.unresolved, 'missing_actor_subject')
  const nonceOnly = hostResolve(
    '/api/projects/prj_8f3a2c91',
    { ...htmlAliveRec, responseBody: accountPage('Member', 'n0nce1') },
    [roundEx('r-twin', 'member', 2, accountPage('Member', 'n0nce2')), peer],
  )
  assert.equal(nonceOnly.unresolved, 'missing_actor_subject')
})

test('@kernel c10v9 R3-05 corpus pin: id 0, one-char alpha and single-read / nonce-only HTML alive all reject', () => {
  const doc = JSON.parse(
    readFileSync(join(CORPUS_DIR, 'r305-rbac-zero-id-and-nonce-html-alive-fp.json'), 'utf8'),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: ReadonlyArray<{
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }>
  }
  assert.deepEqual([doc.side, doc.expected.confirmed], ['fp', false])
  const fps = doc.c32Pins.filter(p => p.side === 'fp').map(p => p.id)
  for (const want of [
    'fp-zero-serial-entity-id',
    'fp-one-char-alpha-entity-id',
    'fp-single-read-nonce-only-html-alive',
  ])
    assert.ok(fps.includes(want), want)
  assert.ok(
    doc.c32Pins.some(p => p.side === 'tp'),
    'needs a clean twin',
  )
  for (const pin of doc.c32Pins) {
    const r = verdict(inputWithWireText(pin.input))
    if (pin.side === 'tp')
      assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy}: ${r.reason}`)
    else assert.deepEqual([r.confirmed, r.rejectedBy], [false, pin.expectedRejectedBy], pin.id)
  }
})

test('@kernel c10v9 R3-05 independent review corpus pin: echoed/shared recordBound, spoofed/redirect/framing-split peer, and serial mint reject', () => {
  const doc = JSON.parse(
    readFileSync(
      join(CORPUS_DIR, 'r305-review-c10v9-html-alive-echo-record-and-serial-mint-fp.json'),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: ReadonlyArray<{
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }>
  }
  assert.deepEqual([doc.side, doc.expected.confirmed], ['fp', false])
  assert.ok(doc.c32Pins.filter(p => p.side === 'fp').length >= 8)
  assert.ok(doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const r = verdict(inputWithWireText(pin.input))
    if (pin.side === 'tp')
      assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy}: ${r.reason}`)
    else assert.deepEqual([r.confirmed, r.rejectedBy], [false, pin.expectedRejectedBy], pin.id)
  }
})

test('@kernel c10v9 R3-05 review corpus pin: a cross-type serial-id write never masks the probe principal mint of E', () => {
  const doc = JSON.parse(
    readFileSync(
      join(CORPUS_DIR, 'r305-review-c10v9-cross-type-serial-write-masks-mint-fp.json'),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: ReadonlyArray<{
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }>
  }
  assert.deepEqual([doc.side, doc.expected.confirmed], ['fp', false])
  assert.ok(doc.c32Pins.some(p => p.id === 'fp-cross-type-serial-write-masks-member-mint'))
  assert.ok(doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const r = verdict(inputWithWireText(pin.input))
    if (pin.side === 'tp')
      assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy}: ${r.reason}`)
    else assert.deepEqual([r.confirmed, r.rejectedBy], [false, pin.expectedRejectedBy], pin.id)
  }
})

test("@kernel c10v9 another actor's write on E's sub-resource settles E provenance (not a cross-type collision)", () => {
  // The denied sibling is an id-free read, so the first event naming E is the owner's privileged write on
  // `/api/project/E/cache`: E's own resource subtree, which settles E as pre-existing (never the probe's mint).
  const base = input({ entity: '7' })
  const readSib = (o: IntraTenantRbacExchange, body: unknown): IntraTenantRbacExchange =>
    withWireText({ ...o, method: 'GET', requestBody: undefined, responseJson: body })
  const [ownerSib, memberSib, ...rest] = base.transcript ?? []
  const sib = verdict({
    ...base,
    premise: { ...(base.premise as SiblingPremise), sibEffectRank: 0 },
    transcript: [
      readSib(ownerSib!, { name: 'ops' }),
      readSib(memberSib!, { error: 'forbidden' }),
      ...rest,
    ],
  })
  assert.equal(sib.confirmed, true, `${sib.rejectedBy}: ${sib.reason}`)
})

test('@kernel c10v9 R3-05 independent review corpus pin: FK/non-REST/ancestor/cross-tenant writes and echoed user_id recordBound reject', () => {
  const doc = JSON.parse(
    readFileSync(
      join(CORPUS_DIR, 'r305-review-c10v9-serial-provenance-and-echo-record-fp.json'),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: ReadonlyArray<{
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }>
  }
  assert.deepEqual([doc.side, doc.expected.confirmed], ['fp', false])
  assert.ok(doc.c32Pins.filter(p => p.side === 'fp').length >= 6)
  assert.ok(doc.c32Pins.filter(p => p.side === 'tp').length >= 2)
  for (const pin of doc.c32Pins) {
    const r = verdict(inputWithWireText(pin.input))
    if (pin.side === 'tp')
      assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy}: ${r.reason}`)
    else assert.deepEqual([r.confirmed, r.rejectedBy], [false, pin.expectedRejectedBy], pin.id)
  }
})
