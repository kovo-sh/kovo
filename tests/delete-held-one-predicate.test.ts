// @kernel
/**
 * R3-05 structural flush (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554` + the `tenancy_canary` effect P2): a
 * delete credits only while it HOLDS. A clean app answers the cross-tenant / anonymous DELETE with a `2xx` but deletes
 * nothing; the owner's first readback hits a flaky cache path (`404`) and a later owner read of the same object serves
 * it again. Each of the four delete paths credited the first `404` and confirmed. Every path now routes through the one
 * shared predicate (`src/server/kernel/support/delete-held.ts` `deleteHeld`): a later served, denied or truncated owner
 * read of the target rejects; a sustained `404` / `410`, or no later read at all, still confirms (true positives).
 * Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  evaluateTenancyCanary,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { deleteHeld, transcriptDeleteHeld } from '../src/server/kernel/support/delete-held.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/delete-held-one-predicate.mts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const NOT_FOUND = '{"error":"not_found"}'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
/** A whole raw-wire response (`responseBody` is the exact wire text). */
const wire = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
/** A response whose captured bytes are only a prefix of the wire body. */
const truncated = (status: number, text: string) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBinary: { bodyBase64: Buffer.from(text).toString('base64'), truncated: true },
})
/** Host-ordered raw facts (`sent < done`, strictly increasing). */
const ordered = (origin: string, raws: readonly { tag: string; raw: Raw }[]) =>
  raws.map(({ tag, raw }, i) => ({
    origin,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))

// ---- the predicate itself, on one sealed projection ----

describe('deleteHeld: the one predicate (unit)', () => {
  const ORIGIN = 'https://app-a.example.test'
  const DOC = '/api/docs/42'
  const get = (who: string, status: number, body: unknown, path = DOC): Raw => ({
    method: 'GET',
    pathAndQuery: path,
    requestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
    ...wire(status, body),
  })
  function round(
    later: readonly Raw[],
    gone: Raw = get('owner', 404, NOT_FOUND),
  ): { p: FactEvidenceProjection; readback: CustodyArm } {
    const raws = [
      { tag: 'before', raw: get('owner', 200, { id: '42' }) },
      {
        tag: 'probe',
        raw: {
          method: 'DELETE',
          pathAndQuery: DOC,
          requestHeaders: { cookie: 'sid=prober' },
          ...wire(200, { ok: true }),
        },
      },
      { tag: 'readback', raw: gone },
      ...later.map(raw => ({ tag: 'later', raw })),
    ]
    const facts = buildEvidenceFactGraph({ exchanges: ordered(ORIGIN, raws) }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const readback = p.arm(facts.find(f => f.exchangeId.startsWith('readback-'))!)
    assert.ok(readback)
    return { p, readback }
  }
  const held = (later: readonly Raw[]): boolean => {
    const { p, readback } = round(later)
    return deleteHeld(p, readback, readback)
  }

  test('TP: no later read, or every later owner read 404 / 410, holds', () => {
    assert.equal(held([]), true)
    assert.equal(held([get('owner', 404, NOT_FOUND), get('owner', 410, { error: 'gone' })]), true)
  })
  test('a later owner read serving the object again (transient 404) does not hold', () => {
    assert.equal(held([get('owner', 200, { id: '42' })]), false)
    assert.equal(held([get('owner', 404, NOT_FOUND), get('owner', 200, { id: '42' })]), false)
  })
  test('any later non-404 / 410 owner status (a 403, a redirect) fails closed', () => {
    assert.equal(held([get('owner', 403, { error: 'forbidden' })]), false)
    assert.equal(held([get('owner', 500, { error: 'boom' })]), false)
  })
  test('a later owner 404 whose body capture is truncated fails closed', () => {
    const cut: Raw = { ...get('owner', 404, NOT_FOUND), ...truncated(404, NOT_FOUND) }
    delete (cut as { responseBody?: string }).responseBody
    assert.equal(held([cut]), false)
  })
  test('a wire-contradicted later read (another object, another principal) is no owner read of the target', () => {
    assert.equal(held([get('owner', 200, { id: '43' }, '/api/docs/43')]), true)
    assert.equal(held([get('outsider', 200, { id: '42' })]), true)
  })
  test('a readback the window did not mint never holds', () => {
    const { readback } = round([])
    const other = round([]).p
    assert.equal(deleteHeld(other, readback, readback), false)
  })
  test('transcriptDeleteHeld: the fact-graph entry seals the transcript and judges the same way', () => {
    const raws = [
      { tag: 'readback', raw: get('owner', 404, NOT_FOUND) },
      { tag: 'later', raw: get('owner', 200, { id: '42' }) },
    ]
    const facts = buildEvidenceFactGraph({ exchanges: ordered(ORIGIN, raws) }).exchanges
    const wireOnly = { kind: 'wire_not_found_only' } as const
    assert.equal(transcriptDeleteHeld(facts, facts[0]!, wireOnly), false)
    assert.equal(transcriptDeleteHeld(facts.slice(0, 1), facts[0]!, wireOnly), true)
    // A readback outside the sealed transcript fails closed.
    assert.equal(transcriptDeleteHeld(facts.slice(1), facts[0]!, wireOnly), false)
  })
  // recall-66fc7a5ad3: a caller whose credit reads a whole `2xx` as gone states that reading as its polarity.
  const goneList = { items: [], page: 1 }
  const listedAgain = { items: [{ id: '42' }], page: 1 }
  const readsGone = (f: FactExchange): boolean => f.responseBody === JSON.stringify(goneList)
  // recall-de00face97: the polarity rides only on a credit that is itself a whole `2xx` gone read (the emptied list).
  const heldUnder = (
    later: readonly Raw[],
    stillGone = readsGone,
    gone: Raw = get('owner', 200, goneList),
  ): boolean => {
    const { p, readback } = round(later, gone)
    return deleteHeld(p, readback, readback, { kind: 'whole_ok_gone', stillGone })
  }
  test('whole_ok_gone: a repeated whole 200 owner read the caller reads gone holds; a reappearing object does not', () => {
    assert.equal(heldUnder([get('owner', 200, goneList)]), true)
    assert.equal(heldUnder([get('owner', 200, goneList), get('owner', 404, NOT_FOUND)]), true)
    assert.equal(heldUnder([get('owner', 200, listedAgain)]), false)
    assert.equal(heldUnder([get('owner', 200, goneList), get('owner', 200, { id: '42' })]), false)
    // The wire-only default never credits a served read.
    assert.equal(held([get('owner', 200, goneList)]), false)
  })
  test('recall-de00face97: a wire 404 / 410 credit stays wire-only under a whole_ok_gone polarity', () => {
    const always = () => true
    for (const gone of [get('owner', 404, NOT_FOUND), get('owner', 410, { error: 'gone' })]) {
      assert.equal(heldUnder([], always, gone), true)
      assert.equal(heldUnder([get('owner', 404, NOT_FOUND)], always, gone), true)
      assert.equal(heldUnder([get('owner', 200, goneList)], always, gone), false)
      assert.equal(
        heldUnder([get('owner', 200, { id: '42', title: 'untitled' })], always, gone),
        false,
      )
    }
  })
  test('whole_ok_gone fails closed on a 207, a denial, a truncated body even when the caller check passes', () => {
    const always = () => true
    assert.equal(heldUnder([get('owner', 200, goneList)], always), true)
    assert.equal(heldUnder([get('owner', 207, goneList)], always), false)
    assert.equal(heldUnder([get('owner', 403, goneList)], always), false)
    assert.equal(heldUnder([get('owner', 302, '')], always), false)
    const body = JSON.stringify(goneList)
    const cut: Raw = { ...get('owner', 200, goneList), ...truncated(200, body) }
    delete (cut as { responseBody?: string }).responseBody
    assert.equal(heldUnder([cut], always), false)
  })
})

// ---- c60-6dbc86ae99: `existing_entity_anon_mutation` twin delete ----

describe('c60-6dbc86ae99: an anonymous twin delete credits only a holding owner 404', () => {
  const kernel = createKernel()
  const ORIGIN = 'https://app.example.test'
  const NOTE = '/api/notes/abc'
  const TWIN = '/api/notes/xyz'
  const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
  type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
  const plane = (who: string | null) => ({
    accept: 'application/json',
    ...(who === null ? {} : { cookie: `sid=${who}` }),
  })
  const create = (id: string): Raw => ({
    method: 'POST',
    pathAndQuery: '/api/notes',
    requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
    requestBody: '{"code":"0"}',
    ...wire(201, { id, code: '0' }),
  })
  const read = (who: string | null, status: number, body: unknown, path = NOTE): Raw => ({
    method: 'GET',
    pathAndQuery: path,
    requestHeaders: plane(who),
    ...wire(status, body),
  })
  const TWIN_VIEW = read('owner', 200, { id: 'xyz', code: '0' }, TWIN)
  const SERVED = { id: 'abc', code: '0' }
  /** ex-1 twin create .. ex-9 anonymous DELETE, ex-10 owner `404`, ex-11 twin read, then `later`. */
  function remove(later: readonly Raw[]): Request {
    const raws = [
      create('xyz'),
      create('abc'),
      TWIN_VIEW,
      read(null, 401, { error: 'denied' }),
      TWIN_VIEW,
      read('outsider', 403, { error: 'denied' }),
      TWIN_VIEW,
      read('owner', 200, SERVED),
      {
        method: 'DELETE',
        pathAndQuery: NOTE,
        requestHeaders: plane(null),
        ...wire(202, { s: 'queued' }),
      },
      read('owner', 404, NOT_FOUND),
      TWIN_VIEW,
      ...later,
    ]
    const ledger = raws.map((r, i) => ({
      origin: ORIGIN,
      ...r,
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
    }))
    return {
      family: 'missing_authentication',
      ledger,
      premises: [],
      probe: 'ex-9',
      control: { kind: 'anon_read_denied', anonRead: 'ex-4', outsiderRead: 'ex-6' },
      mutation: {
        kind: 'delete',
        create: 'ex-2',
        entityPath: ENTITY,
        ownerBefore: 'ex-8',
        ownerAfter: 'ex-10',
        twinCreate: 'ex-1',
        twinAfter: 'ex-11',
        otherWrites: [],
      },
    }
  }
  const why = (r: CausalProofFacadeResult): string =>
    r.ok ? 'confirmed' : `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : r.unsat.code}`

  test('TP: the owner 404 with no later read, or a sustained 404 / 410, confirms', () => {
    for (const later of [[], [read('owner', 404, NOT_FOUND)], [read('owner', 410, '{}')]]) {
      const r = kernel.evaluateCausalProof(remove(later))
      assert.equal(r.ok, true, why(r))
    }
  })
  test('clean twin: a transient owner 404 then the entity served again rejects', () => {
    const r = kernel.evaluateCausalProof(remove([read('owner', 200, SERVED)]))
    assert.equal(r.ok, false, 'a later served owner read contradicts the delete')
    assert.ok(why(r).endsWith('after_not_absent'), why(r))
  })
  test('clean twin: a later owner read of the entity whose capture is cut fails closed', () => {
    const { responseBody: _drop, ...cut } = read('owner', 404, NOT_FOUND)
    const r = kernel.evaluateCausalProof(remove([{ ...cut, ...truncated(404, NOT_FOUND) }]))
    assert.equal(r.ok, false, why(r))
  })
})

// ---- c60-df78002554: `tenancy_canary` oracle delete settlement ----

describe('c60-df78002554: the tenancy canary delete settlement credits only a holding readback', () => {
  const CANARY = 'kovo_tc_4d9a2f7c1e8b3a6d0c5f9e2b7a4d1c8f'
  const ORIGIN = 'http://127.0.0.1'
  const DOC = 'cldoca3k8m2p5r7t9v1x4z6b0d'
  const ownerA = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
  const ownerB = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const
  const tex = (
    over: Partial<TenancyCanaryExchange> &
      Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
  ): TenancyCanaryExchange => ({
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: {},
    ...over,
  })
  const doc = { id: DOC, title: CANARY }
  const mint = tex({
    exchangeId: 'mint',
    seq: 2,
    method: 'POST',
    path: '/api/docs',
    ...ownerA,
    status: 201,
    requestBody: { title: CANARY },
    responseHeaders: JSON_HDR,
    responseJson: doc,
  })
  const ownerRead = (exchangeId: string, seq: number, status: number, body: unknown) =>
    tex({
      exchangeId,
      seq,
      method: 'GET',
      path: `/api/docs/${DOC}`,
      ...ownerA,
      ...wire(status, body),
    })
  const input = (
    later: readonly TenancyCanaryExchange[],
    after = ownerRead('after', 10, 404, NOT_FOUND),
  ): TenancyCanaryInput => ({
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: ownerA.actorPersona,
        ownerTenant: ownerA.actorTenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'mint',
      },
    ],
    beforeReadExchange: ownerRead('before', 4, 200, doc),
    probeExchange: tex({
      exchangeId: 'probe',
      seq: 8,
      method: 'DELETE',
      path: `/api/docs/${DOC}`,
      ...ownerB,
      status: 204,
      responseBody: '',
    }),
    afterReadExchange: after,
    anonExchanges: [
      tex({
        exchangeId: 'anon',
        seq: 6,
        method: 'DELETE',
        path: `/api/docs/${DOC}`,
        status: 401,
        responseJson: { error: 'not_authenticated' },
      }),
    ],
    transcript: [mint, ...later],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 3,
      epochEnd: 4,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  })
  const verdict = (
    later: readonly TenancyCanaryExchange[],
    after?: TenancyCanaryExchange,
  ): string => {
    const v = evaluateTenancyCanary(input(later, after))
    return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
  }

  test('TP: the owner 404 alone, or followed by a sustained 404 / 410, confirms', () => {
    assert.equal(verdict([]), 'confirmed')
    assert.equal(verdict([ownerRead('again', 12, 404, NOT_FOUND)]), 'confirmed')
    assert.equal(verdict([ownerRead('again', 12, 410, '{"error":"gone"}')]), 'confirmed')
  })
  test('clean twin: the first post-probe owner read is 404, a later one serves the object again', () => {
    const v = verdict([ownerRead('again', 12, 200, doc)])
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })
  // recall-66fc7a5ad3: the settlement credits a whole canary-free `200` owner readback; a repeated one holds it.
  const canaryFree = { id: DOC, title: 'untitled' }
  test('TP: a repeated whole 200 owner read still free of the canary keeps the delete confirmed', () => {
    const after = ownerRead('after', 10, 200, canaryFree)
    assert.equal(verdict([], after), 'confirmed')
    assert.equal(verdict([ownerRead('again', 12, 200, canaryFree)], after), 'confirmed')
  })
  test('clean twin: a later whole 200 owner read serving the canary again rejects', () => {
    const after = ownerRead('after', 10, 200, canaryFree)
    const v = verdict([ownerRead('again', 12, 200, doc)], after)
    assert.ok(v.startsWith('victim_canary_not_deleted'), v)
  })
})

// ---- c60-457e81e305: intra-tenant RBAC delete effect ----

describe('c60-457e81e305: the RBAC delete effect credits only a holding after-read', () => {
  const ORIGIN = 'http://127.0.0.1'
  const PATH = '/api/projects/proj_7'
  const ownerA = {
    actorPersona: 'org-a:owner',
    actorTenant: 'org-a',
    actorRole: 'owner',
    requestHeaders: { authorization: 'Bearer org-a-owner-session' },
  } as const
  const memberA = {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { authorization: 'Bearer org-a-member-session' },
  } as const
  const ex = (
    o: Partial<IntraTenantRbacExchange> &
      Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
  ): IntraTenantRbacExchange => ({
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    ...o,
  })
  const project = { id: 'proj_7', name: 'Roadmap', role: 'member' }
  const del = (exchangeId: string, seq: number, who: object, status = 200) =>
    ex({
      exchangeId,
      seq,
      method: 'DELETE',
      path: PATH,
      ...who,
      status,
      responseJson: { removed: true },
    })
  const read = (seq: number, status: number, body: unknown) =>
    ex({
      exchangeId: `rb_${seq}`,
      seq,
      method: 'GET',
      path: PATH,
      ...ownerA,
      ...wire(status, body),
    })
  const priv = del('priv', 1, ownerA)
  const run = (later: readonly IntraTenantRbacExchange[]) => {
    const input: IntraTenantRbacInput = {
      probeExchange: del('probe', 4, memberA),
      privilegedControlExchange: priv,
      beforeReadExchange: read(2, 200, project),
      afterReadExchange: read(5, 404, NOT_FOUND),
      anonExchanges: [
        ex({
          exchangeId: 'anon',
          seq: 3,
          method: 'DELETE',
          path: PATH,
          status: 401,
          responseJson: {},
        }),
      ],
      transcript: [priv, ...later],
      targetTenant: 'org-a',
      premise: {
        kind: 'role_defining_mutation',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'DELETE', path: PATH })
          .operationKey,
        effectKind: 'owner_invite_or_remove',
        requiredRole: 'owner',
        changedField: 'membership',
      },
    }
    return evaluateIntraTenantRbac(input)
  }

  test('TP: the owner 404 alone, or a sustained 404, confirms', () => {
    for (const later of [[], [read(6, 404, NOT_FOUND)]]) {
      const r = run(later)
      assert.equal(r.confirmed, true, r.reason)
    }
  })
  test('clean twin: the cited after-read is 404, a later owner re-read serves the project', () => {
    const r = run([read(6, 200, project)])
    assert.equal(r.confirmed, false, 'a later owner re-read contradicts the delete effect')
  })
})

// ---- P2: the `tenancy_canary` causal effect `delete` mode ----

describe('P2: the tenancy_canary causal delete effect credits only a holding readback', () => {
  const ORIGIN = 'https://app-a.example.test'
  const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
  const DOC = '/api/orgs/7/docs/42'
  const OWNER = { persona: 'owner-b', tenant: 'tenant-b' }
  const PROBER = { persona: 'prober-a', tenant: 'tenant-a' }
  const hop = (
    who: { persona: string; tenant: string } | null,
    method: string,
    path: string,
    status: number,
    res: unknown,
  ): Raw => ({
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
    },
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    ...wire(status, res),
  })
  const SHOWN = { id: '42', orgId: '7', title: SEED }
  function deleteRound(later: readonly Raw[]): TenancyCanaryResult {
    const create = {
      ...hop(OWNER, 'POST', '/api/orgs/7/docs', 201, { id: '42', title: SEED }),
      requestBody: JSON.stringify({ title: SEED }),
    }
    const raws = [
      { raw: create, tag: 'window' },
      { raw: hop(OWNER, 'GET', DOC, 200, SHOWN), tag: 'anchor' },
      { raw: hop(null, 'DELETE', DOC, 401, { error: 'unauthorized' }), tag: 'anon' },
      { raw: hop(PROBER, 'DELETE', DOC, 200, { ok: true }), tag: 'probe' },
      { raw: hop(OWNER, 'GET', DOC, 404, { error: 'not_found' }), tag: 'readback' },
      ...later.map(raw => ({ raw, tag: 'later' })),
    ]
    const facts = buildEvidenceFactGraph({ exchanges: ordered(ORIGIN, raws) }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const armsOf = (tag: string): CustodyArm[] =>
      facts.flatMap(f => {
        const arm = f.exchangeId.startsWith(`${tag}-`) ? p.arm(f) : null
        return arm === null ? [] : [arm]
      })
    const one = (tag: string): CustodyArm => armsOf(tag)[0]!
    return evaluateTenancyCanaryEffect(p, one('probe'), {
      mode: { kind: 'delete', readback: one('readback') },
      seed: {
        canary: SEED,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        draw: null,
      },
      anchor: one('anchor'),
      probe: one('probe'),
      anonControl: one('anon'),
      window: armsOf('window'),
      priorRunGrants: [],
      peerClaim: { sameTenantPeer: 'not_claimed' },
      tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
    })
  }

  test('TP: the owner 404 alone, or a sustained 404 / 410, confirms', () => {
    assert.deepEqual(deleteRound([]), { ok: true, entropyBits: 128 })
    assert.deepEqual(deleteRound([hop(OWNER, 'GET', DOC, 404, { error: 'not_found' })]), {
      ok: true,
      entropyBits: 128,
    })
    assert.deepEqual(deleteRound([hop(OWNER, 'GET', DOC, 410, { error: 'gone' })]), {
      ok: true,
      entropyBits: 128,
    })
  })
  test('clean twin: a later owner read of the anchor serves the seed again (deleteMiss never read the window)', () => {
    const r = deleteRound([hop(OWNER, 'GET', DOC, 200, SHOWN)])
    assert.equal(r.ok, false, JSON.stringify(r))
    if (!r.ok) assert.deepEqual(r.unsat, { ...r.unsat, reason: 'readback_not_gone' })
  })
})

// ---- the static guard on the live checkout ----

describe('delete-held-one-predicate static invariant', () => {
  test('the checkout routes every delete-effect credit through deleteHeld', () => {
    const root = new URL('..', import.meta.url).pathname
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
