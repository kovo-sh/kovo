// @kernel
/**
 * R3-05 structural flush (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554`): a
 * delete credits only while it HOLDS. A clean app answers the cross-tenant / anonymous DELETE with a `2xx` but deletes
 * nothing; the owner's first readback hits a flaky cache path (`404`) and a later owner read of the same object serves
 * it again. Each of the three delete paths credited the first `404` and confirmed. Every path now routes through the one
 * shared predicate (`src/server/kernel/support/delete-held.ts` `deleteHeld`): a later served, denied or truncated owner
 * read of the target rejects; a sustained `404` / `410`, or no later read at all, still confirms (true positives).
 * Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { deleteHeld, transcriptDeleteHeld } from '../src/server/kernel/support/delete-held.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/delete-held-one-predicate.mts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

describe('transcriptDeleteHeld: the same predicate over a transcript, up to a re-creation', () => {
  const DOC = '/api/docs/42'
  const send = (method: string, status: number, body: unknown): Raw => ({
    method,
    pathAndQuery: DOC,
    requestHeaders: { accept: 'application/json', cookie: 'sid=owner' },
    ...(method === 'PUT' ? { requestBody: '{"title":"again"}' } : {}),
    ...wire(status, body),
  })
  const [SERVED, GONE] = [send('GET', 200, { id: '42' }), send('GET', 404, NOT_FOUND)]
  const PUT = send('PUT', 201, { id: '42' })
  function held(later: readonly Raw[], recreates: (x: FactExchange) => boolean): boolean {
    const raws = [SERVED, GONE, ...later].map((raw, i) => ({ tag: `x${i}`, raw }))
    const exchanges = buildEvidenceFactGraph({
      exchanges: ordered('https://app-a.example.test', raws),
    }).exchanges
    const readback = exchanges.find(f => f.exchangeId.startsWith('x1-'))!
    return transcriptDeleteHeld({ exchanges, readback, recreates })
  }
  const isPut = (x: FactExchange): boolean => x.method === 'PUT'
  test('TP: nothing later, a sustained 404, or a read sent after the re-creation holds', () => {
    assert.equal(held([], isPut), true)
    assert.equal(held([GONE], isPut), true)
    assert.equal(held([PUT, SERVED], isPut), true)
  })
  test('FP: a served object with no re-creation, or one only after the read, does not hold', () => {
    assert.equal(held([SERVED], isPut), false)
    assert.equal(held([SERVED, PUT], isPut), false)
    assert.equal(
      held([PUT, SERVED], () => false),
      false,
    )
  })
  test('a readback outside the transcript never holds', () => {
    const [foreign] = buildEvidenceFactGraph({
      exchanges: ordered('https://app-a.example.test', [{ tag: 'other', raw: GONE }]),
    }).exchanges
    assert.equal(
      transcriptDeleteHeld({ exchanges: [], readback: foreign!, recreates: isPut }),
      false,
    )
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
    const v = judgeRecordedTenancy(input(later, after))
    return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
  }

  test('TP: the owner 404 alone, or followed by a sustained 404 / 410, confirms', () => {
    assert.equal(verdict([]), 'effect_policy_open: effect_policy_open: no_comparable_own_control')
    assert.equal(
      verdict([ownerRead('again', 12, 404, NOT_FOUND)]),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
    assert.equal(
      verdict([ownerRead('again', 12, 410, '{"error":"gone"}')]),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
  })
  test('clean twin: the first post-probe owner read is 404, a later one serves the object again', () => {
    const v = verdict([ownerRead('again', 12, 200, doc)])
    assert.notEqual(v, 'confirmed')
  })
  // recall-66fc7a5ad3: the settlement credits a whole canary-free `200` owner readback; a repeated one holds it.
  const canaryFree = { id: DOC, title: 'untitled' }
  test('TP: a repeated whole 200 owner read still free of the canary keeps the delete confirmed', () => {
    const after = ownerRead('after', 10, 200, canaryFree)
    assert.equal(
      verdict([], after),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
    assert.equal(
      verdict([ownerRead('again', 12, 200, canaryFree)], after),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
  })
  test('clean twin: a later whole 200 owner read serving the canary again rejects', () => {
    const after = ownerRead('after', 10, 200, canaryFree)
    const v = verdict([ownerRead('again', 12, 200, doc)], after)
    assert.notEqual(v, 'confirmed')
  })
})

// ---- P2: the `tenancy_canary` causal effect `delete` mode ----

describe('delete-held-one-predicate static invariant', () => {
  const PREDICATE = 'src/server/kernel/support/delete-held.ts'
  const TWIN = 'src/server/kernel/causal/twin-delete.ts'
  const { clean, violating } = invariant.fixtures
  const flagged = (files: FixtureFiles): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-delete-held-'))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      return invariant.check(createRepoContext(root))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  test('the clean fixture passes; an ad-hoc gone status or an unrouted refused delete is flagged', () => {
    const oracle = 'src/server/kernel/oracles/refused-delete.ts'
    assert.deepEqual(flagged(clean), [])
    const adHoc = flagged({ ...clean, [TWIN]: violating[TWIN]! })
    assert.equal(adHoc.length, 1, adHoc.join('\n'))
    assert.match(adHoc[0]!, /410 is an ad-hoc gone-status literal/)
    const text = clean[oracle]!.replace('!transcriptDeleteHeld(g, after)', 'false')
    const unrouted = flagged({ ...clean, [oracle]: text })
    assert.equal(unrouted.length, 1, unrouted.join('\n'))
    assert.ok(unrouted[0]!.startsWith(`${oracle}: evaluateRefused credits a delete`), unrouted[0])
  })
  test('no judge at all, or an entry that is missing or judges on its own, is flagged', () => {
    const none = flagged({ [PREDICATE]: clean[PREDICATE]! })
    assert.equal(none.length, 1)
    assert.match(none[0]!, /has no delete-readback judge/)
    const own = 'export function protocolStateDeleteHeld(c) { return true }\n'
    for (const last of [own, '']) {
      const source = clean[PREDICATE]!.replace(/export function protocolStateDeleteHeld.*\n/, last)
      const found = flagged({ ...clean, [PREDICATE]: source })
      assert.equal(found.length, 1, found.join('\n'))
      assert.match(found[0]!, /protocolStateDeleteHeld/)
    }
  })
  test('the checkout routes every delete-effect credit through deleteHeld', () => {
    const root = new URL('..', import.meta.url).pathname
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
