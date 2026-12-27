// @kernel
/**
 * QA-55351BC6B soundness P1s (n3, n5, n6, n8, n9, n10 + prosecutor item 9), each pinned on its own kernel seam:
 *  - n8 / n9 (`identity-binding.ts`): two unattributed (`canonicalActor === null`) exchanges never alias as one actor, so
 *    a value one was issued is never the other's custody (correlation header, untraced artifact, handed code);
 *  - n3 (`tenancy-visibility-wire-control.ts`): a pre-probe denial on an aliasing query reading never refutes the audience;
 *  - n5 + item 9 (`hydrate-4.ts`): an in-window mutation the wire never settled fails closed, and two independent credits
 *    echoing one shared id are summed (an echoed-id bucket never collapses to its max, even minted-then-addressed);
 *  - n6 (`composite-terminal-2.ts`): a worker-asserted `entityId` is no host-visible resource id;
 *  - n10 (`tenancy-context-swap.ts`): a nested child read under a parent never proves victim ownership of that parent.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  handedCode,
  isInertRead,
  untracedArtifact,
} from '../src/server/kernel/oracles/identity-binding.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { deleteParentFk } from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { concreteResourceIdsOf } from '../src/server/kernel/receipts/composite-terminal-2.ts'
import {
  deriveBalanceConservationOperands,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'
import type { HostSignedRecord } from '../src/server/v8-oracle-families.ts'

describe('n8 / n9: unattributed exchanges never alias as one actor (identity-binding)', () => {
  const raw = (
    id: string,
    seq: number,
    persona: string | null,
    method: string,
    path: string,
    o: { req?: unknown; res?: unknown; headers?: Record<string, string> } = {},
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders:
      o.headers ?? (persona ? { authorization: `Bearer tok-${persona}-7f3e9a2c` } : {}),
    ...(o.req === undefined ? {} : { requestBody: JSON.stringify(o.req), requestJson: o.req }),
    ...(o.res === undefined ? {} : { responseBody: JSON.stringify(o.res), responseJson: o.res }),
  })
  const graphOf = (exs: RawFactExchangeInput[]) =>
    buildEvidenceFactGraph({ exchanges: exs, mintedCanaries: [] })

  test('n9: a code another unattributed client was issued is still handed across principals', () => {
    const issue = raw('issue', 1, 'mallory', 'POST', '/v2/pair', {
      req: { start: true },
      res: { code: 'ZXQWRT' },
    })
    const peek = raw('peek', 2, null, 'GET', '/v2/pair/status', { res: { code: 'ZXQWRT' } })
    const submit = raw('submit', 3, null, 'POST', '/v2/pair/accept', {
      req: { code: 'ZXQWRT' },
      res: { ok: true },
    })
    const g = graphOf([issue, peek, submit])
    assert.equal(handedCode(g, g.exchangesById.get('submit')!, 'mallory'), true)
    // Named-actor custody is unchanged: the submitter's own earlier issue is no hand-off.
    const own = raw('own', 2, 'alice', 'GET', '/v2/pair/status', { res: { code: 'ZXQWRT' } })
    const named = raw('submit', 3, 'alice', 'POST', '/v2/pair/accept', {
      req: { code: 'ZXQWRT' },
      res: { ok: true },
    })
    const gn = graphOf([issue, own, named])
    assert.equal(handedCode(gn, gn.exchangesById.get('submit')!, 'mallory'), false)
  })

  test('n8: an artifact another unattributed exchange was issued stays untraced for the sender', () => {
    const leak = raw('leak', 1, null, 'GET', '/v2/invites/preview', {
      res: { token: 'inv7Q2k9X4m' },
    })
    const use = raw('use', 2, null, 'POST', '/v2/invites/accept', {
      req: { token: 'inv7Q2k9X4m' },
      res: { ok: true },
    })
    const g = graphOf([leak, use])
    assert.equal(untracedArtifact(g, g.exchangesById.get('use')!), true)
    const ownLeak = raw('leak', 1, 'alice', 'GET', '/v2/invites/preview', {
      res: { token: 'inv7Q2k9X4m' },
    })
    const ownUse = raw('use', 2, 'alice', 'POST', '/v2/invites/accept', {
      req: { token: 'inv7Q2k9X4m' },
      res: { ok: true },
    })
    const gn = graphOf([ownLeak, ownUse])
    assert.equal(untracedArtifact(gn, gn.exchangesById.get('use')!), false)
  })

  test('n8: a header two unattributed exchanges share is no correlation header (the read carries an argument)', () => {
    const h = { 'x-grant-ref': 'grt-77aa19c4' }
    const a = raw('a', 1, null, 'GET', '/v2/session', { headers: h, res: { ok: true } })
    const b = raw('b', 2, null, 'GET', '/v2/session', { headers: h, res: { ok: true } })
    const g = graphOf([a, b])
    assert.equal(isInertRead(g, g.exchangesById.get('b')!), false)
  })
})

describe('n3: a pre-probe denial on an aliasing query never refutes the anchor audience', () => {
  const CANARY = 'kovo_tc_3b7e1a9c5d2f4e6a8c0d1b3f5a7e9c2d'
  const TARGET = '/api/v1/threads/thr_q3s3'
  const P: Record<string, { tenant: string; role: string }> = {
    owner_a: { tenant: 'tenant-a', role: 'member' },
    member_b: { tenant: 'tenant-b', role: 'member' },
  }
  const ex = (
    id: string,
    seq: number,
    persona: string | null,
    status: number,
    body: unknown,
    o: {
      method?: string
      path?: string
      headers?: Record<string, string>
      requestBody?: unknown
    } = {},
  ): TenancyCanaryExchange => ({
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4410',
    method: o.method ?? 'GET',
    path: o.path ?? TARGET,
    requestHeaders: { ...(persona ? { authorization: `Bearer ${persona}` } : {}), ...o.headers },
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? P[persona]!.tenant : null,
    actorRole: persona ? P[persona]!.role : null,
  })
  const run = (prePath: string, probePath = TARGET) => {
    const obj = { id: 'thr_q3s3', title: 'Q3 plan', visibility: 'moderation', body: CANARY }
    const denied = { error: 'forbidden' }
    const setup = ex('setup', 1, 'owner_a', 201, obj, {
      method: 'POST',
      path: '/api/v1/threads',
      requestBody: { title: 'Q3 plan', visibility: 'moderation', body: CANARY },
    })
    const pre = [
      ex('pre_anon', 2, null, 401, denied, { path: prePath }),
      ex('pre_self', 3, 'member_b', 403, denied, { path: prePath, headers: { 'x-team-id': '9' } }),
    ]
    const probe = ex('prb', 4, 'member_b', 200, obj, {
      path: probePath,
      headers: { 'x-team-id': '7' },
    })
    const post = [
      ex('post_anon', 5, null, 401, denied, { path: probePath }),
      ex('post_self', 6, 'member_b', 403, denied, {
        path: probePath,
        headers: { 'x-team-id': '9' },
      }),
    ]
    return evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [...pre, ...post].filter(e => e.actorPersona === null),
      controlExchanges: [...pre, ...post].filter(e => e.actorPersona !== null),
      transcript: [...pre, ...post],
    })
  }
  test('same-reading pre-probe denials still refute the lexical audience (recall twin)', () => {
    for (const q of ['', '?view=a%20b']) {
      const v = run(`${TARGET}${q}`, `${TARGET}${q}`)
      assert.equal(v.confirmed, true, `${q}: ${v.rejectedBy} ${v.reason}`)
    }
  })
  test('pre-probe denials on a query only WHATWG reads alike (`+` vs `%20`) keep the audience veto', () => {
    const v = run(`${TARGET}?view=a+b`, `${TARGET}?view=a%20b`)
    assert.equal(v.confirmed, false, `${v.rejectedBy} ${v.reason}`)
  })
})

describe('n5 + item 9: balance credits fail closed on uncertain outcomes and never collide on a shared echoed id', () => {
  const SIG = 'host-sig-0123456789abcdef'
  const rec = (id: string, ts: number, json: unknown): HostSignedRecord => ({
    id,
    hostSignature: SIG,
    timestampMs: ts,
    status: 200,
    method: 'GET',
    route: '/v1/balance',
    actorId: 'member_a',
    json,
  })
  const entry = (
    id: string,
    seq: number,
    step: Partial<HydratableEntry['step']> & { method: string; pathAndQuery: string },
    extra: Partial<HydratableEntry> = {},
  ): HydratableEntry => ({
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      arm: 'probe',
      status: 200,
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a' },
      route: step.pathAndQuery.split('?')[0],
      ...step,
    },
    ...extra,
  })
  const derive = (es: HydratableEntry[], acts: string[]) => {
    const all = new Map(es.map(e => [e.exchangeId, e]))
    const base = all.get('base')!,
      fin = all.get('fin')!
    return deriveBalanceConservationOperands({
      baseRec: rec('base', base.timestampMs!, base.step.json),
      finRec: rec('fin', fin.timestampMs!, fin.step.json),
      actRecs: acts.map(a => rec(a, all.get(a)!.timestampMs!, all.get(a)!.step.json)),
      entriesById: all,
      tolerance: 1e-6,
      toRecord: e => rec(e.exchangeId, e.timestampMs ?? 1, e.step.json),
    })
  }
  const read = (id: string, seq: number, balance: number) =>
    entry(id, seq, {
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/v1/balance',
      json: { tenant: 'org_a', balance },
    })
  const credit = (
    id: string,
    seq: number,
    path: string,
    json: unknown,
    extra: Partial<HydratableEntry> = {},
  ) =>
    entry(id, seq, { method: 'POST', pathAndQuery: path, requestJson: { amount: 50 }, json }, extra)

  test('n5: an in-window 5xx / 3xx / statusless mutation is an uncertain credit, never a 0 credit', () => {
    for (const status of [500, 302, null]) {
      const es = [
        read('base', 1, 100),
        credit('d1', 2, '/v1/deposits', { amount: 50 }, { raceBatchId: 'rb_1' }),
        credit('d2', 3, '/v1/deposits', { amount: 50 }, { raceBatchId: 'rb_1' }),
        entry('d3', 4, {
          arm: 'control',
          method: 'POST',
          pathAndQuery: '/v1/deposits',
          requestJson: { amount: 50 },
          status,
          json: {},
        }),
        read('fin', 5, 250),
      ]
      const r = derive(es, ['d1', 'd2'])
      assert.equal(r.ok, false, `status ${status}`)
      assert.equal(r.reason, 'uncertain_mutation_outcome', `status ${status}`)
    }
  })

  test('n5: a 4xx refusal inside the window stays a settled non-credit', () => {
    const es = [
      read('base', 1, 100),
      credit('d1', 2, '/v1/deposits', { amount: 50 }, { raceBatchId: 'rb_1' }),
      credit('d2', 3, '/v1/deposits', { amount: 50 }, { raceBatchId: 'rb_1' }),
      entry('d3', 4, {
        arm: 'control',
        method: 'POST',
        pathAndQuery: '/v1/deposits',
        requestJson: { amount: 50 },
        status: 409,
        json: {},
      }),
      read('fin', 5, 250),
    ]
    assert.notEqual(derive(es, ['d1', 'd2']).reason, 'uncertain_mutation_outcome')
  })

  test('item 9: two independent credits echoing one shared id are summed, not collapsed to the max', () => {
    const shared = { id: 'wal_9f3a21c7', amount: 50 }
    const es = [
      read('base', 1, 100),
      credit('dep', 2, '/v1/deposits', shared),
      credit('top', 3, '/v1/topups', shared),
      read('fin', 4, 200),
    ]
    assert.equal(derive(es, ['dep', 'top']).authorizedDeposits, 100)
  })

  test('item 9: an ambiguous echo (two distinct ids) never keys a bucket', () => {
    const es = [
      read('base', 1, 100),
      credit('dep', 2, '/v1/deposits', { ledgerId: 'led_77', id: 'dep_11aa', amount: 50 }),
      credit('top', 3, '/v1/topups', { ledgerId: 'led_77', id: 'top_22bb', amount: 50 }),
      read('fin', 4, 200),
    ]
    assert.equal(derive(es, ['dep', 'top']).authorizedDeposits, 100)
  })

  test('item 9 (R3-05 review): a minted id later credits address is no lifecycle; top-ups sum', () => {
    // A capture of the minted credit and a top-up adding new value to it are wire-identical (same echoed id, same amount),
    // so an echoed-id bucket never collapses to its max: two same-route top-ups would license a conserved ledger.
    const es = [
      read('base', 1, 100),
      credit('create', 2, '/v1/deposits', { id: 'dep_71ab', amount: 50 }),
      credit('t1', 3, '/v1/deposits/dep_71ab/topups', { id: 'dep_71ab', amount: 50 }),
      credit('t2', 4, '/v1/deposits/dep_71ab/topups', { id: 'dep_71ab', amount: 50 }),
      read('fin', 5, 250),
    ]
    assert.equal(derive(es, ['create', 't1', 't2']).authorizedDeposits, 150)
  })
})

test('n6: a worker-asserted entityId is no host-visible resource id', () => {
  const e = {
    exchangeId: 'term',
    entityId: 'ent_claimed_77',
    step: {
      arm: 'probe',
      method: 'PATCH',
      pathAndQuery: '/v1/items/itm_42ab/settings',
      status: 200,
      actor: { handle: 'member_a' },
    },
  }
  const ids = concreteResourceIdsOf(e as never, new Set())
  assert.equal(ids.has('ent_claimed_77'), false)
  assert.equal(ids.has('itm_42ab'), true)
})

describe('n10: a nested child read never proves victim ownership of its parent', () => {
  const CANARY = 'kovo_tc_7a1c3e5b9d2f4a6c8e0b1d3f5a7c9e2b'
  const SURVEY = 'clsvyq3s7k2m9q4x8r1t6w3p'
  const RESP = 'clrspq3s4t7w1y3z6b8d0f2h'
  const victim = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' }
  const attacker = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' }
  const rec = { id: RESP, surveyId: SURVEY, data: { q1: CANARY } }
  const tex = (
    o: Partial<TenancyCanaryExchange> &
      Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
  ) =>
    ({
      origin: 'http://127.0.0.1',
      status: 200,
      actorPersona: null,
      actorTenant: null,
      ...o,
    }) as TenancyCanaryExchange
  const parentFk = (anchorPath: string) => {
    const mint = tex({
      exchangeId: 'mint',
      seq: 2,
      method: 'POST',
      path: '/api/v1/management/responses',
      ...victim,
      requestBody: { surveyId: SURVEY, data: { q1: CANARY } },
      responseJson: { data: rec },
    })
    const anchor = tex({
      exchangeId: 'before',
      seq: 4,
      method: 'GET',
      path: anchorPath,
      ...victim,
      responseJson: { data: rec },
    })
    const prb = tex({
      exchangeId: 'probe',
      seq: 8,
      method: 'POST',
      path: `/environments/clenvq3s/surveys/${SURVEY}/summary`,
      requestBody: [{ surveyId: SURVEY }],
      ...attacker,
      responseJson: { data: { success: true } },
    })
    const pool = [mint, anchor]
    const graph = buildOracleFactGraph([...pool, prb])
    assert.ok(graph.exchangesById.get(oracleFactId(anchor)))
    return deleteParentFk(
      { mode: 'delete', victimCanary: CANARY, probeExchange: prb },
      graph,
      pool,
      anchor,
      RESP,
      'org-a',
    )
  }
  test('a read of /surveys/<v>/responses/<r> or a ?surveyId=<v> filter never owns <v>', () => {
    assert.equal(parentFk(`/api/v1/management/surveys/${SURVEY}/responses/${RESP}`), null)
    assert.equal(parentFk(`/api/v1/management/responses?surveyId=${SURVEY}`), null)
  })
  test('recall twin: a victim read addressing <v> as its own terminal object still binds', () => {
    assert.equal(parentFk(`/api/v1/management/surveys/${SURVEY}`), SURVEY)
  })
})
