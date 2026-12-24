// @kernel @fixes pmr-87718e1de873 pmr-a80c19d05db4
/**
 * Post-merge review pmr-87718e1de873 / pmr-a80c19d05db4 guard suite (< 1s). `stepStateEffect` is three-valued
 * (`read | write | unknown`) and the boolean predicates are polarity-typed: `stepReadsState` / `stepMutatesState` are
 * CREDIT (a provable read / write only), `stepMayReadState` / `stepMayMutate` are VETO (`unknown` stands). A negated
 * credit predicate (`!stepReadsState` as write credit, `!stepMutatesState` as read credit) turns an `unknown` effect (a
 * persisted-query body, a repeated `?query=` key, no recorded target) into proof. Every such caller now names its
 * polarity: write credit takes `stepMutatesState` / `isRealMut`, a confounding-writer veto takes `stepMayMutate` /
 * `isMayMut`. Clean twins (plain bodies) still confirm. Defensive QA framing: pure in-memory fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isCommittedNonSuccessShape } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { isMayMut, isOkMutation, isRealMut } from '../src/server/kernel/support/hydrate-3.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import {
  deriveBalanceConservationOperands,
  toOracleRecord,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const PERSISTED = { persistedQuery: { version: 1, sha256Hash: 'c'.repeat(64) } }
const JSON_CT = { 'content-type': 'application/json' }
const MEMBER_A = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']

let seq = 0
function entry(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string | undefined,
  status: number,
  json: unknown,
  req?: unknown,
  raceBatchId?: string,
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    ...(raceBatchId ? { raceBatchId } : {}),
    step: {
      id,
      arm,
      method,
      ...(pq === undefined ? {} : { pathAndQuery: pq, route: pq.split('?')[0] }),
      status,
      json,
      body: JSON.stringify(json),
      actor: MEMBER_A,
      ...(req !== undefined ? { requestJson: req, requestBody: JSON.stringify(req) } : {}),
      requestHeaders: { authorization: 'Bearer member-a', ...JSON_CT },
    } as HydratableEntry['step'],
  }
}

describe('pmr-87718e1de873: an `unknown` state effect is never write credit', () => {
  const unknownSteps: ReadonlyArray<readonly [string, HydratableEntry]> = [
    [
      'persisted-query POST body',
      entry(
        'u1',
        'probe',
        'POST',
        '/api/wallet/deposits',
        200,
        { ok: true },
        { amount: 30, extensions: PERSISTED },
      ),
    ],
    [
      'target-less POST',
      entry('u2', 'probe', 'POST', undefined, 200, { ok: true }, { amount: 30 }),
    ],
    [
      'repeated ?query= GET',
      // recall-6b02afa2d5: only a repeat with an executable GraphQL copy is `unknown` (a repeated plain term is a read).
      entry('u3', 'probe', 'GET', '/api/wallet/deposits?query=%7Ba%7D&query=%7Bb%7D', 200, {
        ok: true,
      }),
    ],
    [
      'URL persisted-query GraphQL GET',
      entry(
        'u4',
        'probe',
        'GET',
        `/graphql?extensions=${encodeURIComponent(JSON.stringify(PERSISTED))}`,
        200,
        {
          data: {},
        },
      ),
    ],
  ]

  for (const [label, e] of unknownSteps)
    test(`${label}: no write credit (isRealMut / isOkMutation), still a confounding writer (isMayMut)`, () => {
      assert.equal(isRealMut(e), false)
      assert.equal(isOkMutation(e), false)
      assert.equal(isMayMut(e), true)
    })

  test('clean twins: a plain write is credit and veto; a plain read is neither', () => {
    const write = entry(
      'w',
      'probe',
      'POST',
      '/api/wallet/deposits',
      200,
      { ok: true },
      { amount: 30 },
    )
    const read = entry('r', 'probe', 'GET', '/api/wallet/balance', 200, { balance: 1 })
    assert.deepEqual([isRealMut(write), isOkMutation(write), isMayMut(write)], [true, true, true])
    assert.deepEqual([isRealMut(read), isOkMutation(read), isMayMut(read)], [false, false, false])
  })

  test('crypto-forgery committed non-success shape: an `unknown` POST 500 is no committed write', () => {
    const unknown500 = entry(
      'c1',
      'probe',
      'POST',
      '/api/tokens',
      500,
      { error: 'x' },
      { extensions: PERSISTED },
    )
    const plain500 = entry(
      'c2',
      'probe',
      'POST',
      '/api/tokens',
      500,
      { error: 'x' },
      { name: 'ci' },
    )
    assert.equal(isCommittedNonSuccessShape(unknown500), false)
    assert.equal(isCommittedNonSuccessShape(plain500), true)
  })
})

describe('pmr-87718e1de873: balance_minting multiplicity licences stand only on provable writes', () => {
  function derive(middle: readonly HydratableEntry[], finBalance: number) {
    const base = entry('b', 'control', 'GET', '/v1/balance', 200, {
      tenant: 'tenant-a',
      balance: 100,
    })
    const fin = entry('f', 'control', 'GET', '/v1/balance', 200, {
      tenant: 'tenant-a',
      balance: finBalance,
    })
    const all = [base, ...middle, fin]
    const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
    return deriveBalanceConservationOperands({
      baseRec: toRecord(base),
      finRec: toRecord(fin),
      actRecs: middle.map(toRecord),
      entriesById: new Map(all.map(e => [e.exchangeId, e])),
      tolerance: 1e-6,
      toRecord,
    })
  }
  const racer = (id: string, req: unknown) =>
    entry(id, 'probe', 'POST', '/v1/wallet/deposit', 200, { status: 'ok' }, req, 'rb_1')

  test('two persisted-query racers in one batch license no race_batch_multiplicity', () => {
    const r = derive(
      [
        racer('r1', { amount: 30, extensions: PERSISTED }),
        racer('r2', { amount: 30, extensions: PERSISTED }),
      ],
      190,
    )
    assert.equal(r.ok, false, r.reason)
    assert.equal(r.reason, 'no_mutating_probe_actions')
  })

  test('noisy-TP clean twin: two plain racers in one batch still license race_batch_multiplicity', () => {
    const r = derive([racer('r1', { amount: 30 }), racer('r2', { amount: 30 })], 190)
    assert.equal(r.ok, true, r.reason)
    assert.equal(r.reason, 'race_batch_multiplicity')
  })

  test('a persisted-query deposit beside a plain one echoing the same entity is no duplicate credit', () => {
    const dep = (id: string, req: unknown) =>
      entry(id, 'probe', 'POST', '/v1/wallet/deposits', 200, { id: 'dep_1', status: 'ok' }, req)
    const forged = derive(
      [dep('d1', { amount: 30, extensions: PERSISTED }), dep('d2', { amount: 30 })],
      200,
    )
    assert.equal(forged.ok, false, forged.reason)
    const clean = derive([dep('d1', { amount: 30 }), dep('d2', { amount: 30 })], 200)
    assert.equal(clean.ok, true, clean.reason)
    assert.equal(clean.reason, 'duplicate_entity_credit_multiplicity')
  })
})

describe('pmr-a80c19d05db4: an `unknown` probe never clears the anon-control veto as a read', () => {
  const ORIGIN = 'http://127.0.0.1:4410'
  const actor = (handle: string | null, tenant: string | null) =>
    ({
      handle,
      role: handle ? 'member' : null,
      tenant,
      auth: handle ? 'bearer' : 'unknown',
      sameSite: null,
    }) as ImpactStep['actor']
  const step = (
    id: string,
    arm: ImpactStep['arm'],
    who: ImpactStep['actor'],
    method: string,
    path: string,
    status: number,
    json: unknown,
    req?: unknown,
  ): ImpactStep =>
    ({
      id,
      arm,
      method,
      route: path.split('?')[0],
      pathAndQuery: path,
      status,
      json,
      body: JSON.stringify(json),
      actor: who,
      requestHeaders: who.handle ? { authorization: `Bearer pmr-${who.handle}`, ...JSON_CT } : {},
      responseHeaders: JSON_CT,
      ...(req !== undefined ? { requestJson: req, requestBody: JSON.stringify(req) } : {}),
    }) as ImpactStep
  const verdict = (steps: readonly ImpactStep[]) => {
    const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
      exchangeId: s.id,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + i * 100,
      step: s,
    }))
    const probe = steps.find(s => s.arm === 'probe')!
    const receipt = {
      vulnClass: 'disclosure',
      target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
      exchangeIds: entries.map(e => e.exchangeId),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'pmr-a80c19d05db4 pin.',
    } as unknown as ProofReceipt
    return verifyReceipt(receipt, { entries })
  }
  const foreignKeys = {
    keys: [{ id: 'key_t2', tenant_id: 'tenant-two', secret: 'sk_live_fedcba9876543210' }],
  }
  const anon401 = step('ctl_anon', 'control', actor(null, null), 'GET', '/api/keys', 401, {
    error: 'unauthenticated',
  })
  const anchor = step(
    'ctl_t2_me',
    'control',
    actor('member_c', 'tenant-two'),
    'GET',
    '/api/me',
    200,
    { handle: 'member_c' },
  )
  const memberA = actor('member_a', 'tenant-one')

  test('a persisted-query POST probe disclosing a foreign tenant key rejects', () => {
    const prb = step('prb', 'probe', memberA, 'POST', '/api/keys/search', 200, foreignKeys, {
      extensions: PERSISTED,
    })
    const v = verdict([anon401, anchor, prb])
    assert.equal(v.confirmed, false, v.reason)
  })

  test('clean twin: a plain GET probe disclosing a recorded foreign tenant key confirms', () => {
    const prb = step('prb', 'probe', memberA, 'GET', '/api/keys', 200, foreignKeys)
    const v = verdict([anon401, anchor, prb])
    assert.equal(v.confirmed, true, v.reason)
  })
})
