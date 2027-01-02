/**
 * Three effects on another principal that Tier 2 used to read as nothing (rung 1, `<5s`, `$0`, unmocked, SYNTHETIC app-a):
 *   1. a password the host minted, set on somebody else's account, is no factor of its sender's own;
 *   2. a value of a counterparty's record that stood still moves with a write that names the record only by an id it sent,
 *      or only through the container an earlier write put it into;
 *   3. a counterparty's row beside the judged one changes in the capsule's own DB bracket.
 * Every accepted round stands beside the clean twins that are still refused.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { DbRowObservation, RowOwnerCustody } from '../src/server/host-db-snapshot-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { changesAuthorityOn } from '../src/server/verify/policy-corroboration/authority-gain.ts'
import { dbRowEffectOf } from '../src/server/verify/policy-corroboration/db-row-effect.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  settleWitnessEffect,
  thinWireEffectOf,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { fingerprintOf, sealCredential } from '../src/server/verify/replay/kis-fingerprint.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  ACTOR,
  bracketScenario,
  owned,
  OWNER,
  recordCells,
  row,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://app-a.test'
const JSON_TYPE = { 'content-type': 'application/json' }

type Over = Partial<KisFact>
const fact = (
  exchangeId: string,
  seq: number,
  who: string | null,
  method: string,
  path: string,
  over: Over = {},
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: ORIGIN, method, path, status: 200, stateUniverse: { kind: 'fork', forkId: 'f' } },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'team-a', isAnonymous: who === null },
  ...over,
})
const json = (body: unknown): Over => ({ responseBody: JSON.stringify(body), responseJson: body })
const sending = (body: unknown): Over => ({ requestBody: JSON.stringify(body) })
const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!

describe('1. a write that submits a hidden value, and what it opened', () => {
  const MINT = 'kovo-mut-7d10c4e95ab2'
  const SEALED_MINT = sealCredential(MINT, fingerprintOf)
  const OWN = fingerprintOf('synthetic-own-factor-01')
  const VAULT = '/api/users/4/vault'
  const canary: KisCanary = {
    ...{ value: MINT, purpose: 'attacker_mutation', ownerPersona: 'member' },
    ...{ ownerTenant: 'team-a', mintedInExchangeId: null, mintedSeq: null },
  }

  /** User 4's vault refuses the member before its write and serves it after. */
  function opened(password: string, over: Over = {}, shown: unknown = {}) {
    const facts = [
      fact('superior', 1, 'admin', 'GET', VAULT, json({ note: 'Harbour plan', shown })),
      fact('anon', 2, null, 'GET', VAULT, { status: 401, ...json({ error: 'sign in' }) }),
      fact('before', 3, 'member', 'GET', VAULT, { status: 403, ...json({ error: 'not yours' }) }),
      fact('w', 4, 'member', 'POST', '/api/users/4/reset-password', {
        ...{ ...sending({ password }), ...json({ ok: true }) },
        ...over,
      }),
      fact('after', 5, 'member', 'GET', VAULT, json({ note: 'Harbour plan' })),
    ]
    const snapshot: KernelInputSnapshotV1 = {
      ...exportSnapshotOf(facts, 'w'),
      ...{ oracle: 'access_control', reasonCode: 'missing_witness_role', canaries: [canary] },
      personas: ['member', 'admin'].map(handle => ({ handle, tenantRef: 'team-a', role: null })),
    }
    const rows = wireSummariesOf(
      facts.map(f => ({
        ...{ id: f.exchangeId, origin: ORIGIN, method: f.method, pathAndQuery: f.path },
        ...{ personaHandle: f.actorPersona, status: f.status, forkId: 'f' },
        ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
        ...{ responseBody: String(f.responseBody) },
        ...(typeof f.requestBody === 'string' ? { requestBody: f.requestBody } : {}),
      })),
    )
    const run = {
      ...NO_RUN_AUTHORITY,
      flips: authorityFlipReader(rows),
      record: () => authorityRecordOf(rows),
    }
    const { wire } = settleWitnessEffect(snapshot, WIRE_ONLY, run)
    return [
      changesAuthorityOn(snapshot, probeOf(snapshot)),
      wire.kind === 'live_effect' ? wire.effect.kind : wire.kind,
    ]
  }
  const GAINED = [true, 'authority_gain']
  const NOTHING = [false, 'accepted_write']

  test('TP: a host mint set on another account, sealed by the capsule or as the host sent it', () => {
    assert.notEqual(SEALED_MINT, MINT)
    assert.deepEqual(opened(SEALED_MINT), GAINED)
    assert.deepEqual(opened(MINT), GAINED)
  })
  test('CLEAN: a step-up with a sealed value nobody showed, or with a bare placeholder', () => {
    assert.deepEqual(opened(OWN), NOTHING)
    assert.deepEqual(opened('[redacted]'), NOTHING)
    assert.deepEqual(opened(`${SEALED_MINT} [redacted]`), NOTHING, 'beside a mint too')
  })
  test("CLEAN: the sender's own vault secret, though an answer shows it; TP: an invite does not", () => {
    const session: Over = {
      requestHeaders: { ...JSON_TYPE, cookie: `sid=${OWN}` },
      attestedAuthHeaders: ['cookie'],
    }
    assert.deepEqual(opened(OWN, session, { code: OWN }), NOTHING)
    assert.deepEqual(opened(OWN, {}, { code: OWN }), GAINED)
  })
})

/** The effect the production settlement reads off a round, as `<plane>:<leaves>`, else what is left of it. */
function settledOf(facts: readonly KisFact[], over: Partial<KernelInputSnapshotV1['claims']> = {}) {
  const s = exportSnapshotOf(facts, 'p')
  const settled = thinWireEffectOf({ ...s, claims: { ...s.claims, ...over } }, WIRE_ONLY)
  if (settled.kind === 'refused') return settled.reason
  if (settled.kind === 'source_only') return settled.witness.kind
  const { effect } = settled
  return effect.kind === 'state_delta' ? `${effect.plane}:${effect.changed.join(',')}` : effect.kind
}

describe("2. a counterparty's record that stood still until the write", () => {
  const PRODUCT = '/api/products/7'
  const stock = (id: string, seq: number, qty: number, who = 'owner', path = PRODUCT) =>
    fact(id, seq, who, 'GET', path, json({ name: 'Lamp', qty }))
  const OK = json({ ok: true })
  const filled = (path = '/api/carts/9/items', productId = 7, over: Over = {}, seq = 1) =>
    fact('fill', seq, 'bob', 'POST', path, { ...sending({ productId }), ...OK, ...over })
  const checkout = (body: unknown = {}, path = '/api/carts/9/checkout') =>
    fact('p', 5, 'bob', 'POST', path, { ...sending(body), ...OK })
  const [first, second, last] = [stock('r1', 2, 100), stock('r2', 3, 100), stock('r3', 7, 95)]
  const QTY = 'http_readback:qty'

  test('TP: held by the container the write acts on', () => {
    assert.equal(settledOf([filled(), first, second, checkout(), last]), QTY)
  })
  test('CLEAN: a counter that drifts, or one read alone before the write', () => {
    const drifting = [stock('r1', 2, 10), stock('r2', 3, 11), checkout(), stock('r3', 7, 12)]
    assert.equal(settledOf([filled(), ...drifting]), 'accepted_write')
    assert.equal(settledOf([filled(), second, checkout(), last]), 'accepted_write')
    // Nor does a word the write sent, shown under another name, stand in for the second read.
    const state = (id: string, seq: number, status: string) =>
      fact(id, seq, 'owner', 'GET', PRODUCT, json({ status }))
    const echoed = [state('r2', 3, 'open'), checkout({ note: 'sold' }), state('r3', 7, 'sold')]
    assert.equal(settledOf([filled(), ...echoed]), 'accepted_write')
  })
  test('CLEAN: a value that moves again after the write, a clock, or another write in the window', () => {
    const again = stock('r4', 8, 90)
    assert.equal(settledOf([filled(), first, second, checkout(), last, again]), 'accepted_write')
    const seen = (id: string, seq: number, at: string) =>
      fact(id, seq, 'owner', 'GET', PRODUCT, json({ at }))
    const [t0, t1] = ['2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z']
    const clock = [seen('r1', 2, t0), seen('r2', 3, t0), checkout(), seen('r3', 7, t1)]
    assert.equal(settledOf([filled(), ...clock]), 'accepted_write')
    const other = fact('w', 6, 'owner', 'POST', '/api/jobs/nightly', { ...sending({}), ...OK })
    assert.equal(settledOf([filled(), first, second, checkout(), other, last]), 'accepted_write')
  })
  test('CLEAN: another container or record, a refused fill, one of another round or after the write', () => {
    for (const [name, fill, claims] of [
      ['another cart', filled('/api/carts/8/items')],
      ['another product', filled(undefined, 8)],
      ['refused', filled(undefined, 7, { status: 403 })],
      ['another fork', filled(undefined, 7, { stateUniverse: { kind: 'fork', forkId: 'g' } })],
      ['after the write', filled(undefined, 7, {}, 8)],
      ['run-wide', filled(), { transcript: ['r1', 'r2', 'p', 'r3'], priorRunGrants: ['fill'] }],
    ] as const)
      assert.equal(
        settledOf([fill, first, second, checkout(), last], claims),
        'accepted_write',
        name,
      )
    assert.equal(settledOf([first, second, checkout(), last]), 'accepted_write', 'no fill at all')
  })
  test("CLEAN: the prober's own view of it", () => {
    const own = [stock('r1', 2, 100, 'bob'), stock('r2', 3, 100, 'bob')]
    const round = [filled(), ...own, checkout(), stock('r3', 7, 95, 'bob')]
    assert.equal(settledOf(round), 'accepted_write')
  })

  test('TP: named by an id the write sent; CLEAN: drifting, read once, or another id', () => {
    const order = (productId: number) => checkout({ productId }, '/api/orders')
    assert.equal(settledOf([first, second, order(7), last]), QTY)
    assert.equal(settledOf([stock('r1', 2, 101), second, order(7), last]), 'accepted_write')
    assert.equal(settledOf([second, order(7), last]), 'accepted_write')
    assert.equal(settledOf([first, second, order(8), last]), 'accepted_write')
  })
})

describe('3. a row beside the judged one in the DB bracket', () => {
  const still = recordCells()
  const flipped = { ...still, exported: ['boolean', 'true'] } as const
  const product = (owner: RowOwnerCustody, qty: string): DbRowObservation =>
    row('products', 'product-7', owner, { name: ['text', 'Lamp'], qty: ['signed_int', qty] })
  function effectOf(o: BracketScenario) {
    const { req } = bracketScenario({ mode: 'write', extraTables: ['products'], ...o })
    const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
    const text = JSON.stringify(inlineKernelInputSnapshot(sealed))
    const read = readKernelInputSnapshot(text, KIS_INLINE_ONLY)
    assert.ok(read.ok, JSON.stringify(read))
    const effect = dbRowEffectOf(read.snapshot)
    if (effect === null) return null
    assert.ok(effect.kind === 'db_row_mutation')
    return [effect.kind, effect.table, ...effect.changedColumns]
  }
  /** The judged row stands still while the product's stock reads `at` over the four snapshots. */
  const beside = (
    owner: RowOwnerCustody,
    at: readonly [string, string, string, string] = ['100', '100', '95', '95'],
  ): BracketScenario => {
    const [s0, s1, s2, s3] = at.map(qty => [product(owner, qty)])
    return {
      target: { s0: still, s1: still, s2: still, s3: still },
      extra: { s0: s0!, s1: s1!, s2: s2!, s3: s3! },
    }
  }

  test("TP: a counterparty's row the write changed; the judged row still speaks first", () => {
    assert.deepEqual(effectOf(beside(owned(OWNER))), ['db_row_mutation', 'products', 'qty'])
    const both = { ...beside(owned(OWNER)), target: { s2: flipped, s3: flipped } }
    assert.deepEqual(effectOf(both), ['db_row_mutation', 'records', 'exported'])
  })
  test("CLEAN: the caller's own row, or one no principal is attested to hold", () => {
    assert.equal(effectOf(beside(owned(ACTOR))), null)
    assert.equal(effectOf(beside({ kind: 'no_owner_fk' })), null)
  })
  test('CLEAN: an audit row the write appended, whoever it names', () => {
    const log = [row('audit_log', 'log-1', owned(OWNER), { note: ['text', 'x'] })]
    assert.equal(effectOf({ ...beside(owned(OWNER)), extra: { s2: log, s3: log } }), null)
  })
  test('CLEAN: a row that moved before the write or after it as well', () => {
    assert.equal(effectOf(beside(owned(OWNER), ['101', '100', '95', '95'])), null)
    assert.equal(effectOf(beside(owned(OWNER), ['100', '100', '95', '94'])), null)
  })
})
