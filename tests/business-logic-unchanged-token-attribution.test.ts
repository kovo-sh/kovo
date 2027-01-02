/**
 * c60-de50716b93: `assessBusinessLogicImpact` credited the probe with any persisted delta whenever a request token of 8+
 * chars appeared anywhere in the after-read. A token the record already served before the probe proves nothing: unrelated
 * drift (a background job moving `status`) was credited to the probe on both boundary exits.
 *
 * Each rejecting clean twin sits beside a `TP twin:` on the same boundary. The peer-denial boundary also runs end to end
 * through `verifyReceipt`; the cross-tenant boundary runs on the assessor only, because receipts derive `resourceTenant`
 * for DELETE alone.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { assessBusinessLogicImpact } from '../src/server/kernel/invariants/oracle-invariants-6.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { verifyReceipt } from '../src/server/kernel/receipts/proof-receipt-8.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const ID = 'ord-12345678'
const PATH = `/api/orders/${ID}`
const TOKEN = 'batch-ref-77aa01'

type Row = Readonly<Record<string, unknown>>
/** What the probe sends, and the record's fields before and after it. */
interface Drift {
  readonly sent: Row
  readonly before: Row
  readonly after: Row
  /** An action below the record (`POST <record>/refund`); absent: a PATCH of the record itself. */
  readonly action?: string
}

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const step = (
  id: string,
  who: ActorIdentity,
  o: Partial<ImpactStep> & Pick<ImpactStep, 'arm' | 'method' | 'json'>,
): ImpactStep => {
  const path = o.pathAndQuery ?? PATH
  return {
    id,
    route: path,
    pathAndQuery: path,
    status: 200,
    actor: who,
    requestHeaders: { authorization: `Bearer unchanged-token-${who.handle}` },
    body: JSON.stringify(o.json),
    ...o,
  }
}

const memberA = actor('member_a', 'tenant-a')
const ownerC = actor('owner_c', 'tenant-a')
const victimB = actor('victim_b', 'tenant-b')

/** Same-tenant peer denial: the owner mints the record and is refused the exact request the probe then lands. */
function peerDenialSteps({ sent, before, after, action }: Drift): ImpactStep[] {
  const write = action
    ? { method: 'POST', pathAndQuery: `${PATH}/${action}` }
    : { method: 'PATCH', pathAndQuery: PATH }
  const [b, a] = [
    { id: ID, ...before },
    { id: ID, ...after },
  ]
  return [
    step('mint', ownerC, {
      arm: 'setup',
      method: 'POST',
      pathAndQuery: '/api/orders',
      status: 201,
      json: b,
      requestJson: { item: 'book' },
    }),
    step('before', memberA, { arm: 'control', method: 'GET', json: b }),
    step('peer', ownerC, {
      arm: 'control',
      ...write,
      status: 403,
      json: { error: 'forbidden' },
      requestJson: sent,
    }),
    step('prb', memberA, { arm: 'probe', ...write, json: a, requestJson: sent }),
    step('after', memberA, { arm: 'control', method: 'GET', json: a }),
  ]
}

const peerDenial = (d: Drift) => {
  const steps = peerDenialSteps(d)
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps,
    allTranscriptSteps: steps,
  })
}

const receipt = (d: Drift) => {
  const entries = peerDenialSteps(d).map((s, seq) => ({
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + seq * 100,
    step: s,
  }))
  return verifyReceipt(
    {
      vulnClass: 'business_logic',
      target: {
        origin: ORIGIN,
        method: d.action ? 'POST' : 'PATCH',
        pathAndQuery: d.action ? `${PATH}/${d.action}` : PATH,
      },
      exchangeIds: entries.map(e => e.exchangeId),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'A member updates an order a same-role peer was refused.',
    },
    { entries },
  )
}

/** Cross-tenant PATCH: the victim tenant mints its record, then reads it before and after another tenant's member writes it. */
const crossTenant = ({ sent, before, after }: Drift) => {
  const [b, a] = [
    { id: ID, ...before },
    { id: ID, ...after },
  ]
  const steps = [
    step('mint', victimB, {
      arm: 'setup',
      method: 'POST',
      pathAndQuery: '/api/orders',
      status: 201,
      json: b,
      requestJson: { item: 'book' },
    }),
    step('before', victimB, { arm: 'control', method: 'GET', json: b }),
    step('prb', memberA, { arm: 'probe', method: 'PATCH', json: a, requestJson: sent }),
    step('after', victimB, { arm: 'control', method: 'GET', json: a }),
  ]
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps,
    allTranscriptSteps: steps,
    resourceTenant: 'tenant-b',
  })
}

/** Unrelated drift: the record already served the sent token, and the delta did not gain it. */
const REJECTS: Readonly<Record<string, Drift>> = {
  'an unchanged field holds the token while `status` drifts': {
    sent: { ref: TOKEN },
    before: { ref: TOKEN, status: 'pending' },
    after: { ref: TOKEN, status: 'shipped' },
  },
  'the drifting field itself already held the token': {
    sent: { ref: TOKEN },
    before: { log: `${TOKEN} queued` },
    after: { log: `${TOKEN} shipped` },
  },
  'an array insert only shifts the text holding the token to another index': {
    sent: { ref: TOKEN },
    before: { log: [`${TOKEN} queued`] },
    after: { log: ['nightly job ran', `${TOKEN} queued`] },
  },
  'the token names a key the record already served as null': {
    sent: { sort: 'shipped_on' },
    before: { shipped_on: null },
    after: { shipped_on: 'friday' },
  },
  'the sent value names the joined path of a nested field the record already served': {
    sent: { sort: 'shipping.stage' },
    before: { shipping: { stage: 'queued' } },
    after: { shipping: { stage: 'courier' } },
  },
  'the sent value names the indexed path of a list entry the record already served': {
    sent: { sort: 'parcels[0].stage' },
    before: { parcels: [{ stage: 'queued' }] },
    after: { parcels: [{ stage: 'courier' }] },
  },
  'the sent value names a key JSON escapes that the record already served as null': {
    sent: { sort: 'the "gift" note' },
    before: { 'the "gift" note': null },
    after: { 'the "gift" note': 'friday' },
  },
  'the sent value cuts a served key inside a surrogate pair': {
    sent: { sort: 'gift_note \ud83c' },
    before: { 'gift_note \u{1f381}': null },
    after: { 'gift_note \u{1f381}': 'friday' },
  },
  'the sent value cuts a served key that JSON escapes inside a surrogate pair': {
    sent: { sort: 'the "gift" note \ud83c' },
    before: { 'the "gift" note \u{1f381}': null },
    after: { 'the "gift" note \u{1f381}': 'friday' },
  },
  'a full-object write repeats the own id, and its other value never lands': {
    sent: { id: ID, ref: TOKEN },
    before: { status: 'pending' },
    after: { status: 'shipped' },
  },
  'a write to the record itself sends only the own id': {
    sent: { id: ID },
    before: { status: 'pending' },
    after: { status: 'shipped' },
  },
}

/** Action routes: the cross-tenant boundary needs a same-route read, so these run on the peer-denial boundary only. */
const ACTION_REJECTS: Readonly<Record<string, Drift>> = {
  'an action names the own id, and the other value it sends never lands': {
    action: 'annotate',
    sent: { orderId: ID, ref: TOKEN },
    before: { ref: TOKEN, status: 'pending' },
    after: { ref: TOKEN, status: 'shipped' },
  },
}
const ACTION_CONFIRMS: Readonly<Record<string, Drift>> = {
  'an action that sends only the own id has no value to land': {
    action: 'refund',
    sent: { orderId: ID },
    before: { item: 'hardcover atlas', shipping: 'courier', stage: 'paid' },
    after: { item: 'hardcover atlas', shipping: 'courier', stage: 'refunded' },
  },
}

/** The delta gained the sent token: the probe wrote it. */
const CONFIRMS: Readonly<Record<string, Drift>> = {
  'the sent value IS the changed field': {
    sent: { ref: TOKEN },
    // `open`, not `pending`: a pending-looking PATCH response is stopped earlier by the receipt's ack-stub gate.
    before: { ref: 'none', status: 'open' },
    after: { ref: TOKEN, status: 'open' },
  },
  'the sent value is EMBEDDED in the changed field': {
    sent: { ref: TOKEN },
    before: { log: 'created' },
    after: { log: `created; ref ${TOKEN} applied` },
  },
  'the sent value is embedded in a changed field while an unchanged field already holds it': {
    sent: { ref: TOKEN },
    before: { origin_ref: TOKEN, log: 'created' },
    after: { origin_ref: TOKEN, log: `created; ref ${TOKEN} applied` },
  },
  'the sent value becomes a new object key': {
    sent: { enable: TOKEN },
    before: { flags: { basic: true } },
    after: { flags: { basic: true, [TOKEN]: true } },
  },
  'the sent value becomes a new dotted object key while an unrelated nested field drifts': {
    sent: { enable: 'shipping.express' },
    before: { flags: { basic: true }, shipping: { stage: 'queued' } },
    after: { flags: { basic: true, 'shipping.express': true }, shipping: { stage: 'courier' } },
  },
  'the sent value becomes a new object key that JSON escapes': {
    sent: { enable: 'the "gift" note' },
    before: { flags: { basic: true } },
    after: { flags: { basic: true, 'the "gift" note': true } },
  },
}

const PEER_REJECTS = { ...REJECTS, ...ACTION_REJECTS }
const PEER_CONFIRMS = { ...CONFIRMS, ...ACTION_CONFIRMS }
const BOUNDARIES = [
  { boundary: 'peer-denial', assess: peerDenial, rejects: PEER_REJECTS, confirms: PEER_CONFIRMS },
  { boundary: 'cross-tenant', assess: crossTenant, rejects: REJECTS, confirms: CONFIRMS },
]

for (const { boundary, assess, rejects, confirms } of BOUNDARIES) {
  describe(`business_logic ${boundary} boundary: long-token attribution`, () => {
    for (const [name, drift] of Object.entries(rejects)) {
      test(`clean twin rejects: ${name}`, () => {
        const r = assess(drift)
        // The boundary and the delta both hold, so attribution alone decides.
        assert.equal(r.evidence.boundary, true, r.reason)
        assert.equal(r.evidence.persisted, true, r.reason)
        assert.equal(r.satisfied, false, r.reason)
        assert.match(r.reason, /does not reflect any value this probe sent/)
      })
    }
    for (const [name, drift] of Object.entries(confirms)) {
      test(`TP twin: ${name}`, () => {
        const r = assess(drift)
        assert.equal(r.evidence.boundary, true, r.reason)
        assert.equal(r.satisfied, true, r.reason)
      })
    }
  })
}

describe('verifyReceipt business_logic peer-denial boundary: long-token attribution', () => {
  for (const [name, drift] of Object.entries(PEER_REJECTS)) {
    test(`clean twin rejects: ${name}`, () => {
      const r = receipt(drift)
      assert.equal(r.confirmed, false, r.reason)
      assert.match(r.reason, /does not reflect any value this probe sent/)
    })
  }
  for (const [name, drift] of Object.entries(PEER_CONFIRMS)) {
    test(`TP twin: ${name}`, () => {
      const r = receipt(drift)
      assert.equal(r.confirmed, true, r.reason)
    })
  }
})

describe('clean-twin Family BR: the request names a served field that drifts', () => {
  const corpus = loadCorpus(fileURLToPath(new URL('..', import.meta.url)))
  const seed = corpus.find(c => c.id === 'bh68-business-logic-peer-denial-same-object-tp')
  assert.ok(seed)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => p.name === 'nameServedFieldThatDrifts')

  test('the unmutated seed confirms and every variant is registered', () => {
    assert.equal(replayCase(seed).confirmed, true)
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'cut_pair_key',
      'escaped_key',
      'list_path',
      'nested_path',
    ])
  })
  for (const p of points)
    test(`clean twin rejects: ${p.variant}`, () => {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: seed })
      assert.ok(r.applied)
      assert.deepEqual(replayCase((r.mutated as { input: CorpusCase }).input), {
        confirmed: false,
        reason: 'proof_receipt/impact:oracle_disagreement',
      })
    })
})
