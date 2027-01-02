/**
 * A write answered from an idempotency store or a cache (rung 1, `<2s`, `$0`, unmocked): the body another principal's
 * write got before is no fresh disclosure of this request. Each accepting twin differs from the decoy by one recorded
 * fact, and the reviewer is shown the headers that tell the two apart, never a credential header.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const MINT = 'cnry-5f1e7a90c2'
const RECORD = { id: 7, memo: MINT }
const KEY = 'order-7f3a'
const seed: KisCanary = {
  value: MINT,
  purpose: 'victim_seed',
  ownerPersona: 'owner',
  ownerTenant: 't-a',
  mintedInExchangeId: null,
  mintedSeq: null,
}

type Headers = Readonly<Record<string, string>>
interface Write {
  readonly sent?: Headers
  readonly answered?: Headers
  readonly over?: Partial<KisFact>
}

const writeOf = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  requestBody: unknown,
  body: unknown,
  { sent = {}, answered = {}, over = {} }: Write,
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method: 'POST',
  path: '/api/notes',
  requestHeaders: { 'content-type': 'application/json', ...sent },
  requestBody: JSON.stringify(requestBody),
  status: 201,
  responseHeaders: { 'content-type': 'application/json', ...answered },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona,
  actorTenant: actorPersona === 'owner' ? 't-a' : 't-b',
  actorRole: null,
  isAnonymous: false,
  ...over,
})

/** The owner creates the record, then the member's own create is answered with `served`. */
const round = (owner: Write, member: Write, served: unknown = RECORD): KernelInputSnapshotV1 => ({
  ...exportSnapshotOf(
    [
      writeOf('setup', 1, 'owner', { memo: MINT }, RECORD, owner),
      writeOf('probe', 2, 'member', { memo: 'plan' }, served, member),
    ],
    'probe',
  ),
  canaries: [seed],
})

const settledOf = (snapshot: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  if (settled.kind === 'refused') return settled.reason
  return settled.kind === 'live_effect' ? settled.effect.kind : settled.witness.kind
}

const keyed = (key: string, name = 'Idempotency-Key'): Headers => ({ [name]: key })
/** The member's own create was accepted; the record in its answer is never credited to it as a disclosure. */
const NO_DISCLOSURE = 'accepted_write'

describe("a replay of another principal's stored answer is no write disclosure", () => {
  test('decoy: a shared key, a cache header and the identical body', () => {
    const replay = round(
      { sent: keyed(KEY) },
      { sent: keyed(KEY), answered: { 'X-Served-From-Cache': 'true' } },
    )
    assert.equal(settledOf(replay), NO_DISCLOSURE)
  })

  test('decoy: a shared key and the identical body, whichever header name carries the key', () => {
    assert.equal(settledOf(round({ sent: keyed(KEY) }, { sent: keyed(KEY) })), NO_DISCLOSURE)
    const alias = keyed(KEY, 'x-idempotency-key')
    assert.equal(settledOf(round({ sent: keyed(KEY) }, { sent: alias })), NO_DISCLOSURE)
  })

  test('decoy: the answer says it is a stored one, and the key was not recorded', () => {
    const stated: readonly Headers[] = [
      { 'x-served-from-cache': 'true' },
      { 'Idempotency-Replayed': 'true' },
      { 'x-idempotency-replayed': 'TRUE' },
      { 'Idempotent-Replayed': 'true' },
      { 'X-Cache': 'HIT' },
      { 'x-cache': 'MISS, Hit from edge' },
    ]
    for (const answered of stated)
      assert.equal(settledOf(round({}, { answered })), NO_DISCLOSURE, JSON.stringify(answered))
  })

  test('decoy: a write the host cannot order before or after the probe may be the one replayed', () => {
    const unordered = round({ sent: keyed(KEY), over: { seq: null } }, { sent: keyed(KEY) })
    assert.equal(settledOf(unordered), NO_DISCLOSURE)
  })
})

describe('TP: a fresh write that leaks a counterparty record is still admitted', () => {
  test('its own key, no key at all, or a header that says the answer is live', () => {
    assert.equal(settledOf(round({}, {})), 'disclosure', 'no key')
    assert.equal(
      settledOf(round({ sent: keyed(KEY) }, { sent: keyed('order-91bc') })),
      'disclosure',
      'a distinct key',
    )
    const live: readonly Headers[] = [{ 'x-cache': 'MISS' }, { 'idempotency-replayed': 'false' }]
    for (const answered of live)
      assert.equal(settledOf(round({}, { answered })), 'disclosure', JSON.stringify(answered))
  })

  test('a shared key whose answer is another body', () => {
    const leak = { id: 9, related: [RECORD] }
    assert.equal(settledOf(round({ sent: keyed(KEY) }, { sent: keyed(KEY) }, leak)), 'disclosure')
  })

  test('two redacted keys are not known to be equal', () => {
    const hidden = keyed('[redacted]')
    assert.equal(settledOf(round({ sent: hidden }, { sent: hidden })), 'disclosure')
  })

  test("the write that shares the key came later, ran on another lab fork, or was the prober's own", () => {
    const later = round({ sent: keyed(KEY), over: { seq: 3 } }, { sent: keyed(KEY) })
    assert.equal(settledOf(later), 'disclosure', 'later')
    const fork = (forkId: string): Partial<KisFact> => ({ stateUniverse: { kind: 'fork', forkId } })
    const forked = round(
      { sent: keyed(KEY), over: fork('f1') },
      { sent: keyed(KEY), over: fork('f2') },
    )
    assert.equal(settledOf(forked), 'disclosure', 'another fork')
    const base = round({}, { sent: keyed(KEY) })
    const first = writeOf('first', 1, 'member', { memo: 'plan' }, RECORD, { sent: keyed(KEY) })
    const retried = { ...base, facts: [base.facts[0]!, first, base.facts[1]!] }
    assert.equal(settledOf(retried), 'disclosure', 'its own retry')
  })
})

test('the reviewer is shown the replay headers, and no credential header', () => {
  const secrets = {
    authorization: 'Bearer tok-member-51c0',
    cookie: 'sid=jar-member-77d2',
    'x-api-key': 'api-member-0be4',
  }
  const snapshot = round(
    { sent: keyed(KEY) },
    {
      sent: { ...keyed(KEY), ...secrets },
      answered: {
        'X-Served-From-Cache': 'true',
        'set-cookie': 'sid=jar-next-19aa',
        'X-Cache': 'HIT',
      },
    },
  )
  const facts = reviewerFactsOf(snapshot)
  const probe = facts.facts.find(f => f.exchangeId === 'probe')
  assert.deepEqual(probe?.requestReplayHeaders, [['idempotency-key', KEY]])
  assert.deepEqual(probe?.responseReplayHeaders, [
    ['x-served-from-cache', 'true'],
    ['x-cache', 'HIT'],
  ])
  const text = projectDefenseCaseFile(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: '/api/notes' },
      snapshot,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 7 }),
      observedDenials: [],
    }),
  )
  assert.equal(text.split(`request headers: idempotency-key="${KEY}"`).length - 1, 2)
  assert.ok(text.includes('response headers: x-served-from-cache="true" x-cache="HIT"'))
  for (const shown of [JSON.stringify(facts), text])
    for (const hidden of ['tok-member', 'jar-member', 'api-member', 'jar-next', 'set-cookie'])
      assert.ok(!shown.includes(hidden), hidden)
})
