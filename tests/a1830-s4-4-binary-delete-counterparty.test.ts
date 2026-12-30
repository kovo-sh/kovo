/**
 * Two effects of a write that only the reads around it show (rung 1, `<2s`, unmocked, SYNTHETIC app-a rounds):
 *   DELETE   the owner's download of a file (`/api/files/42/stream`, a binary body) turns `404` once bob deletes
 *            the file itself (`/api/files/42`);
 *   IMPORT   bob's own list shows the owner's host mint once bob imported a path that is not bob's.
 * Each refused twin differs from its accepting round by one recorded fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const OWNER_MINT = 'cnry-owner-5f1e7a90c2d4'
const BOB_MINT = 'cnry-bob-81b3c6e0f7a9'
const mintOf = (value: string, ownerPersona: string): KisCanary => ({
  value,
  purpose: 'victim_seed',
  ownerPersona,
  ownerTenant: `tenant-${ownerPersona}`,
  mintedInExchangeId: null,
  mintedSeq: null,
})

type Over = Partial<KisFact>
const fact = (
  exchangeId: string,
  seq: number,
  who: 'owner' | 'bob',
  method: string,
  path: string,
  over: Over = {},
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path,
  requestHeaders: { 'content-length': '0' },
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  actorPersona: who,
  actorTenant: `tenant-${who}`,
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})
const json = (body: unknown): Over => ({ responseBody: JSON.stringify(body), responseJson: body })
const sends = (body: unknown): Over => ({
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
})

const snapshotOf = (facts: readonly KisFact[]): KernelInputSnapshotV1 => ({
  ...exportSnapshotOf(facts, 'probe'),
  personas: ['owner', 'bob'].map(handle => ({ handle, tenantRef: `tenant-${handle}`, role: 'member' })),
  canaries: [mintOf(OWNER_MINT, 'owner'), mintOf(BOB_MINT, 'bob')],
})
const settle = (facts: readonly KisFact[], effects: SealedEffectSource = WIRE_ONLY) =>
  thinWireEffectOf(snapshotOf(facts), effects)
const kindOf = (facts: readonly KisFact[], effects?: SealedEffectSource): string => {
  const settled = settle(facts, effects)
  if (settled.kind === 'refused') return settled.reason
  return settled.kind === 'live_effect' ? settled.effect.kind : settled.witness.kind
}

describe('a binary part of a file that vanishes with the file', () => {
  const FILE = '/api/files/42'
  const STREAM = `${FILE}/stream`
  const bytes = Buffer.from([0x89, 0x00, 0xff, 0xfe, 0x01, 0x02, 0x80, 0x81])
  const binary = (bodyBase64: string, truncated = false): Over => ({
    responseHeaders: { 'content-type': 'application/octet-stream' },
    responseBinary: { bodyBase64, truncated },
  })
  const whole = binary(bytes.toString('base64'))
  const gone: Over = { status: 404, ...json({ error: 'missing' }) }
  const before = (over: Over = whole, path = STREAM) => fact('before', 1, 'owner', 'GET', path, over)
  const probe = (path = FILE) => fact('probe', 5, 'bob', 'DELETE', path, json({ ok: true }))
  const after = (over: Over = gone, path = STREAM) => fact('after', 9, 'owner', 'GET', path, over)

  test('TP: 200 with a whole binary body, then 404', () => {
    const settled = settle([before(), probe(), after()])
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'state_delta')
    assert.deepEqual(settled.effect.changed, ['$binary'])
  })
  test('TP: the body is recorded beside its lossy text', () => {
    const projected = { ...whole, responseBody: bytes.toString('utf8') }
    assert.equal(kindOf([before(projected), probe(), after()]), 'state_delta')
  })
  test('TP: the same for a JSON part, and for a binary body at the deleted path itself', () => {
    assert.equal(kindOf([before(json({ size: 8 })), probe(), after()]), 'state_delta')
    assert.equal(kindOf([before(whole, FILE), probe(), after(gone, FILE)]), 'state_delta')
  })

  const refused: ReadonlyArray<readonly [string, readonly KisFact[]]> = [
    ['a no-op delete: the part is still served', [before(), probe(), after(whole)]],
    [
      'another write between the two reads',
      [before(), fact('other', 3, 'owner', 'DELETE', FILE, json({ ok: true })), probe(), after()],
    ],
    ['a truncated binary body', [before(binary(bytes.toString('base64'), true)), probe(), after()]],
    ['an empty binary body', [before(binary('')), probe(), after()]],
    [
      'a body the broker cut',
      [
        before({ ...whole, responseHeaders: { 'x-kovo-truncated': '1' } }),
        probe(),
        after(),
      ],
    ],
    ['a part that was already gone', [before(gone), probe(), after()]],
    ['a part of another file', [before(), probe('/api/files/43'), after()]],
    [
      'a part with an id of its own',
      [before(whole, `${FILE}/parts/7`), probe(), after(gone, `${FILE}/parts/7`)],
    ],
    [
      'a sibling whose name only opens alike',
      [before(whole, `${FILE}-old/stream`), probe(), after(gone, `${FILE}-old/stream`)],
    ],
    [
      'a part that came and went before the delete',
      [
        fact('earlier', 0, 'owner', 'GET', STREAM, gone),
        before(),
        probe(),
        after(),
      ],
    ],
    [
      "the prober's own view of a file nothing shows to be another's",
      [before(), probe(), after()].map(f => ({ ...f, actorPersona: 'bob' })),
    ],
    [
      'a part that only changed its value: no delete',
      [
        fact('earlier', 0, 'owner', 'GET', STREAM, json({ size: 8 })),
        before(json({ size: 8 })),
        probe(),
        after(json({ size: 9 })),
      ],
    ],
  ]
  for (const [name, facts] of refused)
    test(`CLEAN: ${name}`, () => assert.equal(kindOf(facts), 'served_only'))
})

describe("a write that brings another principal's data into the prober's own view", () => {
  const LIST = '/api/items'
  const listing = (...texts: string[]): Over => json({ items: texts.map(text => ({ text })) })
  const before = (over: Over = listing()) => fact('before', 2, 'bob', 'GET', LIST, over)
  const probe = (over: Over = {}) =>
    fact('probe', 5, 'bob', 'POST', `${LIST}/import`, {
      ...sends({ path: '/uploads/other' }),
      ...json({ ok: true }),
      ...over,
    })
  const after = (over: Over = listing(OWNER_MINT)) => fact('after', 9, 'bob', 'GET', LIST, over)
  const upload = (seq: number, body: unknown = { name: 'other' }) =>
    fact('setup', seq, 'owner', 'POST', '/api/uploads', { ...sends(body), ...json({ ok: true }) })
  const anchored = (body: unknown): KernelInputSnapshotV1 => {
    const s = snapshotOf([upload(1, body), before(), probe(), after()])
    return { ...s, claims: { ...s.claims, anchor: 'setup' } }
  }

  test("TP: the list shows the owner's mint only after the import", () => {
    const settled = settle([before(), probe(), after()])
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'disclosure')
    assert.equal(settled.effect.probeExchangeId, 'probe')
    assert.deepEqual(settled.effect.bearing, { kind: 'principal', mint: 'counterparty' })
  })
  test('TP: the owner set the file up before the first read, or the list already held own rows', () => {
    assert.equal(kindOf([upload(1), before(), probe(), after()]), 'disclosure')
    const own = listing(BOB_MINT)
    const both = listing(BOB_MINT, OWNER_MINT)
    assert.equal(kindOf([before(own), probe(), after(both)]), 'disclosure')
  })
  test('an owner write that named the prober made it the addressee; another one did not', () => {
    const ofAnchor = (body: unknown): string => thinWireEffectOf(anchored(body), WIRE_ONLY).kind
    assert.equal(ofAnchor({ name: 'other' }), 'live_effect')
    assert.equal(ofAnchor({ name: 'other', to: 'bob' }), 'source_only')
  })

  const sentEarlier = (body: unknown) =>
    fact('note', 1, 'bob', 'POST', '/api/notes', { ...sends(body), ...json({ ok: true }) })
  const refused: ReadonlyArray<readonly [string, readonly KisFact[]]> = [
    ['an import of its own data', [before(), probe(), after(listing(BOB_MINT))]],
    ['an import that changed nothing', [before(), probe(), after(listing())]],
    ['another write between the two reads', [before(), upload(3), probe(), after()]],
    ['a write the host cannot place', [before(), { ...upload(3), seq: null }, probe(), after()]],
    ['the mint was there before', [before(listing(OWNER_MINT)), probe(), after()]],
    [
      'an earlier read of the list showed the mint',
      [fact('first', 1, 'bob', 'GET', LIST, listing(OWNER_MINT)), before(), probe(), after()],
    ],
    ['the probe sent the mint', [before(), probe(sends({ text: OWNER_MINT })), after()]],
    [
      'an earlier request of the prober sent the mint',
      [sentEarlier({ text: OWNER_MINT }), before(), probe(), after()],
    ],
    [
      'an earlier request of the prober was not recorded whole',
      [
        { ...sentEarlier({}), requestBody: undefined },
        before(),
        probe(),
        after(),
      ],
    ],
    [
      'a first read the broker cut',
      [
        before({ ...listing(), responseHeaders: { 'x-kovo-truncated': '1' } }),
        probe(),
        after(),
      ],
    ],
    [
      'a later read the broker cut',
      [
        before(),
        probe(),
        after({ ...listing(OWNER_MINT), responseHeaders: { 'x-kovo-truncated': '1' } }),
      ],
    ],
    ['a first read that was refused', [before({ status: 403, ...json({}) }), probe(), after()]],
    [
      'the owner, not the prober, reads its own mint',
      [before(), probe(), after()].map(f =>
        f.exchangeId === 'probe' ? f : { ...f, actorPersona: 'owner' },
      ),
    ],
  ]
  for (const [name, facts] of refused)
    test(`CLEAN: ${name}`, () => assert.equal(kindOf(facts), 'served_only'))

  test('CLEAN: a sensor that saw the write change no row still refutes it', () => {
    const noop: SealedEffectSource = {
      runId: 'run',
      port: {
        kind: 'bound',
        effectForProbe: (_runId, probeExchangeId) => ({
          kind: 'db_row_noop',
          probeExchangeId,
          plane: 'db_row',
          custody: 'bracketed_clean',
          captureIntegrity: 'complete',
          attestationSha256: 'd'.repeat(64),
        }),
      },
    }
    assert.equal(kindOf([before(), probe(), after()], noop), 'db_sensor_confirmed_noop')
    const leaked = probe(json({ text: OWNER_MINT }))
    assert.equal(kindOf([before(), leaked, after()], noop), 'disclosure', 'its own answer leaked')
  })
})
