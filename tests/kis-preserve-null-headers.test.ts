/**
 * An unrecorded (`null`) header value survives storage. The kernel reads one as a partly recorded header plane and
 * refuses the round; stored as the text `"null"`, or dropped, the same round replayed as a confirmed finding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { noiseSeedOf } from '../scripts/lib/clean-twin-noise-lane.mts'
import { observeCapsule, observePersisted } from '../scripts/lib/clean-twin-obligation.mts'
import {
  headerMapToLines,
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { capsuleFactViewOf } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { syncDeclaredLength } from '../src/server/verify/replay/kis-wire-fidelity.ts'

const PIN =
  'tests/parity/corpus/r305-d17-m1-channel-seals-fp.json#d17-m1-off-probe-headers-partly-recorded-fp'
const OFF_PROBE = 'admin-save'
const SECRET = 'live-session-value-77aa19'

const { sealerPins } = loadAllCorpusSeeds()

/** The recorded clean twin, its off-probe request and response headers extended by `extra`. */
function twinWith(extra: Readonly<Record<string, unknown>>) {
  const pin = sealerPins.find(p => p.fixture === PIN)
  assert.ok(pin, PIN)
  const { subject } = noiseSeedOf(pin.caseId, pin.pin).capture()
  assert.ok(subject.kind === 'kis')
  const snapshot = structuredClone(subject.snapshot) as KernelInputSnapshotV1
  const arm = snapshot.causal?.ledger.find(e => e.exchangeId === OFF_PROBE)
  assert.ok(arm)
  const { 'x-banner': _unrecorded, ...recorded } = arm.requestHeaders ?? {}
  Object.assign(arm, {
    requestHeaders: { ...recorded, ...extra },
    responseHeaders: { ...arm.responseHeaders, ...extra },
  })
  return { ...subject, snapshot }
}
const storedArmOf = (s: KernelInputSnapshotV1) => {
  const arm = sanitizeKernelInputSnapshot(s).causal?.ledger.find(e => e.exchangeId === OFF_PROBE)
  assert.ok(arm)
  return arm
}

for (const [name, value] of [
  ['a null value', null],
  ['an undefined value', undefined],
  ['a list value', ['a', 'b']],
  ['a list with an unrecorded element', ['a', null]],
] as const)
  test(`${name} off the probe is refused in storage exactly as live`, () => {
    const subject = twinWith({ 'x-banner': value })
    const refused = { kind: 'rejected', guard: 'causal_effect_unwitnessed' }
    assert.deepEqual(observeCapsule(subject), [refused, refused])
    assert.deepEqual(observePersisted(subject), refused)
  })

test('the same round with a fully recorded header plane still confirms, live and stored', () => {
  const subject = twinWith({ 'x-banner': 'office' })
  for (const o of [...observeCapsule(subject), observePersisted(subject)])
    assert.equal(o.kind, 'confirmed')
})

test('the sanitizer keeps unrecorded values and list shapes, and seals every listed string', () => {
  const { snapshot } = twinWith({
    'x-null': null,
    'x-undefined': undefined,
    'x-list': ['a', null, 'b'],
    'x-text': 'null',
    'x-api-key': [SECRET, null],
  })
  const { requestHeaders, responseHeaders } = storedArmOf(snapshot)
  for (const headers of [requestHeaders, responseHeaders]) {
    const h: Readonly<Record<string, unknown>> = headers ?? {}
    assert.equal(h['x-null'], null)
    assert.ok('x-undefined' in h)
    assert.equal(h['x-undefined'], undefined)
    assert.deepEqual(h['x-list'], ['a', null, 'b'])
    assert.equal(h['x-text'], 'null')
    const key = h['x-api-key']
    assert.ok(Array.isArray(key))
    assert.match(String(key[0]), /^kis-fp-[0-9a-f]{16}$/)
    assert.equal(key[1], null)
  }
  const stored = sanitizeKernelInputSnapshot(snapshot)
  assert.ok(!JSON.stringify(stored).includes(SECRET))
  assert.deepEqual(sanitizeKernelInputSnapshot(stored), stored, 'idempotent')
})

test('the derived fact view marks an unrecorded value null and joins a recorded list', () => {
  const { snapshot } = twinWith({
    'x-null': null,
    'x-partial': ['a', null],
    'x-list': ['a', 'b'],
    location: ['/a', '/b'],
  })
  const fact = capsuleFactViewOf(snapshot, { kind: 'post_w1' })?.find(
    f => f.exchangeId === OFF_PROBE,
  )
  assert.ok(fact)
  for (const headers of [fact.requestHeaders, fact.responseHeaders]) {
    const h: Readonly<Record<string, unknown>> = headers ?? {}
    assert.equal(h['x-null'], null)
    assert.equal(h['x-partial'], null)
    assert.equal(h['x-list'], 'a, b')
    assert.equal(h['content-type'], 'application/json')
    assert.ok(!('location' in h), 'an ambiguous redirect target stays out')
  }
})

test('header lines name an unrecorded value without a made-up text', () => {
  assert.equal(
    headerMapToLines({ accept: '*/*', 'x-banner': null, 'x-kis-raw-0': 'raw line' }),
    'accept: */*\r\nx-banner\r\nraw line',
  )
})

test('a re-derived Content-Length never fills in an unrecorded one', () => {
  const headers = { 'content-length': '4', 'Content-Length': null, 'CONTENT-LENGTH': ['4', null] }
  assert.deepEqual(
    syncDeclaredLength(
      headers as unknown as Parameters<typeof syncDeclaredLength>[0],
      { text: 'abcd' },
      { text: 'abcdef' },
      false,
    ),
    { 'content-length': '6', 'Content-Length': null, 'CONTENT-LENGTH': ['6', null] },
  )
})
