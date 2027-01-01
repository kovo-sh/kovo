/**
 * The stored copy of a capsule keeps the evidence the kernel judged: a key relayed inside a Basic password, a compact
 * JWS beside another one, a signed baseline JWS and a short token repeated over earlier rounds, all without one
 * credential byte in storage.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { noiseSeedOf } from '../scripts/lib/clean-twin-noise-lane.mts'
import { KNOWN_PERSISTED_DRIFT, persistedPins } from '../scripts/lib/clean-twin-persisted-lane.mts'
import { jwsIn, readJws } from '../src/server/kernel/support/jwt-wire-carrier.ts'
import { isWireIdentityValue } from '../src/server/kernel/support/wire-identity-floor.ts'
import {
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { credentialSlotSeal } from '../src/server/verify/replay/kis-credential-slot-seal.ts'
import {
  fingerprintOf,
  sealedSpansOf,
  showsSealedCredential,
} from '../src/server/verify/replay/kis-fingerprint.ts'
import { redactKeepingCanaries } from '../src/server/verify/replay/kis-wire-fidelity.ts'

const DIR = 'tests/parity/corpus'
const OWNER_KEY = 'tk-9Qw4Lm2Zr8'
const BASIC = Buffer.from(`api:${OWNER_KEY}`).toString('base64')
const OTHER_JWS =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1LW90aGVyIn0.b3RoZXItc2lnbmF0dXJlLTAxMjM0NTY3ODk'
const BASELINE_JWS =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1LTEwMCJ9.Z2VudWluZS1pc3N1ZXItc2lnbmF0dXJlLWJ5dGVzLTAx'

const PINS = {
  basic: `${DIR}/r305-c111-ws-p0-nested-link-fragment-basic-299d8d8dccef-fp.json#c111-ws-p0-basic-password-relays-owner-key-fp`,
  secondJws: `${DIR}/fn6-k7b-jwt-query-body-carriers-fp.json#query-second-distinct-jws-fp`,
  baselineJws: `${DIR}/r305-jwt-alg-none-missing-or-unparsed-baseline-fp.json#alg-none-signed-baseline-bearer-tp`,
  priorBodyLink: `${DIR}/r305-k6-small-domain-prior-round-body-link-b2fe00ec0e9d-fp.json#b2fe-prior-round-probe-addresses-minted-object-tp`,
  priorHeldLeaf: `${DIR}/r305-k6-small-domain-prior-round-held-leaf-r2rev-fp.json#r2rev-prior-round-probe-targets-minted-object-tp`,
} as const

const { sealerPins } = loadAllCorpusSeeds()
const pinOf = (fixture: string) => {
  const pin = sealerPins.find(p => p.fixture === fixture)
  assert.ok(pin, fixture)
  return pin
}
const liveOf = (fixture: string): KernelInputSnapshotV1 => {
  const { caseId, pin } = pinOf(fixture)
  const { subject } = noiseSeedOf(caseId, pin).capture()
  assert.ok(subject.kind === 'kis')
  return subject.snapshot as KernelInputSnapshotV1
}
/** The recorded wire arms only: a fixture's custody HMAC labels are no wire bytes. */
const wireOf = (s: KernelInputSnapshotV1) =>
  s.causal!.ledger.map(e => [
    e.pathAndQuery,
    e.requestHeaders,
    e.requestBody,
    e.responseHeaders,
    e.responseBody,
  ])
const armOf = (s: KernelInputSnapshotV1, id: string) =>
  s.causal!.ledger.find(e => e.exchangeId === id)!
const seal = credentialSlotSeal([], [])

describe('a stored capsule replays its live verdict', () => {
  test('no pin is allowlisted, and none of the five recorded drifts drifts', () => {
    assert.equal(KNOWN_PERSISTED_DRIFT.size, 0)
    const report = persistedPins(Object.values(PINS).map(pinOf))
    assert.deepEqual([report.capsules, report.drift, report.uncapturable], [5, [], []])
  })

  for (const [name, fixture, secrets] of [
    ['basic', PINS.basic, [OWNER_KEY, BASIC]],
    ['second JWS', PINS.secondJws, [OTHER_JWS, ...OTHER_JWS.split('.').slice(1)]],
    ['baseline JWS', PINS.baselineJws, [BASELINE_JWS, ...BASELINE_JWS.split('.').slice(1)]],
    ['prior round', PINS.priorBodyLink, ['"t-1"', 'sid=owner']],
    ['prior held leaf', PINS.priorHeldLeaf, ['"t-1"', 'sid=owner']],
  ] as const)
    test(`${name}: sanitizing twice changes nothing and no credential byte is left`, () => {
      const live = liveOf(fixture)
      const stored = sanitizeKernelInputSnapshot(live)
      assert.deepEqual(sanitizeKernelInputSnapshot(stored), stored)
      for (const secret of secrets) {
        assert.ok(JSON.stringify(live).includes(secret), 'the live capsule carries it')
        assert.ok(!JSON.stringify(wireOf(stored)).includes(secret), 'the stored one does not')
      }
    })
})

describe('Basic credentials', () => {
  test('the password half seals to what the issuing body does', () => {
    const stored = sanitizeKernelInputSnapshot(liveOf(PINS.basic))
    const { apiKey } = JSON.parse(armOf(stored, 'invite').responseBody!) as { apiKey: string }
    const header = String(armOf(stored, 'join').requestHeaders!.authorization)
    assert.ok(header.startsWith('Basic '))
    const [, password] = Buffer.from(header.slice(6), 'base64').toString('utf8').split(':')
    assert.equal(password, apiKey)
    assert.equal(apiKey, fingerprintOf(OWNER_KEY))
  })

  test('either half, an empty half and missing padding keep their shape; other base64 stays opaque', () => {
    const encode = (t: string) => Buffer.from(t).toString('base64')
    const halves = (v: string) => Buffer.from(seal(v), 'base64').toString('utf8').split(':')
    assert.deepEqual(halves(encode(`${OWNER_KEY}:`)), [fingerprintOf(OWNER_KEY), ''])
    assert.deepEqual(halves(encode(`:${OWNER_KEY}`)), ['', fingerprintOf(OWNER_KEY)])
    const bare = BASIC.replaceAll('=', '')
    assert.notEqual(bare, BASIC)
    assert.notEqual(seal(bare), seal(BASIC))
    assert.deepEqual(halves(bare), halves(BASIC))
    for (const opaque of [encode('no separator here'), encode('a:b\u0000c'), 'not base64: at all'])
      assert.equal(seal(opaque), fingerprintOf(opaque))
    for (const v of [BASIC, bare, encode(`${OWNER_KEY}:`), encode(`:${OWNER_KEY}`)]) {
      assert.equal(seal(seal(v)), seal(v))
      assert.ok(showsSealedCredential(seal(v).toLowerCase()))
      const text = `saw ${seal(v)} here`
      assert.equal(redactKeepingCanaries(text, []), text, 'the free-text scrub keeps a sealed pair')
    }
  })
})

describe('compact JWS', () => {
  const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  const head = part({ alg: 'HS256', kid: 'private-kid-01' })
  const none = part({ alg: 'none' })
  const claims = part({ sub: 'private-subject' })
  const text = Buffer.from('not a claims object').toString('base64url')
  const sig = 'c2lnbmF0dXJlLXZhbHVl'

  test('the kernel reads the sealed token as it read the live one, and only a fingerprint is left of it', () => {
    const tokens = [
      `${head}.${claims}.${sig}`,
      `${head}.${text}.${sig}`,
      `${head}.${claims}.`,
      `${none}.${claims}.`,
      `${none}.${text}.`,
      `${none}.${claims}.${sig}`,
      `${head}.${claims}.${sig}A`,
    ]
    for (const token of tokens) {
      const sealed = seal(token)
      assert.ok(readJws(token) !== null)
      assert.deepEqual(readJws(sealed), readJws(token), token)
      assert.equal(sealed.endsWith('.'), token.endsWith('.'))
      assert.equal(seal(sealed), sealed)
      assert.deepEqual(sealedSpansOf(sealed), [[0, sealed.length]])
      assert.ok(showsSealedCredential(sealed.toLowerCase()))
      assert.equal(redactKeepingCanaries(`saw ${sealed} here`, []), `saw ${sealed} here`)
      for (const segment of token.split('.').filter(s => s !== '' && s !== none))
        assert.ok(!sealed.includes(segment))
    }
    assert.equal(new Set(tokens.map(seal)).size, tokens.length, 'distinct tokens stay distinct')
  })

  test('a token that only borrows the sealed framing is sealed, never kept', () => {
    const [sealedHead, sealedClaims] = seal(`${head}.${claims}.${sig}`).split('.')
    for (const forged of [
      `${sealedHead}.${claims}.${sig}`,
      `${sealedHead}.${sealedClaims}.${sig}`,
      `${sealedHead}.${part({ kis: 'kis-fp-0011223344556677', sub: 'private' })}.${sig}`,
      `${sealedHead}.${part({ kis: '[redacted:private-value]' })}.${sig}`,
    ]) {
      assert.notEqual(seal(forged), forged)
      assert.ok(!seal(forged).includes(sig))
    }
  })

  test('the second JWS of a target stays a second distinct JWS', () => {
    const stored = sanitizeKernelInputSnapshot(liveOf(PINS.secondJws))
    const target = armOf(stored, 'probe').pathAndQuery ?? ''
    const query = [...new URLSearchParams(target.split('?')[1]).values()]
    assert.equal(new Set(query.flatMap(jwsIn)).size, 2)
  })
})

describe('short tokens', () => {
  test('a value under the wire identity floor never seals to a handle; one on it still does', () => {
    const digit = /[0-9]/
    for (const v of ['t-1', 'word', 'a1 b2']) {
      assert.ok(!digit.test(fingerprintOf(v)), v)
      assert.notEqual(fingerprintOf(v), fingerprintOf(`${v}x`))
    }
    // A bare decimal is as likely an object id: it keeps the mark.
    for (const v of [OWNER_KEY, '991823', 's3cr3t-session-a', `a ${OWNER_KEY}`]) {
      assert.match(fingerprintOf(v), digit)
      assert.ok(isWireIdentityValue(fingerprintOf(v)))
    }
  })

  test('one short token is one fingerprint on every round', () => {
    const stored = sanitizeKernelInputSnapshot(liveOf(PINS.priorBodyLink))
    const tokens = [...JSON.stringify(stored.causal).matchAll(/"x-csrf-token":"([^"]+)"/g)]
    assert.ok(tokens.length > 8)
    assert.deepEqual([...new Set(tokens.map(m => m[1]))], [fingerprintOf('t-1')])
  })
})
