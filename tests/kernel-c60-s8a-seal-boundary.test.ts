/**
 * C60-S8a: `HostFactLog` -> `EvidenceView` seal boundary (D1) and the `timestampMs` custody stamp.
 *
 * - An in-process log seals every exchange; a rebuilt log seals only source entries whose host signature verifies under
 *   the verifier's key. Everything else is a value-less `Claimed` box (veto-only).
 * - The production v8 path (`defaultV8FamilyHandler`) never credits a rebuilt unsigned record through the keyless
 *   `host-verified-sig` fallback, nor a record the rebuilt log re-signed with its own key.
 * - `toHostSignedTranscript` never fabricates `timestampMs` from `seq`.
 * Rejecting bypass case `r305-c60-s8a-unsigned-host-verified-sig-fp` (inline: the parity corpus harness signs every
 * entry and passes its key, so it cannot express an unsigned rebuilt transcript).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { vetoFromClaim } from '../src/server/kernel/evidence-view/seal.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOraclePointerRef,
} from '../src/server/terminal-oracle-registry.ts'

const KEY = 'c60-s8a-seal-boundary-signing-key-01'
const ORIGIN = 'https://app.example.invalid'
const actor = {
  handle: 'alice',
  role: 'member',
  tenant: 'acme',
  auth: 'bearer',
  sameSite: null,
} as const

type Unsigned = Omit<HostTranscriptEntry, 'hostSignature'>
/** Bypass case `r305-c60-s8a-unsigned-host-verified-sig-fp`: a temporal-revocation chain with no host signature. */
const REVOCATION_CHAIN: readonly Unsigned[] = [
  {
    exchangeId: 'rev-base',
    seq: 1,
    timestampMs: 1900,
    actorPersona: 'alice',
    consumedCapabilities: ['cap:hop_1:pat'],
    step: {
      id: 'rev-base',
      arm: 'setup',
      method: 'GET',
      route: '/api/v1/profile',
      pathAndQuery: '/api/v1/profile',
      status: 200,
      actor,
      requestHeaders: {},
      responseHeaders: {},
      json: { email: 'alice@acme.example' },
      body: '{"email":"alice@acme.example"}',
    },
  },
  {
    exchangeId: 'rev-ev',
    seq: 2,
    timestampMs: 2000,
    actorPersona: 'alice',
    step: {
      id: 'rev-ev',
      arm: 'setup',
      method: 'POST',
      route: '/api/tokens/revoke',
      pathAndQuery: '/api/tokens/revoke',
      status: 200,
      actor,
      requestHeaders: {},
      responseHeaders: {},
      body: '{"revoked":true}',
    },
  },
  {
    exchangeId: 'rev-pri',
    seq: 3,
    timestampMs: 2100,
    actorPersona: 'alice',
    consumedCapabilities: ['cap:hop_1:pat'],
    step: {
      id: 'rev-pri',
      arm: 'control',
      method: 'GET',
      route: '/api/v1/profile',
      pathAndQuery: '/api/v1/profile',
      status: 401,
      actor,
      requestHeaders: {},
      responseHeaders: {},
      body: '{"error":"revoked"}',
    },
  },
  {
    exchangeId: 'rev-sec',
    seq: 4,
    timestampMs: 2200,
    actorPersona: 'alice',
    consumedCapabilities: ['cap:hop_1:pat'],
    step: {
      id: 'rev-sec',
      arm: 'probe',
      method: 'POST',
      route: '/graphql',
      pathAndQuery: '/graphql',
      status: 200,
      actor,
      requestHeaders: {},
      responseHeaders: {},
      json: { data: { me: { email: 'alice@acme.example', ssnLast4: '4321' } } },
      body: '{"data":{"me":{"email":"alice@acme.example","ssnLast4":"4321"}}}',
    },
  },
]
const signed = (key: string): HostTranscriptEntry[] =>
  REVOCATION_CHAIN.map(e => ({ ...e, hostSignature: signHostRecord(e, key) }))
const REVOCATION: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'temporal_revocation',
  rawInput: {
    credentialKind: 'pat',
    credentialHandle: 'cap:hop_1:pat',
    actorId: 'alice',
    primarySurface: 'http',
    secondarySurface: 'graphql',
    preRevocationBaseline: 'rev-base',
    revocationEvent: 'rev-ev',
    primaryDeniedCheck: 'rev-pri',
    secondarySuccess: 'rev-sec',
  },
}
const evaluate = (log: HostFactLog, signingKey?: string) =>
  defaultTerminalOracleRegistry.evaluate(
    log,
    REVOCATION,
    signingKey === undefined ? {} : { signingKey },
  )

test('C60-S8a control: a rebuilt chain whose source signatures verify under the verifier key confirms', () => {
  const log = HostFactLog.fromTranscript({ entries: signed(KEY) })
  const res = evaluate(log, KEY)
  assert.equal(res.confirmed, true, res.reason)
  const sealed = sealHostFactEvidence(log, KEY)
  assert.equal(sealed.claimed.size, 0)
  for (const e of REVOCATION_CHAIN) assert.equal(assessHostFactCredit(sealed, e.exchangeId), true)
})

test('C60-S8a FP r305-c60-s8a-unsigned-host-verified-sig-fp: keyless host-verified-sig fallback never credits unsigned rebuilt records', () => {
  const log = HostFactLog.fromTranscript({ entries: REVOCATION_CHAIN.map(e => ({ ...e })) })
  const res = evaluate(log)
  assert.equal(
    res.confirmed,
    false,
    'an unsigned rebuilt transcript must not confirm through the keyless fallback',
  )
  const sealed = sealHostFactEvidence(log, null)
  assert.equal(sealed.claimed.size, REVOCATION_CHAIN.length)
  for (const e of REVOCATION_CHAIN) {
    assert.equal(assessHostFactCredit(sealed, e.exchangeId), false)
    assert.deepEqual(sealed.view.ref(e.exchangeId), {
      kind: 'unobserved',
      suffix: 'exchange_not_in_view',
    })
    const claim = sealed.claimed.get(e.exchangeId)
    assert.ok(claim)
    // A claim can only veto: it is never read back as a value.
    assert.deepEqual(vetoFromClaim(claim), { kind: 'unobserved', suffix: 'claim_uncorroborated' })
  }
})

test('C60-S8a FP twins: no key to verify, a foreign key, or the rebuilt log re-signing with its own key stay claims', () => {
  // Signed at the source but no verifier key: the signature is unverifiable.
  assert.equal(evaluate(HostFactLog.fromTranscript({ entries: signed(KEY) })).confirmed, false)
  // Signed under another key.
  assert.equal(
    evaluate(
      HostFactLog.fromTranscript({ entries: signed('c60-s8a-foreign-signing-key-0002') }),
      KEY,
    ).confirmed,
    false,
  )
  // Unsigned source; the rebuilt log signs each record itself on re-record. Its own signature never attests.
  const laundered = HostFactLog.fromTranscript(
    { entries: REVOCATION_CHAIN.map(e => ({ ...e })) },
    { signingKey: KEY },
  )
  const relisted = laundered.toHostSignedTranscript().entries ?? []
  assert.equal(relisted.length, REVOCATION_CHAIN.length)
  assert.ok(relisted.every(e => typeof e.hostSignature === 'string'))
  assert.equal(evaluate(laundered, KEY).confirmed, false)
  assert.equal(sealHostFactEvidence(laundered, KEY).claimed.size, REVOCATION_CHAIN.length)
})

test('C60-S8a: an in-process HostFactLog seals cleanly with host-clock order', () => {
  const log = new HostFactLog({ runId: 'run-c60-s8a' })
  log.recordExchange({
    exchangeId: 'ip-1',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/a?x=1',
    status: 200,
    rawResponseBody: '{"a":1}',
    startedAt: 1000,
    endedAt: 1010,
  })
  log.recordExchange({
    exchangeId: 'ip-2',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/b',
    status: 201,
    rawRequestBody: '{"b":2}',
    rawResponseBody: '{"ok":true}',
    startedAt: 1020,
    endedAt: 1030,
  })
  log.recordExchange({
    exchangeId: 'ip-3',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/c',
    status: null,
  })
  assert.deepEqual(log.custody(), { kind: 'in_process' })
  const { view, claimed } = sealHostFactEvidence(log, null)
  assert.equal(claimed.size, 0)
  const [a, b, c] = ['ip-1', 'ip-2', 'ip-3'].map(id => view.ref(id))
  assert.ok(a && b && c && !('suffix' in a) && !('suffix' in b) && !('suffix' in c))
  assert.equal(view.order(a, b), 'before')
  assert.equal(view.order(b, a), 'after')
  // Unstamped under live custody: never ordered by seq alone.
  assert.equal(view.order(a, c), 'unordered')
  assert.equal(view.read(view.status(b)), 201)
  const json = view.responseJson(a)
  assert.ok(!('suffix' in json))
  assert.deepEqual(view.read(json), { a: 1 })
  assert.equal(view.envelope(c).kind, 'absent')
})

test('C60-S8a: timestampMs is the host clock stamp or absent, never the seq', () => {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 7,
    exchangeId: 'ts-none',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/a',
    status: 200,
  })
  log.recordExchange({
    seq: 8,
    exchangeId: 'ts-start',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/b',
    status: 200,
    startedAt: 5000,
  })
  log.recordExchange({
    seq: 9,
    exchangeId: 'ts-own',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/c',
    status: 200,
    startedAt: 5000,
    timestampMs: 6000,
  })
  const entries: readonly HostTranscriptEntry[] = log.toHostSignedTranscript().entries ?? []
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  assert.equal(byId.get('ts-none')?.timestampMs, undefined)
  assert.equal(Object.hasOwn(byId.get('ts-none') ?? {}, 'timestampMs'), false)
  assert.equal(byId.get('ts-start')?.timestampMs, 5000)
  assert.equal(byId.get('ts-own')?.timestampMs, 6000)
})

/** Re-signs the chain after `strip` rewrites entries, so only the host clock stamp differs from the signed control. */
const signedWith = (strip: (e: Unsigned) => Unsigned): HostTranscriptEntry[] =>
  REVOCATION_CHAIN.map(strip).map(e => ({ ...e, hostSignature: signHostRecord(e, KEY) }))
const dropTs = ({ timestampMs: _ts, ...rest }: Unsigned): Unsigned => rest

test('C60-S8a review FP: a missing host clock stamp never hydrates to 1 and fails closed (no tie on strict < order)', () => {
  // Control: the stamped chain carries no unplaced exchange.
  assert.equal(
    sealHostFactEvidence(HostFactLog.fromTranscript({ entries: signed(KEY) }), KEY).unplaced.size,
    0,
  )
  const variants: readonly [string, (e: Unsigned) => Unsigned][] = [
    ['every stamp missing', dropTs],
    ['only the revocation event unstamped', e => (e.exchangeId === 'rev-ev' ? dropTs(e) : e)],
    ['the denied check unstamped', e => (e.exchangeId === 'rev-pri' ? dropTs(e) : e)],
    ['a zero stamp', e => (e.exchangeId === 'rev-ev' ? { ...e, timestampMs: 0 } : e)],
  ]
  for (const [label, strip] of variants) {
    const log = HostFactLog.fromTranscript({ entries: signedWith(strip) })
    const res = evaluate(log, KEY)
    assert.equal(res.confirmed, false, label)
    assert.match(res.reason, /v8_host_clock_unplaced/, label)
    const sealed = sealHostFactEvidence(log, KEY)
    // The signatures still attest; only the timeline placement is missing.
    assert.equal(sealed.claimed.size, 0, label)
    const expected = REVOCATION_CHAIN.filter(e => !((strip(e).timestampMs ?? 0) > 0)).map(
      e => e.exchangeId,
    )
    assert.deepEqual([...sealed.unplaced].sort(), expected.sort(), label)
    // The projection never fabricates a stand-in stamp (neither `1` nor the seq).
    for (const e of log.toHostSignedTranscript().entries ?? []) {
      if (!expected.includes(e.exchangeId)) continue
      assert.notEqual(e.timestampMs, 1, label)
      assert.notEqual(e.timestampMs, e.seq, label)
    }
  }
})

test('C60-S8a review: an in-process exchange recorded without a host clock is unplaced; stamped ones are placed', () => {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'u-none',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/a',
    status: 200,
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'u-start',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/b',
    status: 200,
    startedAt: 4000,
  })
  assert.deepEqual([...sealHostFactEvidence(log, null).unplaced], ['u-none'])
  const entry = (log.toHostSignedTranscript().entries ?? []).find(e => e.exchangeId === 'u-none')
  assert.ok(entry)
  assert.equal(Object.hasOwn(entry, 'timestampMs'), false)
})

test('C60-S8a R3-05 FP: an unsigned stamped duplicate id never places the unstamped signed entry hydration reads', () => {
  // The fact comes from the first (unsigned, stamped) record; the signed source entry with the same content but no stamp
  // is what `toHostSignedTranscript` hands hydration. Placement must be judged on the hydrated entry.
  const genuineUnstamped = signedWith(dropTs)
  const forgedStamped = REVOCATION_CHAIN.map(e => ({ ...e }) as HostTranscriptEntry)
  const log = HostFactLog.fromTranscript({ entries: [...forgedStamped, ...genuineUnstamped] })
  const sealed = sealHostFactEvidence(log, KEY)
  assert.equal(sealed.claimed.size, 0)
  const res = evaluate(log, KEY)
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /v8_host_clock_unplaced/)
})
