/**
 * Audit 16 (post-erasure custody) Phase-0 falsifiers, each beside a positive twin so a verifier that rejects everything
 * cannot pass: F2 (owner-create span cell edit), F4 (witness spread forgery), F5 (HostEvidence descriptor clone),
 * F9 (spill reply id / ok coercion), F10 (malformed NDJSON frame), F11 (compute reply without an error message),
 * F12 (trailing junk after a valid MAC). Unmocked: real signers, real seals, real codecs.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, test } from 'node:test'
import {
  readSensorFactEnvelope,
  signSensorFactEnvelope,
  type OrderEpochId,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { constructHostEvidence, isHostEvidence } from '../src/server/evidence-provenance.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbOmittedTable,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { mintWireEventSigningKey } from '../src/server/host-fact-hmac.ts'
import { HostWireEventLog, type WireEvent } from '../src/server/host-wire-event-log.ts'
import type { DbOwnerCreateSpan } from '../src/server/kernel/causal/db-row-diff-types.ts'
import {
  createHostVerifiedExchangeWitness,
  isHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  decodeComputeTaskReply,
  decodeSessionReplyLine,
  decodeSpilledReply,
} from '../src/server/runtime/sandbox/sandbox-reply-codecs.ts'
import {
  createSpanCoversTables,
  createSpanSignedUnder,
} from '../src/server/verify/coding-prove/prove-db-create-bracket.ts'

const ROUND_KEY = randomBytes(32).toString('hex')

describe('F4 / F5: private-field custody brands', () => {
  test('a genuine witness passes; a spread or descriptor clone with a forged id fails', () => {
    const genuine = createHostVerifiedExchangeWitness('ex-genuine', 'broker_transcript')
    assert.equal(isHostVerifiedExchangeWitness(genuine), true)
    assert.equal(Object.getPrototypeOf(genuine), Object.prototype)
    assert.equal(Object.isFrozen(genuine), true)
    const spread = { ...genuine, signedExchangeId: 'forged' }
    const cloned = Object.create(
      Object.getPrototypeOf(genuine),
      Object.getOwnPropertyDescriptors(genuine),
    )
    assert.equal(isHostVerifiedExchangeWitness(spread), false)
    assert.equal(isHostVerifiedExchangeWitness(cloned), false)
    assert.equal(isHostVerifiedExchangeWitness(JSON.parse(JSON.stringify(genuine))), false)
  })

  test('a genuine HostEvidence passes; a descriptor clone with a swapped receipt fails', () => {
    const genuine = constructHostEvidence({
      receipt: {
        vulnClass: 'idor',
        target: { origin: 'http://127.0.0.1:9' },
        exchangeIds: ['ex-1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'owner row read by outsider',
      },
      transcript: { entries: [] },
    })
    assert.equal(isHostEvidence(genuine), true)
    const descriptors = Object.getOwnPropertyDescriptors(genuine)
    const clone = Object.create(Object.getPrototypeOf(genuine), {
      ...descriptors,
      receipt: {
        ...descriptors.receipt,
        value: { ...genuine.receipt, exchangeIds: ['ex-forged'] },
      },
    })
    assert.equal(isHostEvidence(clone), false)
    assert.equal(isHostEvidence({ ...genuine }), false)
  })
})

const row = (spelling: string): DbRowObservation => ({
  table: 'notes',
  pk: '1',
  presence: 'present',
  owner: { kind: 'owned', principal: 'alice', tenant: 't-a' },
  cells: [{ column: 'body', valueClass: 'text', value: { kind: 'text', spelling } }],
})

const signedRead = (
  phase: DbSnapshotPhase,
  rows: readonly DbRowObservation[],
  omitted: { readonly omittedTables?: readonly DbOmittedTable[] } = {},
) =>
  signHostDbRowSnapshotFact(
    {
      snapshotId: `epoch-1:${phase}`,
      epochId: 'epoch-1',
      phase,
      ownershipDigest: 'a'.repeat(64),
      span: { startOrder: 1, endOrder: 2 },
      catalogDigest: 'b'.repeat(64),
      tables: ['notes'],
      capture: {
        kind: 'complete',
        rows,
        ...omitted,
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows),
      },
    },
    ROUND_KEY,
  )

const createSpan = (sPreProbe: HostDbRowSnapshotFact): DbOwnerCreateSpan => ({
  kind: 'db_owner_create',
  canary: 'c'.repeat(32),
  createExchangeId: 'ex-create',
  probeExchangeId: 'ex-probe',
  sCreatePre: signedRead('sCreatePre', []),
  sCreatePost: signedRead('sCreatePost', [row('owner note')]),
  sPreProbe,
  sPostProbe: { kind: 'read', fact: signedRead('sPostProbe', [row('owner note')]) },
  originQuiesce: { kind: 'unquiesced' },
})

describe('F2: owner-create span is HMAC-verified before it is cited', () => {
  test('the sealed span verifies under the round key; a foreign key fails', () => {
    const span = createSpan(signedRead('sPreProbe', [row('owner note')]))
    assert.equal(createSpanSignedUnder(span, ROUND_KEY), true)
    assert.equal(createSpanSignedUnder(span, randomBytes(32).toString('hex')), false)
  })

  test('a cell edited after sealing (row digest recomputed) fails at cite time', () => {
    const sealed = signedRead('sPreProbe', [row('owner note')])
    const edited = [row('outsider note')]
    const tampered: HostDbRowSnapshotFact = {
      ...sealed,
      capture: {
        kind: 'complete',
        rows: edited,
        rowCount: 1,
        digest: computeDbSnapshotDigest(edited),
      },
    }
    assert.equal(createSpanSignedUnder(createSpan(tampered), ROUND_KEY), false)
  })
})

describe('F12: MACs decode only in canonical spelling', () => {
  test('a wire-event seal verifies; the same seal with trailing junk or upper case does not', () => {
    const log = new HostWireEventLog({
      runId: 'run-a16',
      epochId: 'epoch-a16',
      signingKey: mintWireEventSigningKey(),
    })
    const event = log.recordAsyncPollEvent({
      pollId: 'p-1',
      url: 'http://127.0.0.1:9/job',
      status: 202,
      attempt: 1,
    })
    assert.equal(log.verifyEventSeal(event), true)
    assert.equal(log.verifyEventSeal({ ...event, seal: `${event.seal}zz` } as WireEvent), false)
    assert.equal(
      log.verifyEventSeal({ ...event, seal: event.seal.toUpperCase() } as WireEvent),
      false,
    )
  })

  test('a sensor envelope HMAC reads; the same HMAC with trailing junk is a signature mismatch', () => {
    const orderEpochId = 'epoch-a16' as OrderEpochId
    const signed = signSensorFactEnvelope(
      { orderEpochId, status: 'complete', records: [] },
      ROUND_KEY,
    )
    const trust = { kind: 'host_signed', signingKey: ROUND_KEY } as const
    assert.notEqual(readSensorFactEnvelope(signed, orderEpochId, trust).kind, 'rejected')
    const junk = { ...signed, hmacSha256: `${signed.hmacSha256}zz` }
    assert.deepEqual(readSensorFactEnvelope(junk, orderEpochId, trust), {
      kind: 'rejected',
      code: 'signature_mismatch',
    })
  })
})

describe('F9 / F10: session reply frames are decoded, never coerced', () => {
  test('a well-formed result / failure / spill pointer decodes; blank padding is skipped', () => {
    assert.deepEqual(decodeSessionReplyLine('  '), { kind: 'blank' })
    const ok = decodeSessionReplyLine('{"id":"r1","ok":true,"result":1}')
    assert.equal(ok.kind === 'reply' && ok.reply.kind, 'result')
    const fail = decodeSessionReplyLine('{"id":"r1","ok":false,"error":"boom"}')
    assert.deepEqual(fail, { kind: 'reply', reply: { kind: 'failure', id: 'r1', error: 'boom' } })
    const spill = decodeSessionReplyLine('{"id":"r1","ok":true,"resultRef":{"path":"/x"}}')
    assert.equal(spill.kind === 'reply' && spill.reply.kind, 'spill')
  })

  test('one truncated NDJSON line, an id-less or ok-less frame is malformed (the session ends)', () => {
    assert.deepEqual(decodeSessionReplyLine('{"id":"r1","ok":tr'), {
      kind: 'malformed',
      reason: 'invalid_json',
    })
    assert.deepEqual(decodeSessionReplyLine('[1]'), { kind: 'malformed', reason: 'not_an_object' })
    assert.deepEqual(decodeSessionReplyLine('{"ok":true}'), {
      kind: 'malformed',
      reason: 'missing_request_id',
    })
    assert.deepEqual(decodeSessionReplyLine('{"id":"r1","result":1}'), {
      kind: 'malformed',
      reason: 'missing_ok_flag',
    })
  })

  test('a spill body answering its own request settles; another id or no `ok` is forged', () => {
    assert.deepEqual(decodeSpilledReply({ id: 'r1', ok: true, result: 'big' }, 'r1'), {
      kind: 'result',
      payload: { id: 'r1', ok: true, result: 'big' },
    })
    assert.deepEqual(decodeSpilledReply({ id: 'r1', ok: false, error: 'e' }, 'r1'), {
      kind: 'failure',
      error: 'e',
    })
    assert.deepEqual(decodeSpilledReply({ id: 'other', result: 'big' }, 'r1'), {
      kind: 'forged',
      reason: 'spill_id_mismatch',
    })
    assert.deepEqual(decodeSpilledReply({ id: 'r1', result: 'big' }, 'r1'), {
      kind: 'forged',
      reason: 'spill_missing_ok_flag',
    })
  })
})

describe('F11: compute-pool replies are decoded before they settle', () => {
  test('a result and a well-formed error decode for the in-flight task', () => {
    assert.deepEqual(decodeComputeTaskReply({ id: 't1', ok: true, result: { a: 1 } }, 't1'), {
      kind: 'ok',
      result: { a: 1 },
    })
    const err = { name: 'ComposeParseError', message: 'bad', lineNumber: 3 }
    assert.deepEqual(decodeComputeTaskReply({ id: 't1', ok: false, error: err }, 't1'), {
      kind: 'error',
      error: err,
    })
  })

  test('an error with no message, a foreign id or a missing `ok` is a typed reject', () => {
    const noMessage = { id: 't1', ok: false, error: { name: 'ComposeParseError' } }
    assert.deepEqual(decodeComputeTaskReply(noMessage, 't1'), {
      kind: 'malformed',
      reason: 'malformed_error',
    })
    assert.deepEqual(decodeComputeTaskReply({ id: 't0', ok: true, result: 1 }, 't1'), {
      kind: 'malformed',
      reason: 'foreign_task_id',
    })
    assert.deepEqual(decodeComputeTaskReply({ id: 't1', result: 1 }, 't1'), {
      kind: 'malformed',
      reason: 'missing_ok_flag',
    })
    assert.deepEqual(decodeComputeTaskReply(null, 't1'), {
      kind: 'malformed',
      reason: 'not_an_object',
    })
  })
})

describe('AUDIT20 PR3: an owner-create span naming an uncovered table is never cited', () => {
  const uncovered = { omittedTables: [{ table: 'note_links', reason: 'no_primary_key' as const }] }

  test('a span whose every read covers its tables is citable (an empty list omits nothing)', () => {
    const span = createSpan(signedRead('sPreProbe', [row('owner note')], { omittedTables: [] }))
    assert.equal(createSpanSignedUnder(span, ROUND_KEY), true)
    assert.equal(createSpanCoversTables(span), true)
  })

  test('any one signed read omitting a table (pre, post, pre-probe or post-probe) fails closed', () => {
    const base = createSpan(signedRead('sPreProbe', [row('owner note')]))
    const spans: DbOwnerCreateSpan[] = [
      { ...base, sCreatePre: signedRead('sCreatePre', [], uncovered) },
      { ...base, sCreatePost: signedRead('sCreatePost', [row('owner note')], uncovered) },
      { ...base, sPreProbe: signedRead('sPreProbe', [row('owner note')], uncovered) },
      { ...base, sPostProbe: { kind: 'read', fact: signedRead('sPostProbe', [], uncovered) } },
    ]
    for (const span of spans) {
      assert.equal(createSpanSignedUnder(span, ROUND_KEY), true)
      assert.equal(createSpanCoversTables(span), false)
    }
  })
})
