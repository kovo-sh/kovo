/**
 * KIS sanitization replay fidelity: a host-minted canary survives as the value of a secret-named JSON key, the seal's
 * envelope completeness (complete / cut) reads identically before and after sanitization, and a seed's planted-row
 * handle survives capture -> JSON -> sanitize -> hydrate.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { declaredBodyBytes } from '../src/server/kernel/evidence-view/seal.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const CANARY = 'kovo-canary-5d1e8a7c3b90'
const SECRET = 'live-client-secret-value-77aa19'

const snapshotWith = (facts: readonly KisFact[]): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: 'op-1',
  outcome: 'rejected',
  reasonCode: 'probe_not_substantive',
  failedStage: null,
  facts,
  personas: [{ handle: 'alice', tenantRef: 't-a', role: 'member' }],
  claims: {
    mode: 'read',
    probe: 'x1',
    anchor: 'x1',
    anonControls: [],
    controls: [],
    transcript: ['x1'],
    victimCanary: CANARY,
  },
  canaries: [
    {
      value: CANARY,
      purpose: 'victim_seed',
      ownerPersona: 'alice',
      ownerTenant: 't-a',
      mintedInExchangeId: 'x1',
      mintedSeq: 1,
    },
  ],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'probe_not_substantive',
    rejectedBy: 'tenancy',
    reason: 'r',
  },
})

const fact = (responseBody: string, responseHeaders: Record<string, string>): KisFact => ({
  exchangeId: 'x1',
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/api/items/1',
  status: 200,
  actorPersona: 'alice',
  actorTenant: 't-a',
  responseHeaders,
  responseBody,
})

/** The seal's response-body completeness for one recorded body + header record. */
function bodyCut(body: string, headers: Readonly<Record<string, string>>): boolean {
  const lines = Object.entries(headers)
  const completeness = assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declaredBodyBytes(lines),
    captureTruncated: lines.some(([n]) => n.toLowerCase() === 'x-kovo-truncated'),
  })
  return completeness.kind === 'truncated'
}

const sanitizedFact = (f: KisFact): KisFact =>
  sanitizeKernelInputSnapshot(snapshotWith([f])).facts[0]!

test('a canary stored as a secret-named JSON value survives; sibling secrets still redact', () => {
  const body = JSON.stringify({
    secret: CANARY,
    clientSecret: SECRET,
    nested: { client_secret: CANARY },
    name: 'n',
  })
  const out = sanitizedFact(fact(body, { 'content-type': 'application/json' }))
  const parsed = JSON.parse(out.responseBody!) as Record<string, unknown>
  assert.equal(parsed.secret, CANARY)
  assert.deepEqual(parsed.nested, { client_secret: CANARY })
  assert.equal(parsed.name, 'n')
  assert.ok(!out.responseBody!.includes(SECRET), 'non-canary secret leaked')
  assert.equal(parsed.clientSecret, '[redacted]')
  // Idempotent.
  assert.equal(sanitizedFact(out).responseBody, out.responseBody)
})

test('a canary embedded in a longer secret value keeps the canary and redacts the rest', () => {
  const body = JSON.stringify({ token: `${SECRET}:${CANARY}` })
  const out = sanitizedFact(fact(body, {})).responseBody!
  assert.ok(out.includes(CANARY))
  assert.ok(!out.includes(SECRET))
  assert.doesNotThrow(() => JSON.parse(out))
})

test('a complete body whose secret is redacted stays complete; JSON and HTML stay well-formed', () => {
  for (const [body, type] of [
    [JSON.stringify({ id: 1, note: CANARY, password: SECRET }), 'application/json'],
    [`<html><body><p>${CANARY}</p><pre>password=${SECRET}</pre></body></html>`, 'text/html'],
  ] as const) {
    const headers = { 'content-type': type, 'content-length': String(Buffer.byteLength(body)) }
    assert.equal(bodyCut(body, headers), false)
    const out = sanitizedFact(fact(body, headers))
    assert.notEqual(out.responseBody, body, 'secret must be redacted')
    assert.equal(bodyCut(out.responseBody!, out.responseHeaders!), false)
    assert.equal(
      out.responseHeaders!['content-length'],
      String(Buffer.byteLength(out.responseBody!)),
    )
    if (type === 'application/json') assert.doesNotThrow(() => JSON.parse(out.responseBody!))
    assert.ok(out.responseBody!.includes(CANARY))
  }
})

test('an already cut body stays cut with its exact byte deficit (fail closed)', () => {
  const body = JSON.stringify({ id: 1, password: SECRET, tail: 'abcdef' }).slice(0, -4)
  for (const declared of [Buffer.byteLength(body) + 40, 3]) {
    const headers = { 'content-length': String(declared) }
    assert.equal(bodyCut(body, headers), true)
    const out = sanitizedFact(fact(body, headers))
    assert.ok(!out.responseBody!.includes(SECRET))
    assert.equal(bodyCut(out.responseBody!, out.responseHeaders!), true)
    if (declared > Buffer.byteLength(body))
      assert.equal(
        Number(out.responseHeaders!['content-length']) - Buffer.byteLength(out.responseBody!),
        declared - Buffer.byteLength(body),
      )
  }
  // A content-coded or conflicting declaration stays verbatim.
  const coded = { 'content-length': '7', 'content-encoding': 'gzip' }
  assert.deepEqual(
    sanitizedFact(fact(JSON.stringify({ password: SECRET }), coded)).responseHeaders,
    coded,
  )
})

test('plantedRow round-trips capture -> JSON -> sanitize -> hydrate -> capture', () => {
  const exchange = (
    exchangeId: string,
    seq: number,
    actorPersona: string,
    actorTenant: string,
  ): TenancyCanaryExchange => ({
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4000',
    method: 'GET',
    path: '/api/items/1',
    actorPersona,
    actorTenant,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 1, note: CANARY }),
    responseJson: { id: 1, note: CANARY },
  })
  const owner = exchange('x1', 1, 'alice', 't-a')
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'alice',
        ownerTenant: 't-a',
        mintedInExchangeId: 'x1',
        plantedRow: { table: 'items', pk: '1' },
      },
    ],
    victimSetupExchange: owner,
    probeExchange: exchange('x2', 2, 'bob', 't-b'),
    anonExchanges: [],
    transcript: [],
    priorRunGrants: [],
  }
  const captured = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input))
  assert.deepEqual(captured.canaries[0]!.plantedRow, { table: 'items', pk: '1' })
  const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(captured)))
  assert.ok(parsed)
  const hydrated = hydrateTenancyCanaryInput(parsed)
  assert.deepEqual(hydrated.hostMintLedger![0]!.plantedRow, { table: 'items', pk: '1' })
  const recaptured = captureTenancyCanarySnapshot(hydrated, evaluateTenancyCanary(hydrated))
  assert.deepEqual(recaptured.canaries[0]!.plantedRow, { table: 'items', pk: '1' })
  // Snapshots without a planted row hydrate without one; a malformed handle is dropped.
  const legacy = { ...parsed, canaries: parsed.canaries.map(({ plantedRow: _p, ...c }) => c) }
  assert.equal(hydrateTenancyCanaryInput(legacy).hostMintLedger![0]!.plantedRow, undefined)
  const malformed = {
    ...parsed,
    canaries: [{ ...parsed.canaries[0]!, plantedRow: { table: 'items' } as never }],
  }
  assert.equal(hydrateTenancyCanaryInput(malformed).hostMintLedger![0]!.plantedRow, undefined)
})
