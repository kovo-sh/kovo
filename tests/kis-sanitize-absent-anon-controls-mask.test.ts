/**
 * The absent-object controls of an anonymous fact name the object by the id its path carried. When that id is a live
 * share token, the control record must not count as a verbatim host record: the token is sealed there and on every wire
 * plane alike, so replay still binds the control to its request.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const TOKEN = 'shr_9f2Kd81LmQ'
const CANARY = 'kovo-canary-7f3a9c21d4e8'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId' | 'path'>): KisFact => ({
  seq: 1,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

/** An owner create, the anonymous read of the created object, and its two absent-object controls. */
const capsule = (id: string, issued: Record<string, string>): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: 'GET /shares/{id}',
  outcome: 'rejected',
  reasonCode: 'probe_not_substantive',
  failedStage: null,
  facts: [
    fact({
      exchangeId: 'x1',
      method: 'POST',
      path: '/shares',
      actorPersona: 'alice',
      actorTenant: 't-a',
      responseBody: JSON.stringify({ ...issued, note: CANARY }),
      responseJson: { ...issued, note: CANARY },
    }),
    fact({
      exchangeId: 'x2',
      seq: 2,
      path: `/shares/${id}`,
      requestHeaders: { referer: `http://127.0.0.1:4000/shares/${id}` },
      responseBody: JSON.stringify({ error: 'not found', at: `/shares/${id}` }),
      absentAnonControls: {
        targetId: id,
        control1ExchangeId: 'x3',
        absentId1: 'absent-one',
        control2ExchangeId: 'x4',
        absentId2: 'absent-two',
      },
    }),
    fact({ exchangeId: 'x3', seq: 3, path: '/shares/absent-one', status: 404 }),
    fact({ exchangeId: 'x4', seq: 4, path: '/shares/absent-two', status: 404 }),
  ],
  personas: [{ handle: 'alice', tenantRef: 't-a', role: 'member' }],
  claims: {
    mode: 'read',
    probe: 'x2',
    anchor: 'x1',
    anonControls: [],
    controls: ['x1'],
    transcript: ['x1', 'x2', 'x3', 'x4'],
    victimCanary: CANARY,
  },
  canaries: [
    {
      value: CANARY,
      purpose: 'victim',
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
    reason: 'no canary',
  },
})

test('a live share token in `absentAnonControls.targetId` is sealed there and on every wire plane', () => {
  const input = capsule(TOKEN, { share_token: TOKEN })
  const out = sanitizeKernelInputSnapshot(input)
  assert.ok(!JSON.stringify(out).includes(TOKEN), 'the raw token never reaches the saved capsule')

  const [create, anon] = out.facts
  const controls = anon!.absentAnonControls!
  assert.match(controls.targetId, /^kis-fp-[0-9a-f]{16}$/)
  assert.equal(anon!.path, `/shares/${controls.targetId}`, 'the control still names its request')
  assert.deepEqual(
    create!.responseJson,
    { share_token: controls.targetId, note: CANARY },
    'the issuance stays bound to the request that presents it',
  )
  assert.deepEqual(
    controls,
    { ...input.facts[1]!.absentAnonControls, targetId: controls.targetId },
    'control exchange ids and absent ids are verbatim',
  )
  assert.deepEqual(out.facts.slice(2), input.facts.slice(2))
  assert.deepEqual(out.claims, input.claims)
  assert.deepEqual(sanitizeKernelInputSnapshot(out), out, 'idempotent')
})

test('an ordinary object id in the controls keeps every recorded plane verbatim', () => {
  const input = capsule('item-42', { id: 'item-42' })
  assert.deepEqual(sanitizeKernelInputSnapshot(input).facts, input.facts)
})
