/**
 * Serial vs distinctive prober identifiers (rung 1, `$0`, unmocked): a purely numeric `/me` id equals any count the owner
 * happens to write, so its match is `ambiguous_serial` and the lead reaches the reviewer. A handle, mailbox or opaque id
 * in the same place is `addressed`, and still refuses the read as `own_object_disclosed`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  anchorAddressingOf,
  type AnchorAddressing,
} from '../src/server/verify/policy-corroboration/prober-recipient.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const CANARY = 'cnry-owner-3e77b0'
const REJECT_CODE = 'victim_object_binding_missing'
const LOGIN = 'pat@app-a.test'
const UUID = '0d9f6c1e-3b52-4b7a-8a65-5c1f0e7d2a94'

const fact = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  json: unknown,
  requestBody?: unknown,
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path,
  requestHeaders: { 'content-type': 'application/json' },
  status: 200,
  responseBody: JSON.stringify(json),
  responseJson: json,
  actorPersona,
  actorTenant: actorPersona === 'olive' ? 'tenant-a' : 'tenant-b',
  isAnonymous: false,
  ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
})

const OBJECT = { id: 41, title: CANARY }
const READ = fact('probe', 11, 'pat', 'GET', '/items/41', OBJECT)
/** A non-read whose answer carries the owner's mint. */
const SEARCH = fact('probe', 11, 'pat', 'POST', '/items/search', OBJECT, { page: 1 })

/** The prober's `/me` states `id`; the owner's create sends `sent`; the prober is then served the owner's object. */
function snapshotOf(id: number | string, sent: unknown, probe: KisFact): KernelInputSnapshotV1 {
  const facts = [
    fact('me', 1, 'pat', 'GET', '/me', { id, email: LOGIN }),
    fact('anchor', 10, 'olive', 'POST', '/items', { id: 41 }, sent),
    probe,
  ]
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: REJECT_CODE,
    failedStage: null,
    facts,
    personas: [
      { handle: 'olive', tenantRef: 'tenant-a', role: null },
      { handle: 'pat', tenantRef: 'tenant-b', role: null },
    ],
    claims: {
      mode: 'read',
      probe: 'probe',
      anchor: 'anchor',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [
      {
        value: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'olive',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: null,
        mintedSeq: null,
      },
    ],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: REJECT_CODE,
      rejectedBy: REJECT_CODE,
      reason: 'rejected',
    },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
      proberIdentity: { kind: 'attested', persona: 'pat', identities: [LOGIN] },
    },
  } as KernelInputSnapshotV1
}

function check(
  id: number | string,
  sent: unknown,
  addressing: AnchorAddressing,
  outcome: string,
  probe = READ,
): void {
  const snapshot = snapshotOf(id, sent, probe)
  assert.deepEqual(anchorAddressingOf(snapshot, probe), addressing)
  const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
  const settled = wire.kind === 'refused' ? wire.reason : wire.kind
  const isAccepted = wire.kind === 'live_effect' && wire.effect.kind === 'accepted_write'
  assert.equal(isAccepted ? 'accepted_write' : settled, outcome)
}

const addressedBy = (value: string): AnchorAddressing => ({
  kind: 'addressed',
  by: { kind: 'distinctive', value },
})
const REFUSED = 'own_object_disclosed'
const UNADDRESSED: AnchorAddressing = { kind: 'unaddressed' }

describe('TP: a purely numeric prober id never vetoes the read', () => {
  test('a count that equals the /me id, of any length', () => {
    check(2, { quantity: 2 }, { kind: 'ambiguous_serial', value: '2' }, 'live_effect')
    check('1500', { price: 1500 }, { kind: 'ambiguous_serial', value: '1500' }, 'live_effect')
  })

  test('no identifier at all', () => {
    check(2, { quantity: 5 }, UNADDRESSED, 'live_effect')
    check(UUID, { viewer: `x${UUID}` }, UNADDRESSED, 'live_effect')
  })

  test('the mint leaked by a non-read stays a disclosure beside a serial match', () => {
    const serial = { kind: 'ambiguous_serial', value: '2' } as const
    check(2, { quantity: 2 }, serial, 'live_effect', SEARCH)
  })
})

describe('clean twin: a distinctive identifier still vetoes the read', () => {
  test('mailbox, handle and opaque id', () => {
    check(2, { viewer: LOGIN }, addressedBy(LOGIN), REFUSED)
    check(2, { viewer: 'pat' }, addressedBy('pat'), REFUSED)
    check(UUID, { viewer: UUID }, addressedBy(UUID), REFUSED)
    // An id that only starts with digits is opaque.
    check('2f9c', { viewer: '2f9c' }, addressedBy('2f9c'), REFUSED)
  })

  test('a distinctive match wins over a serial one, in either order', () => {
    check(2, { quantity: 2, viewer: LOGIN }, addressedBy(LOGIN), REFUSED)
    check(2, { viewer: LOGIN, quantity: 2 }, addressedBy(LOGIN), REFUSED)
  })

  test('the answer of a non-read addressed to the prober is a bare acknowledgement', () => {
    check(2, { viewer: LOGIN }, addressedBy(LOGIN), 'accepted_write', SEARCH)
  })
})
