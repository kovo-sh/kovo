/**
 * Rung 1 (hermetic, `$0`): an API token whose only attested identity is a numeric JWT `sub` is one account with the login
 * session that carries the same `sub`, also under a same-tenant `bfla` read.
 *   - ACTIVATION: a `403` both handles would meet (an admin route) does not keep the token apart;
 *   - TP twin: a session served what refused the token proves the token narrower, so its read stays reviewable;
 *   - no attested identity, or two known tenants, is no shared account.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sharesAccount } from '../src/server/verify/policy-corroboration/shared-account.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  dominatesOnWire,
  ownDataHandlesOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const SESSION = 'alice-session'
const TOKEN = 'alice-token'
const PEER = 'bo-session'
const MINT = 'cnry-note-5c1e90'
const ADMIN = '/api/admin/settings'

interface Step {
  readonly who: string
  readonly path: string
  readonly status?: number
  readonly method?: string
  readonly body: unknown
}
interface Round {
  readonly oracle?: string
  readonly mode?: string
  readonly tokenIdentities?: readonly string[]
  readonly tokenTenant?: string
}

const anchorBy = (who: string): Step => ({
  ...{ who, path: '/api/notes', method: 'POST', status: 201, body: { id: 7 } },
})
const probe: Step = { who: TOKEN, path: '/api/notes/7', body: { id: 7, text: MINT } }
const refused = (who: string): Step => ({ who, path: ADMIN, status: 403, body: { error: 'no' } })
const served = (who: string): Step => ({ who, path: ADMIN, body: { plan: 'pro' } })

/** The capsule (`access_control` unless named) of `steps`: the first is the anchor and owns the mint, the last is the probe. */
function capsuleOf(steps: readonly Step[], round: Round = {}): KernelInputSnapshotV1 {
  const { oracle = 'access_control', mode = 'bfla' } = round
  const { tokenIdentities = ['2'], tokenTenant = 'org-a' } = round
  const tenantOf = (who: string): string => (who === TOKEN ? tokenTenant : 'org-a')
  const facts = steps.map(({ who, path, status = 200, method = 'GET', body }, i) => ({
    ...{ exchangeId: `x${i}`, seq: i, origin: 'http://app-a.test', method, path, status },
    ...{ requestHeaders: {}, isAnonymous: false, actorPersona: who, actorTenant: tenantOf(who) },
    ...{ responseBody: JSON.stringify(body), responseJson: body },
  }))
  const owner = steps[0]!.who
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'r', failedStage: null, policyPremise: null, facts },
    personas: [SESSION, TOKEN, PEER].map(handle => ({
      ...{ handle, tenantRef: tenantOf(handle), role: null },
    })),
    claims: {
      ...{ mode, probe: `x${steps.length - 1}`, anchor: 'x0', anonControls: [], controls: [] },
      transcript: null,
    },
    canaries: [
      {
        ...{ value: MINT, purpose: 'victim_seed', ownerPersona: owner, ownerTenant: 'org-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'r' },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'none' },
      proberIdentity: { kind: 'unattested', persona: TOKEN, reason: 'host_unattested' },
      personaIdentities: [
        { kind: 'attested', persona: SESSION, identities: ['2', 'alice@example.test'] },
        { kind: 'attested', persona: TOKEN, identities: tokenIdentities },
        { kind: 'attested', persona: PEER, identities: ['3', 'bo@example.test'] },
      ],
    },
  } as unknown as KernelInputSnapshotV1
}

const probeOf = (snapshot: KernelInputSnapshotV1): KisFact => snapshot.facts.at(-1)!
const ownOf = (snapshot: KernelInputSnapshotV1): readonly string[] =>
  [...ownDataHandlesOf(snapshot, probeOf(snapshot))].toSorted()
const settledOf = (snapshot: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

describe('a token with a numeric JWT `sub` beside its login session', () => {
  test('ACTIVATION: a 403 on an admin route does not keep the two apart', () => {
    const rounds = [
      [anchorBy(SESSION), refused(TOKEN), probe],
      [anchorBy(SESSION), refused(SESSION), refused(TOKEN), probe],
    ]
    for (const steps of rounds) {
      const snapshot = capsuleOf(steps)
      assert.equal(sharesAccount(snapshot, SESSION, TOKEN), true)
      assert.equal(sharesAccount(snapshot, TOKEN, SESSION), true)
      assert.equal(dominatesOnWire(snapshot, SESSION, probeOf(snapshot)), false)
      assert.deepEqual(ownOf(snapshot), [SESSION, TOKEN])
      assert.equal(settledOf(snapshot), 'own_object_disclosed')
    }
  })

  test('TP: a token the session outranks on the wire stays narrower and reviewable', () => {
    const snapshot = capsuleOf([anchorBy(SESSION), served(SESSION), refused(TOKEN), probe])
    assert.equal(sharesAccount(snapshot, SESSION, TOKEN), true)
    assert.equal(dominatesOnWire(snapshot, SESSION, probeOf(snapshot)), true)
    assert.deepEqual(ownOf(snapshot), [TOKEN])
    assert.equal(settledOf(snapshot), 'live_effect')
  })

  test('TP: another account’s object, another mode and a write merge nobody', () => {
    const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
      ['anchored by a peer', capsuleOf([anchorBy(PEER), probe])],
      ['another mode', capsuleOf([anchorBy(SESSION), probe], { mode: 'resource_scoped_rbac' })],
      ['a write', capsuleOf([anchorBy(SESSION), { ...probe, method: 'DELETE' }])],
    ]
    for (const [name, snapshot] of cases) {
      assert.deepEqual(ownOf(snapshot), [TOKEN], name)
      assert.equal(settledOf(snapshot), 'live_effect', name)
    }
  })

  test('TP: a secret value is no own data, though its route pairs one tenant and claims its default', () => {
    const round = { oracle: 'sensitive_disclosure', mode: 'secret_mint' }
    assert.deepEqual(ownOf(capsuleOf([anchorBy(SESSION), probe], round)), [TOKEN])
  })

  test('no attested identity, another number or two known tenants is no shared account', () => {
    const rounds: readonly Round[] = [
      { tokenIdentities: [] },
      { tokenIdentities: [' '] },
      { tokenIdentities: ['22'] },
      { tokenTenant: 'org-b' },
    ]
    for (const round of rounds) {
      const snapshot = capsuleOf([anchorBy(SESSION), probe], round)
      assert.equal(sharesAccount(snapshot, SESSION, TOKEN), false, JSON.stringify(round))
      assert.deepEqual(ownOf(snapshot), [TOKEN])
      assert.equal(settledOf(snapshot), 'live_effect')
    }
  })
})
