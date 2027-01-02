/**
 * Rung 1 (hermetic, `$0`): when an API token's read of an object its account's login session created stays reviewable.
 *   - TP: a role or scope round in the mode the live host fills in (`bfla`) never merges the two handles;
 *   - TP: an equal bare number (`sub: 2`) may name two principals of two issuers, so alone it merges nobody;
 *   - TP: a refusal of the token alone keeps it apart, though the session was never sent that route;
 *   - CLEAN: a login both handles attest is one account, and a foreign-read claim on its own object is refused.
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
const LOGIN = 'alice@example.test'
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
        { kind: 'attested', persona: SESSION, identities: ['2', LOGIN] },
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

const FOREIGN_READS = ['idor', 'cross_tenant_read', 'tenancy_canary']
const ONE_LOGIN: Round = { tokenIdentities: ['2', LOGIN] }

function assertReviewable(snapshot: KernelInputSnapshotV1, name: string): void {
  assert.deepEqual(ownOf(snapshot), [TOKEN], name)
  assert.equal(settledOf(snapshot), 'live_effect', name)
}

describe('a token beside the login session of one attested account', () => {
  test('TP: a role or scope round in its default mode stays reviewable with no recorded rank', () => {
    for (const oracle of ['intra_tenant_rbac', 'access_control']) {
      const rounds: readonly (readonly Step[])[] = [
        [anchorBy(SESSION), probe],
        [anchorBy(SESSION), refused(TOKEN), probe],
        [anchorBy(SESSION), served(SESSION), refused(TOKEN), probe],
      ]
      for (const steps of rounds) {
        const snapshot = capsuleOf(steps, { ...ONE_LOGIN, oracle })
        assert.equal(sharesAccount(snapshot, SESSION, TOKEN), true)
        assertReviewable(snapshot, `${oracle}, ${steps.length} exchanges`)
      }
    }
  })

  test('CLEAN: a foreign-read claim on the account’s own object is refused', () => {
    for (const oracle of FOREIGN_READS) {
      const snapshot = capsuleOf([anchorBy(SESSION), probe], { ...ONE_LOGIN, oracle })
      assert.deepEqual(ownOf(snapshot), [SESSION, TOKEN], oracle)
      assert.equal(settledOf(snapshot), 'own_object_disclosed', oracle)
    }
  })

  test('TP: a refusal of the token alone keeps it apart under a foreign-read claim', () => {
    for (const oracle of FOREIGN_READS) {
      const snapshot = capsuleOf([anchorBy(SESSION), refused(TOKEN), probe], {
        ...ONE_LOGIN,
        oracle,
      })
      assert.equal(dominatesOnWire(snapshot, SESSION, probeOf(snapshot)), false)
      assertReviewable(snapshot, oracle)
    }
  })
})

describe('two principals', () => {
  test('TP: an equal bare number alone is no shared account', () => {
    for (const oracle of FOREIGN_READS) {
      const snapshot = capsuleOf([anchorBy(SESSION), probe], { oracle, tokenIdentities: ['2'] })
      assert.equal(sharesAccount(snapshot, SESSION, TOKEN), false)
      assert.equal(sharesAccount(snapshot, TOKEN, SESSION), false)
      assertReviewable(snapshot, oracle)
    }
  })

  test('TP: no attested identity, another number or two known tenants is no shared account', () => {
    const rounds: readonly Round[] = [
      { tokenIdentities: [] },
      { tokenIdentities: [' '] },
      { tokenIdentities: ['22'] },
      { ...ONE_LOGIN, tokenTenant: 'org-b' },
    ]
    for (const round of rounds) {
      const snapshot = capsuleOf([anchorBy(SESSION), probe], { ...round, oracle: 'idor' })
      assert.equal(sharesAccount(snapshot, SESSION, TOKEN), false, JSON.stringify(round))
      assertReviewable(snapshot, JSON.stringify(round))
    }
  })

  test('TP: a peer’s object, another mode, a write and a secret value merge nobody', () => {
    const own = [anchorBy(SESSION), probe]
    const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
      ['anchored by a peer', capsuleOf([anchorBy(PEER), probe], ONE_LOGIN)],
      ['another mode', capsuleOf(own, { ...ONE_LOGIN, mode: 'resource_scoped_rbac' })],
      ['a write', capsuleOf([anchorBy(SESSION), { ...probe, method: 'DELETE' }], ONE_LOGIN)],
    ]
    for (const [name, snapshot] of cases) assertReviewable(snapshot, name)
    const secret = { ...ONE_LOGIN, oracle: 'sensitive_disclosure', mode: 'secret_mint' }
    assert.deepEqual(ownOf(capsuleOf(own, secret)), [TOKEN])
  })
})
