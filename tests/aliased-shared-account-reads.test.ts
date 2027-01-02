/**
 * Rung 1 (hermetic, `$0`): two persona handles of one host-attested account (an owner session beside an API token) are one
 * owner under a claim of a foreign read, and stay two principals under every other claim.
 *   - CLEAN: the token reading the account's own file is refused `own_object_disclosed`, by mint or by anchor write;
 *   - TP: two accounts of one tenant, a third party's data in the body, and doubt about the shared identity stay reviewable;
 *   - TP: a token served past its own scope on its own account stays reviewable;
 *   - the id both handles' self records state is kept, and never shown as another party's.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ownerIdentityFactsOf } from '../src/server/verify/policy-corroboration/actor-identity-reads.ts'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { recordedPrincipalIdsOf } from '../src/server/verify/policy-corroboration/prober-recipient.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { principalOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const SESSION = 'ada-session'
const TOKEN = 'ada-token'
const PEER = 'bo-session'
const ADA = 'ada@app-a.test'
const BO = 'bo@app-a.test'
const ADA_ID = '0b7c1d9e-1111-4222-8333-444455556666'
const MINT = 'cnry-file-91f2c7'
const FILE = '/api/files/7'

type Identities = Readonly<Record<string, readonly string[]>>
const ONE_ACCOUNT: Identities = { [SESSION]: [ADA, ADA_ID], [TOKEN]: [ADA_ID], [PEER]: [BO] }

type Step = Partial<KisFact> & { readonly who: string; readonly path: string }
interface Round {
  readonly oracle?: string
  readonly identities?: Identities
  readonly tenants?: Readonly<Record<string, string>>
  readonly mintOwner?: string | null
}

const get = (who: string, path: string, body: unknown, status = 200): Step => ({
  ...{ who, path, status, method: 'GET', responseBody: JSON.stringify(body), responseJson: body },
})
const upload = (who: string): Step => ({
  ...get(who, '/api/files', { id: 7 }, 201),
  ...{ method: 'POST', requestBody: { name: 'Plan' } },
})
const file = (text: string = MINT) => ({ id: 7, ownerId: ADA_ID, text })

/** The capsule of `steps`: the first is the anchor, the last the probe. */
function capsuleOf(steps: readonly Step[], round: Round = {}): KernelInputSnapshotV1 {
  const { oracle = 'tenancy_canary', identities = ONE_ACCOUNT, tenants = {}, mintOwner } = round
  const tenantOf = (who: string): string => tenants[who] ?? 'org-a'
  const facts = steps.map(({ who, path, ...over }, i): KisFact => ({
    ...{ exchangeId: `x${i}`, seq: i, origin: 'http://app-a.test', method: 'GET', path },
    ...{ status: 200, requestHeaders: {}, isAnonymous: false },
    ...{ actorPersona: who, actorTenant: tenantOf(who) },
    ...over,
  }))
  const canary = (ownerPersona: string): KisCanary => ({
    ...{ value: MINT, purpose: 'victim_seed', ownerPersona, ownerTenant: tenantOf(ownerPersona) },
    ...{ mintedInExchangeId: null, mintedSeq: null },
  })
  return {
    ...{ schemaVersion: 1, oracle, opId: null, outcome: 'rejected', reasonCode: 'r' },
    ...{ failedStage: null, policyPremise: null, facts },
    personas: [SESSION, TOKEN, PEER].map(handle => ({
      ...{ handle, tenantRef: tenantOf(handle), role: null },
    })),
    claims: {
      ...{ probe: `x${steps.length - 1}`, anchor: 'x0', anonControls: [], controls: [] },
      transcript: null,
    },
    canaries: mintOwner === null ? [] : [canary(mintOwner ?? steps[0]!.who)],
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'r' },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'none' },
      proberIdentity: { kind: 'unattested', persona: steps.at(-1)!.who, reason: 'host_unattested' },
      personaIdentities: Object.entries(identities).map(([persona, ids]) => ({
        ...{ kind: 'attested', persona, identities: ids },
      })),
    },
  } as KernelInputSnapshotV1
}

const settledOf = (steps: readonly Step[], round?: Round): string => {
  const settled = thinWireEffectOf(capsuleOf(steps, round), WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

describe('one account with two tokens', () => {
  const ownRead = [upload(SESSION), get(TOKEN, FILE, file())]

  test('CLEAN: its own file is no foreign object, whichever handle set it up', () => {
    for (const oracle of ['tenancy_canary', 'cross_tenant_read', 'idor'])
      assert.equal(settledOf(ownRead, { oracle }), 'own_object_disclosed', oracle)
    assert.equal(settledOf([upload(TOKEN), get(SESSION, FILE, file())]), 'own_object_disclosed')
  })

  test('CLEAN: with no mint in the body, the anchor write names the owner', () => {
    const steps = [
      upload(SESSION),
      get(SESSION, FILE, file('Plan')),
      get(TOKEN, FILE, file('Plan')),
    ]
    assert.equal(settledOf(steps, { mintOwner: null }), 'own_object_disclosed')
  })

  test('CLEAN: the core of a foreign round claims a foreign read too', () => {
    const capsule = capsuleOf(ownRead, { oracle: 'authz_effect' })
    const foreign = { ...capsule, authzCore: { family: 'authz_effect' } } as KernelInputSnapshotV1
    const settled = thinWireEffectOf(foreign, WIRE_ONLY)
    assert.equal(settled.kind === 'refused' && settled.reason, 'own_object_disclosed')
  })

  test('what the other handle wrote is no counterparty value, unless it is another account', () => {
    const list = (rows: readonly string[], query = {}): Step => ({
      ...get(TOKEN, '/api/files', { rows }),
      query,
    })
    const wrote: Step = { ...upload(SESSION), requestBody: { name: 'Merger memo' } }
    const steps = [wrote, list(['Lunch menu']), list(['Merger memo'], { user: 'ada' })]
    const witnessOf = (identities: Identities) => {
      const snapshot = capsuleOf(steps, { mintOwner: null, identities })
      return counterpartyWitnessOf(snapshot, snapshot.facts.at(-1)!)
    }
    assert.equal(witnessOf(ONE_ACCOUNT), null)
    assert.equal(witnessOf({ [SESSION]: [ADA], [TOKEN]: [BO] }), 'counterparty_written_value')
  })

  test("TP: another principal's mint in the same body stays reviewable", () => {
    assert.equal(settledOf(ownRead, { mintOwner: PEER }), 'live_effect')
  })
})

describe('two accounts', () => {
  const foreignRead = (actor: string) => [upload(SESSION), get(actor, FILE, file())]

  test('TP: a member of the same tenant reading the file stays reviewable', () => {
    assert.equal(settledOf(foreignRead(PEER)), 'live_effect')
    assert.equal(settledOf([upload(PEER), get(TOKEN, FILE, file())]), 'live_effect')
  })

  test('TP: doubt about the shared identity merges nobody', () => {
    const cases: readonly (readonly [string, Round])[] = [
      ['nothing attested of the token', { identities: { [SESSION]: [ADA] } }],
      ['a bare number', { identities: { [SESSION]: [ADA, '5'], [TOKEN]: ['5'] } }],
      ['a login of its own', { identities: { [SESSION]: [ADA, 'org-1'], [TOKEN]: [BO, 'org-1'] } }],
      ['one login in two tenants', { tenants: { [TOKEN]: 'org-b' } }],
    ]
    for (const [name, round] of cases)
      assert.equal(settledOf(foreignRead(TOKEN), round), 'live_effect', name)
  })
})

describe('a token past its own scope', () => {
  const steps = [upload(SESSION), get(TOKEN, FILE, file())]

  test('TP: a role, scope or field claim on its own account stays reviewable', () => {
    for (const oracle of ['intra_tenant_rbac', 'access_control', 'wire_rbac', 'field_scope_rls'])
      assert.equal(settledOf(steps, { oracle }), 'live_effect', oracle)
  })

  test('TP: so does a foreign-read claim where the wire itself restricts the token', () => {
    const [anchor, probe] = steps as [Step, Step]
    const refused = get(TOKEN, '/api/admin/files', { error: 'scope' }, 403)
    assert.equal(settledOf([anchor, refused, probe]), 'live_effect')
  })

  test('TP: a write on its own account is never refused as an own object', () => {
    const write: Step = { ...get(TOKEN, FILE, file()), method: 'DELETE' }
    assert.equal(settledOf([upload(SESSION), write]), 'live_effect')
  })
})

describe('the id both handles state', () => {
  const me = (who: string, email: string, id: string) => get(who, '/api/me', { id, email })
  const identities: Identities = { [SESSION]: [ADA], [TOKEN]: [ADA], [PEER]: [BO] }
  const reads = [me(SESSION, ADA, ADA_ID), me(TOKEN, ADA, ADA_ID), me(PEER, BO, 'usr_bo_41c7')]
  const references = [{ name: 'owner', value: ADA_ID }]

  function namedFor(actor: string, over: Identities = identities) {
    const steps = [upload(SESSION), ...reads, get(actor, FILE, file())]
    const snapshot = capsuleOf(steps, { identities: over })
    const probe = { ...snapshot.facts.at(-1)!, actorPersona: actor }
    const ids = recordedPrincipalIdsOf(snapshot, [])
    return {
      ids,
      snapshot,
      named: ownerIdentityFactsOf(snapshot, probe, references, ids, snapshot.facts, []),
    }
  }

  test('it is each handle’s own, and another party is shown the account once', () => {
    const { ids, named, snapshot } = namedFor(PEER)
    assert.deepEqual([...ids.get(SESSION)!], [ADA_ID])
    assert.deepEqual([...ids.get(TOKEN)!], [ADA_ID])
    assert.deepEqual(
      named.map(n => [n.persona, n.references, n.reads.map(r => r.path)]),
      [[SESSION, references, ['/api/me']]],
    )
    const { account } = principalOf(snapshot, snapshot.facts[0]!)
    assert.deepEqual([...account].toSorted(), [SESSION, TOKEN])
  })

  test('the actor’s own account is never shown as another party', () => {
    // Nobody else is named, so the one other account of the run is shown, tied to nothing.
    assert.deepEqual(
      namedFor(TOKEN).named.map(n => [n.persona, n.relation, n.references]),
      [[PEER, 'none_recorded', []]],
    )
  })

  test('two accounts that state one id name nobody', () => {
    const { snapshot } = namedFor(PEER)
    const probe = { ...snapshot.facts.at(-1)!, actorPersona: 'cy-session' }
    const statedBy = (...handles: readonly string[]) => {
      const ids = new Map(handles.map(handle => [handle, new Set([ADA_ID])]))
      return ownerIdentityFactsOf(snapshot, probe, references, ids, snapshot.facts, [])
    }
    const relationsOf = (...handles: readonly string[]) =>
      statedBy(...handles).map(n => [n.persona, n.relation, n.references])
    assert.deepEqual(relationsOf(SESSION, TOKEN), [[SESSION, 'referenced', references]])
    assert.deepEqual(relationsOf(SESSION, PEER), [
      [SESSION, 'none_recorded', []],
      [PEER, 'none_recorded', []],
    ])
  })
})
