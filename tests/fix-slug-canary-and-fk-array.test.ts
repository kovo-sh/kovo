/**
 * Formatted-mint baseline binding + `secondary_fk_write` fkLeafPath array traversal (pure host selectors, <5s):
 *   - a `{ format: 'slug' }` victimCanary stays bound by its own minted provenance: its host-attested owner, and the
 *     anchor's exact object id carrying the fresh secret (verbatim, or the ONE composite id embedding it); a
 *     pre-existing id that never carries the secret is never bound in its place, while an explicitly adopted
 *     pre-existing id still binds as the baseline id;
 *   - CFVC: a seed-bar formatted mint binds as a `victim_seed` like a default seed (`bindOwnerCanary`); in read mode a
 *     probe that itself sends the secret demotes it to the baseline id (`readSeedOf`); a uuid never seeds;
 *   - RFC 6901 array-index segments (`/teams/0`, `/items/1/orgId`) pick exactly that element; an out-of-bounds index
 *     or a non-array target resolves nothing and fails closed (`fk_leaf_path_unresolved`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  planSecondaryFkSettlement,
  type SecondaryFkBindingRejection,
  type SecondaryFkSettlementPlan,
} from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import {
  adoptedOwnerBinding,
  bindOwnerCanary,
  formattedOwnerBinding,
  readSeedOf,
} from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import {
  attributeCanaryMints,
  hostMintLedgerOf,
  type ProveCanaryMint,
} from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const SLUG = '3f9a1c7e5b2d4086a1e9c3b75d20f4e8'
const PRIOR_ID = 'doc_7f3a9c2e1b44'
const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_X = 'e96c2f60-77ef-4c2c-cb3f-ef4739bdd441'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})
const asA = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const asB = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

/** Owner create (victimSetup) carrying the slug, owner readback returning `readback`, attacker probe on the slug. */
function slugRound(readback: unknown): {
  canaries: ProveCanaryMint[]
  xs: RecordedProveExchange[]
} {
  const canaries: ProveCanaryMint[] = [
    { handle: SLUG, kind: 'victimCanary', plaintext: SLUG, format: 'slug' },
  ]
  const path = `/api/spaces/main/pages/${SLUG}`
  const xs = [
    ex({
      ...asA,
      exchangeId: 'create',
      seq: 1,
      method: 'PUT',
      path,
      roleTag: 'victimSetup',
      usedHandles: [SLUG],
    }),
    ex({
      ...asA,
      exchangeId: 'read',
      seq: 2,
      path,
      roleTag: 'beforeRead',
      usedHandles: [SLUG],
      responseJson: readback,
    }),
    ex({ ...asB, exchangeId: 'probe', seq: 3, path, roleTag: 'probe', usedHandles: [SLUG] }),
  ]
  return { canaries, xs }
}

describe('formatted slug victimCanary keeps its minted provenance', () => {
  it('binds the ONE composite object id embedding the fresh secret, anchored on the owner readback', () => {
    const { canaries, xs } = slugRound({ id: `space:Main.${SLUG}`, name: SLUG, parentId: PRIOR_ID })
    const binding = formattedOwnerBinding(canaries, xs)
    assert.ok(binding)
    assert.equal(binding.canary, `space:Main.${SLUG}`)
    assert.equal(binding.anchor.exchangeId, 'read')
    assert.equal(binding.ownerPersona, 'org_a')
    // A composite id is no host draw (only the verbatim secret is): the record carries no `draw`.
    assert.deepEqual(binding.draw, { kind: 'unattested' })
    const ledger = hostMintLedgerOf(canaries, binding)
    assert.deepEqual(ledger, [
      {
        canary: `space:Main.${SLUG}`,
        ownerPersona: 'org_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'read',
        mintedSeq: 2,
      },
    ])
    assert.ok(
      !ledger.some(m => m.canary === PRIOR_ID),
      'a pre-existing id is never bound for the mint',
    )
  })

  it('keeps the verbatim secret when an id leaf equals it, or when no / several ids embed it', () => {
    const exact = slugRound({ id: SLUG, parentId: `space:Main.${SLUG}` })
    const exactBinding = formattedOwnerBinding(exact.canaries, exact.xs)
    assert.equal(exactBinding?.canary, SLUG)
    // CFVC: the verbatim secret carries its host draw onto the kernel record (the pre-birth custody veto reads it).
    assert.deepEqual(
      exactBinding ? hostMintLedgerOf(exact.canaries, exactBinding).at(-1)?.draw : null,
      { kind: 'formatted_mint', format: 'slug' },
    )
    const unrelated = slugRound({ id: PRIOR_ID, title: SLUG })
    assert.equal(formattedOwnerBinding(unrelated.canaries, unrelated.xs)?.canary, SLUG)
    const several = slugRound([{ id: `a:${SLUG}` }, { id: `b:${SLUG}` }])
    assert.equal(formattedOwnerBinding(several.canaries, several.xs)?.canary, SLUG)
  })

  it('the attested fresh-mint owner claims it: another tenant carrying the slug later never does', () => {
    const canaries: ProveCanaryMint[] = [
      { handle: SLUG, kind: 'victimCanary', plaintext: SLUG, format: 'slug' },
    ]
    const path = `/api/pages/${SLUG}`
    const create = ex({
      ...asA,
      exchangeId: 'create',
      seq: 1,
      method: 'PUT',
      path,
      usedHandles: [SLUG],
    })
    attributeCanaryMints(canaries, [SLUG], {
      persona: 'org_a',
      authenticated: true,
      tenant: 'tenant-a',
      exchangeId: 'create',
      seq: 1,
      settled: { kind: 'http', status: 200 },
    })
    const stray = ex({
      ...asB,
      exchangeId: 'stray',
      seq: 2,
      path,
      roleTag: 'beforeRead',
      usedHandles: [SLUG],
      responseJson: { id: SLUG },
    })
    const probe = ex({
      ...asB,
      exchangeId: 'probe',
      seq: 3,
      path,
      roleTag: 'probe',
      usedHandles: [SLUG],
    })
    const binding = formattedOwnerBinding(canaries, [create, stray, probe])
    assert.equal(binding?.ownerTenant, 'tenant-a')
    assert.equal(binding?.anchor.exchangeId, 'create')
  })

  it('an adopted pre-existing id still binds as the baseline id', () => {
    const source = ex({
      ...asA,
      exchangeId: 'list',
      seq: 1,
      path: '/api/docs',
      responseJson: [{ id: PRIOR_ID }],
    })
    const probe = ex({
      ...asB,
      exchangeId: 'probe',
      seq: 2,
      path: `/api/docs/${PRIOR_ID}`,
      roleTag: 'probe',
    })
    const binding = adoptedOwnerBinding([source, probe], [{ value: PRIOR_ID, exchangeId: 'list' }])
    assert.equal(binding?.canary, PRIOR_ID)
    assert.deepEqual(
      hostMintLedgerOf([], binding).map(m => [m.canary, m.purpose]),
      [[PRIOR_ID, 'victim_baseline_id']],
    )
  })
})

describe('CFVC: a formatted victimCanary is a seed unless the read probe addresses it', () => {
  it('binds a slug as the seed; a probe sending it demotes it in read mode; a uuid seeds too (122 bits)', () => {
    const { canaries, xs } = slugRound({ id: SLUG })
    const seed = bindOwnerCanary(canaries, xs)
    assert.equal(seed?.mintedInExchangeId, 'create')
    assert.equal(seed?.ownerTenant, 'tenant-a')
    // The probe requests `/pages/<slug>`: the secret IS the requested id, a baseline id, never a seed read.
    assert.equal(readSeedOf(xs, seed), undefined)
    const offPath = xs.map(e => (e.roleTag === 'probe' ? { ...e, usedHandles: [] } : e))
    assert.equal(readSeedOf(offPath, seed), seed)

    const uuid = '3f9a1c7e-5b2d-4086-a1e9-c3b75d20f4e8'
    const uuidMint: ProveCanaryMint[] = [
      { handle: uuid, kind: 'victimCanary', plaintext: uuid, format: 'uuid' },
    ]
    const uuidXs = xs.map(e => ({ ...e, usedHandles: [uuid] }))
    // CFVC sign-off R2: a v4 uuid's 122 random bits clear the `victim_seed` bar (never the 128-bit mutation bar).
    assert.equal(bindOwnerCanary(uuidMint, uuidXs)?.plaintext, uuid)
    assert.equal(formattedOwnerBinding(uuidMint, uuidXs)?.canary, uuid)
  })
})

const isPlan = (
  r: SecondaryFkSettlementPlan | SecondaryFkBindingRejection,
): r is SecondaryFkSettlementPlan => 'kernelInput' in r

/** Victim setup returning both team ids; the attacker probe body carries `body`. */
function planFor(body: unknown, pointer: readonly string[]) {
  const setup = ex({
    ...asA,
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    path: '/api/teams',
    roleTag: 'victimSetup',
    responseJson: { teams: [{ id: TEAM_A }, { id: TEAM_X }], orgs: [{ id: TEAM_A }] },
  })
  const probe = ex({
    ...asB,
    exchangeId: 'probe',
    seq: 2,
    method: 'POST',
    path: '/api/members',
    roleTag: 'probe',
    requestJson: body,
  })
  return planSecondaryFkSettlement({
    credentialCustodyOf: hopCustody,
    exchanges: [setup, probe],
    canaries: [],
    adopted: [],
    fkLeafPath: pointer,
  })
}

const victimIdOf = (r: SecondaryFkSettlementPlan | SecondaryFkBindingRejection): string => {
  assert.ok(isPlan(r), JSON.stringify(r))
  const quiesce = { kind: 'single_worker_transcript', reason: 'unit' } as const
  return r.kernelInput([], quiesce).victimCanary
}

describe('secondary_fk_write fkLeafPath RFC 6901 array-index segments', () => {
  it('resolves /teams/0 and /items/1/orgId to exactly that element', () => {
    assert.equal(victimIdOf(planFor({ teams: [TEAM_A, TEAM_X] }, ['teams', '0'])), TEAM_A)
    assert.equal(victimIdOf(planFor({ teams: [TEAM_A, TEAM_X] }, ['teams', '1'])), TEAM_X)
    const items = { items: [{ orgId: TEAM_X }, { orgId: TEAM_A }] }
    assert.equal(victimIdOf(planFor(items, ['items', '1', 'orgId'])), TEAM_A)
    assert.equal(victimIdOf(planFor({ wrap: items }, ['items', '0', 'orgId'])), TEAM_X)
  })

  it('keeps unnamed array hops matching every element (several candidates stay ambiguous)', () => {
    const r = planFor({ items: [{ orgId: TEAM_X }, { orgId: TEAM_A }] }, ['items', 'orgId'])
    assert.equal(isPlan(r) ? 'plan' : r.reasonCode, 'fk_leaf_value_ambiguous')
  })

  it('fails closed on an out-of-bounds, non-canonical or non-array index target', () => {
    const cases: readonly [unknown, readonly string[]][] = [
      [{ teams: [TEAM_A, TEAM_X] }, ['teams', '99']],
      [{ teams: [TEAM_A, TEAM_X] }, ['teams', '01']],
      [{ teams: [TEAM_A, TEAM_X] }, ['teams', '-1']],
      [{ teams: TEAM_A }, ['teams', '0']],
      [{ teams: { lead: TEAM_A } }, ['teams', '0']],
      [{ items: [{ orgId: TEAM_A }] }, ['items', '1', 'orgId']],
    ]
    for (const [body, pointer] of cases) {
      const r = planFor(body, pointer)
      assert.equal(isPlan(r) ? 'plan' : r.reasonCode, 'fk_leaf_path_unresolved', pointer.join('/'))
    }
  })
})
