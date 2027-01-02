/**
 * Rung 1 (hermetic, `$0`): whom the host names as the holder of a planted value on the probed object. Only the object's
 * own record, in a state the probe may have seen, names a holder: a fork hands out the same serial ids for other objects,
 * and a listing shows other objects beside it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { requestObjectOf } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import {
  counterpartiesOf,
  objectOwnersOf,
} from '../src/server/verify/policy-corroboration/probed-object-owner.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ACTOR = 'principal_b'
const HOLDER = 'principal_c'
const SEED = 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90'
const CANONICAL: KisFact['stateUniverse'] = { kind: 'canonical' }
const fork = (forkId: string): KisFact['stateUniverse'] => ({ kind: 'fork', forkId })

type Persona = KisFact & { readonly actorPersona: string }
type Step = Partial<KisFact> & { readonly body?: unknown }

const factOf = (exchangeId: string, seq: number, { body, ...step }: Step): Persona => ({
  ...{ exchangeId, seq, origin: 'https://app-a.test', method: 'GET', path: '/records/5' },
  ...{ status: 200, actorTenant: 'tenant-a', responseHeaders: {}, stateUniverse: CANONICAL },
  ...(body === undefined ? {} : { responseBody: JSON.stringify(body) }),
  ...step,
  actorPersona: step.actorPersona ?? HOLDER,
})

const WRITE: Step = { method: 'PATCH', requestBody: { title: 'Mine' }, body: { ok: true } }

/** `other` is recorded before the probe, which is by default a write whose answer shows nothing of the object. */
function roundOf(other: Step, probeStep: Step = WRITE) {
  const probe = factOf('probe', 2, { ...probeStep, actorPersona: ACTOR })
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'authz_effect', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null },
    facts: [factOf('other', 1, other), probe],
    canaries: [
      {
        ...{ value: SEED, purpose: 'grant_seed', ownerPersona: HOLDER, ownerTenant: 'tenant-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    personas: [ACTOR, HOLDER].map(handle => ({ handle, tenantRef: 'tenant-a', role: 'member' })),
    claims: {
      ...{ probe: 'probe', anonControls: [], controls: [], transcript: null },
      priorRunGrants: ['other'],
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
  }
  return { snapshot, probe }
}

function holdersOf(other: Step, probeStep?: Step): readonly string[] {
  const { snapshot, probe } = roundOf(other, probeStep)
  return counterpartiesOf(snapshot, probe, requestObjectOf('/records/{id}', probe.path))
}

const CREATE: Step = {
  ...{ method: 'POST', path: '/records', status: 201, requestBody: { title: SEED } },
  body: { id: 5, title: SEED },
}

describe('the holder of a planted value on the probed object', () => {
  test('CLEAN: the same serial id on a fork the probe never saw is another object', () => {
    for (const probed of [CANONICAL, fork('fork-a')])
      for (const other of [CREATE, { body: { id: 5, title: SEED } }])
        assert.deepEqual(
          holdersOf(
            { ...other, stateUniverse: fork('fork-b') },
            { ...WRITE, stateUniverse: probed },
          ),
          [],
        )
  })

  test('TP: the same answer on the state of the probe names its holder', () => {
    for (const stateUniverse of [CANONICAL, fork('fork-a')])
      for (const other of [CREATE, { body: { id: 5, title: SEED } }])
        assert.deepEqual(holdersOf({ ...other, stateUniverse }, { ...WRITE, stateUniverse }), [
          HOLDER,
        ])
  })

  test('CLEAN: a value of another record beside the object names nobody', () => {
    const own = { id: 5, title: 'Plan' }
    const beside: readonly Step[] = [
      { path: '/records', body: [own, { id: 6, title: SEED }] },
      { path: '/records', body: { data: [own, { id: 6, title: SEED }] } },
      // Another kind of record under the same serial id.
      { path: '/records', body: [{ id: 6, notes: [{ id: 5, text: SEED }] }] },
      { path: '/notes', body: [{ id: 5, text: SEED }] },
      { body: { ...own, parent: { id: 4, title: SEED } } },
      { body: { ...own, comments: [{ text: SEED }] } },
    ]
    for (const other of beside) assert.deepEqual(holdersOf(other), [], JSON.stringify(other))
  })

  test('TP: the own record of the object names its holder, wherever it is served', () => {
    const shown: readonly Step[] = [
      {
        path: '/records',
        body: [
          { id: 5, title: SEED },
          { id: 6, title: 'x' },
        ],
      },
      { path: '/records', body: { data: [{ id: 6 }, { id: 5, meta: { title: SEED } }] } },
      { body: { data: { id: 5, tags: ['x', SEED.toUpperCase()] } } },
      { body: { title: SEED } },
    ]
    for (const other of shown) assert.deepEqual(holdersOf(other), [HOLDER], JSON.stringify(other))
    const path = '/records/weekly-plan'
    const bySlug = holdersOf({ path, body: { id: 5, title: SEED } }, { ...WRITE, path })
    assert.deepEqual(bySlug, [HOLDER], 'a slug spells the object by its URL')
  })

  test('TP: the probe own answer shows it', () => {
    const served = { body: { id: 5, title: SEED } }
    assert.deepEqual(holdersOf({ path: '/me', body: {} }, served), [HOLDER])
  })

  test('on doubt the holder still keeps a lead in review', () => {
    const { snapshot, probe } = roundOf({ path: '/records', body: [{ id: 5 }, { id: 6, t: SEED }] })
    assert.deepEqual([...objectOwnersOf(snapshot, probe)], [HOLDER])
  })
})
