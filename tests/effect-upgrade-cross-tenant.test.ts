import assert from 'node:assert/strict'
import { test } from 'node:test'
import { authorityRecordOf } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  settleWitnessEffect,
  thinWireEffectOf,
  type LiveEffectWitness,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const HEADERS = { 'content-type': 'application/json' }
const WRITE = '/api/groups/7/entries'
const READ = '/api/groups/7/items'
const VALUE = 'entry-ref-47fcde82b4'
const MINT = 'owner-mint-9c1d77e0a2'
const FORK = 'fork-a'

type Hit = readonly [
  id: string,
  who: 'member' | 'owner' | null,
  method: string,
  path: string,
  status: number,
  response: unknown,
  request?: unknown,
]

const PROBE: Hit = ['write', 'member', 'POST', WRITE, 201, {}, { ref: VALUE }]
const DELTA_BEFORE: Hit = ['d0', 'owner', 'GET', WRITE, 200, { ref: 'older-ref', note: MINT }]
const DELTA_AFTER: Hit = ['d1', 'owner', 'GET', WRITE, 200, { ref: VALUE, note: MINT }]
const ROUND: readonly Hit[] = [
  ['superior', 'owner', 'GET', READ, 200, { items: ['one'] }],
  ['anon', null, 'GET', READ, 403, { error: 'sign in' }],
  ['before', 'member', 'GET', READ, 403, { error: 'members only' }],
  DELTA_BEFORE,
  PROBE,
  DELTA_AFTER,
  ['after', 'member', 'GET', READ, 200, { items: ['one'] }],
]

function capsuleOf(hits: readonly Hit[], ownerTenant: string): KernelInputSnapshotV1 {
  const tenantOf = (who: Hit[1]) =>
    who === null ? null : who === 'owner' ? ownerTenant : 'tenant-a'
  const facts = hits.map(
    ([exchangeId, who, method, path, status, response, request], i): KisFact => ({
      ...{ exchangeId, seq: i, origin: ORIGIN, method, path, status },
      ...{ sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
      ...{ requestHeaders: HEADERS, responseHeaders: HEADERS },
      responseBody: JSON.stringify(response),
      ...(request === undefined ? {} : { requestBody: JSON.stringify(request) }),
      ...{ actorPersona: who, actorTenant: tenantOf(who), isAnonymous: who === null },
      stateUniverse: { kind: 'fork', forkId: FORK },
    }),
  )
  return {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null },
    facts,
    personas: (['member', 'owner'] as const).map(handle => ({
      ...{ handle, tenantRef: tenantOf(handle), role: null },
    })),
    claims: {
      ...{ probe: 'write', before: 'before', after: 'after', anonControls: [], controls: [] },
      transcript: hits.map(([id]) => id),
    },
    canaries: [
      {
        ...{ value: MINT, purpose: 'victim_secret', ownerPersona: 'owner', ownerTenant },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const runOf = (hits: readonly Hit[]) => {
  const record = authorityRecordOf(
    wireSummariesOf(
      hits.map(([id, who, method, path, status, response, request]) => ({
        ...{ id, origin: ORIGIN, method, pathAndQuery: path, personaHandle: who, status },
        ...{ forkId: FORK, requestHeaders: HEADERS, responseHeaders: HEADERS },
        requestBody: request === undefined ? undefined : JSON.stringify(request),
        responseBody: JSON.stringify(response),
      })),
    ),
  )
  return { ...NO_RUN_AUTHORITY, record: () => record }
}

const gradeOf = (snapshot: KernelInputSnapshotV1, effect: LiveEffectWitness) =>
  tier2CvssOf({
    ...{ vulnClass: 'bola', method: 'POST', effect, effectDataClass: 'sensitive', snapshot },
  })

function gainOf(snapshot: KernelInputSnapshotV1, hits: readonly Hit[]): LiveEffectWitness {
  const { wire } = settleWitnessEffect(snapshot, WIRE_ONLY, runOf(hits))
  assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'authority_gain')
  return wire.effect
}

test('a state delta refined to an authority gain keeps its tenant grade, crossed or not', () => {
  for (const [ownerTenant, scope] of [
    ['tenant-b', 'C'],
    ['tenant-a', 'U'],
  ] as const) {
    const snapshot = capsuleOf(ROUND, ownerTenant)
    const base = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.ok(base.kind === 'live_effect' && base.effect.kind === 'state_delta')
    const grade = gradeOf(snapshot, gainOf(snapshot, ROUND))
    assert.equal(grade?.components.S, scope, ownerTenant)
    assert.deepEqual(grade, gradeOf(snapshot, base.effect), ownerTenant)
  }
})

test('a gain crosses no tenant line unless the write changed a state that held the foreign mint', () => {
  const bare = ROUND.filter(h => h !== DELTA_BEFORE && h !== DELTA_AFTER)
  const unchanged = ROUND.map((h): Hit =>
    h === DELTA_AFTER ? ['d1', 'owner', 'GET', WRITE, 200, DELTA_BEFORE[5]] : h,
  )
  for (const hits of [bare, unchanged]) {
    const snapshot = capsuleOf(hits, 'tenant-b')
    assert.equal(gradeOf(snapshot, gainOf(snapshot, hits))?.components.S, 'U')
  }
})
