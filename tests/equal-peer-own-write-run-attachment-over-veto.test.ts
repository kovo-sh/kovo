/**
 * An equal peer's own served write elsewhere in the run is no grant to the probe actor (rung 1, `<2s`). SYNTHETIC run:
 * the peer invites into its own team after the probe, sharing only the invited role with it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { withRunDominance } from '../src/server/verify/leads/run-wire-dominance.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { grantReadingOf } from './helpers/earlier-grants.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://app-a.test'
type Step = readonly [who: string, line: string, status: number, body?: unknown, sent?: unknown]

const factOf = ([who, line, status, body, sent]: Step, id: string, seq: number | null): KisFact => {
  const [method, path] = line.split(' ') as [string, string]
  return {
    ...{ exchangeId: id, seq, origin: ORIGIN, method, path, status },
    requestHeaders: { 'content-type': 'application/json' },
    ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
    ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
    ...{ actorPersona: who, actorTenant: 't-a', actorRole: 'member', isAnonymous: false },
  }
}

const sealedOf = (probe: number, steps: readonly Step[]): KernelInputSnapshotV1 =>
  exportSnapshotOf(
    steps.map((s, i) => factOf(s, `x${i}`, i)),
    `x${probe}`,
  )

/** The capsule beside `run`, whose rows are hydrated as the store does: without an order. */
const beside = (capsule: KernelInputSnapshotV1, run: readonly Step[]): KernelInputSnapshotV1 =>
  withRunDominance(capsule, {
    rows: wireSummariesOf(
      run.map((step, i) => {
        const { method, path, status, requestHeaders, requestBody, responseBody } = factOf(
          step,
          '',
          null,
        )
        return {
          ...{ id: `r${i}`, origin: ORIGIN, method, pathAndQuery: path, status },
          ...{ personaHandle: step[0], requestHeaders, requestBody, responseBody },
        }
      }),
    ),
    readExchange: id => {
      const step = run[Number(id.slice(1))]
      return step === undefined ? null : factOf(step, id, null)
    },
    isFlipped: () => false,
    readAlone: () => assert.fail('an unattested read is never of a foreign fork'),
  })

const settledOf = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  if (settled.kind === 'refused') return settled.reason
  return settled.kind === 'source_only' ? settled.kind : settled.effect.kind
}

const INVITES = '/api/teams/7/invites'
const SENT = { email: 'new@app-a.test', role: 'viewer' }
const ROUND: readonly Step[] = [
  ['peer', `POST ${INVITES}`, 403, { error: 'forbidden' }, SENT],
  ['owner', 'GET /api/teams/7', 200, { id: 7, pending: [] }],
  ['actor', `POST ${INVITES}`, 201, { ok: true }, SENT],
  ['owner', 'GET /api/teams/7', 200, { id: 7, pending: [SENT] }],
]
const OTHER = { email: 'else@app-a.test', role: 'viewer' }
const PEER_WRITE: readonly Step[] = [
  ['peer', 'POST /api/teams/8/invites', 201, { ok: true }, OTHER],
  ['actor', 'POST /api/teams/8/invites', 403, { error: 'forbidden' }, OTHER],
]
const ACTOR_REFUSED: Step = ['actor', 'GET /api/audit', 403]

test('TP: the own write of an equal peer costs a write probe neither its verdict nor its readback delta', () => {
  const sealed = sealedOf(2, ROUND)
  assert.equal(settledOf(sealed), 'state_delta')
  assert.equal(settledOf(beside(sealed, PEER_WRITE)), 'state_delta')
  assert.equal(settledOf(beside(sealed, [...PEER_WRITE, ACTOR_REFUSED])), 'state_delta')
})

test('CLEAN: a grant naming the actor that lifted its refusal still rejects', () => {
  const grant: Step = [
    'peer',
    `POST ${INVITES}`,
    201,
    { ok: true },
    { email: 'actor', role: 'admin' },
  ]
  const refused: Step = ['actor', `POST ${INVITES}`, 403, { error: 'forbidden' }, SENT]
  const unlifted = beside(sealedOf(3, [grant, ...ROUND]), PEER_WRITE)
  assert.equal(settledOf(unlifted), 'state_delta')
  assert.ok(grantReadingOf(unlifted).shown, 'TP: across no refusal it is shown')
  const sealed = sealedOf(4, [refused, grant, ...ROUND])
  for (const run of [[], PEER_WRITE])
    assert.equal(settledOf(beside(sealed, run)), 'intervening_state_pollution')
})

test('CLEAN: a read probe keeps the owner partition that withholds the refusal of its equal', () => {
  const sealed = sealedOf(1, [
    ['peer', 'GET /api/teams/7', 403],
    ['actor', 'GET /api/teams/7', 200, { id: 7, total: 42 }],
  ])
  const partition: readonly Step[] = [
    ['peer', 'GET /api/teams/8', 200, { id: 8 }],
    ['actor', 'GET /api/teams/8', 403],
  ]
  assert.equal(settledOf(beside(sealed, [ACTOR_REFUSED])), 'disclosure', 'the vulnerable twin')
  assert.equal(
    settledOf(beside(sealed, [ACTOR_REFUSED, ...partition])),
    'wire_read_lacks_counterparty_data',
  )
})
