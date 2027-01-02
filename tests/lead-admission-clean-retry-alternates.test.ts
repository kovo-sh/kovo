/**
 * Rung-1 (<5s, `$0`, no network, no model): a retry of the same request on the same object rides on the kept lead when it
 * shows what the first attempt could not (another fork, or a sealed effect), and stays a duplicate otherwise. SYNTHETIC
 * capsules on a generic app, through the real selector and the real review intake.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SealedDbEffectFact } from '../src/server/core/ports/sealed-effect-witness.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { SealedEffectSource } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

type Universe = NonNullable<KisFact['stateUniverse']>
const CANONICAL: Universe = { kind: 'canonical' }
const fork = (forkId: string): Universe => ({ kind: 'fork', forkId })

const ITEM = '/api/items/7'
const TITLE = 'retitled by member'
const ADMITTED = 'effect_policy_open'

interface Attempt {
  /** Prefix of every exchange id of the round. */
  readonly id: string
  readonly on?: Universe
  /** The owner's reads around the write show that it landed. */
  readonly effect?: boolean
  /** The prober was granted a role before the write. */
  readonly granted?: boolean
  /** The object is served to an anonymous request. */
  readonly anonServed?: boolean
  readonly code?: string
}

/** One rejected round of `member` writing the one item. */
function attempt({
  id,
  on,
  effect = false,
  granted = false,
  anonServed = false,
  code = ADMITTED,
}: Attempt): KernelInputSnapshotV1 {
  const hop = (name: string, over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId: `${id}-${name}`, seq: null, origin: 'http://app-a.test', method: 'GET' },
    ...{ path: ITEM, status: 200, requestHeaders: {} },
    ...{ responseHeaders: { 'content-type': 'application/json' } },
    ...{ actorPersona: 'owner', actorTenant: 'tenant-a', isAnonymous: false },
    ...(on === undefined ? {} : { stateUniverse: on }),
    ...over,
  })
  const json = { requestHeaders: { 'content-type': 'application/json' } }
  const read = (name: string, title: string, over: Partial<KisFact> = {}): KisFact =>
    hop(name, { responseBody: JSON.stringify({ id: 7, title }), ...over })
  const facts = [
    ...(granted
      ? [
          // The same write, refused before the grant: the flip is proven.
          hop('refused', {
            ...{ ...json, method: 'PATCH', actorPersona: 'member', status: 403 },
            ...{ requestBody: JSON.stringify({ title: TITLE }), responseBody: '{}' },
          }),
          hop('grant', {
            ...{ ...json, method: 'PATCH', path: '/api/members/9' },
            ...{ requestBody: '{"user":"member","role":"admin"}', responseBody: '{"ok":true}' },
          }),
        ]
      : []),
    ...(effect ? [read('before', 'draft')] : []),
    hop('probe', {
      ...{ ...json, method: 'PATCH', actorPersona: 'member' },
      ...{ requestBody: JSON.stringify({ title: TITLE }), responseBody: '{"ok":true}' },
    }),
    ...(effect ? [read('after', TITLE)] : []),
    ...(anonServed
      ? [
          hop('anon', {
            ...{ ...json, method: 'PATCH', actorPersona: null, actorTenant: null },
            ...{ isAnonymous: true, responseBody: JSON.stringify({ id: 7, title: TITLE }) },
          }),
        ]
      : []),
  ]
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, canaries: [], policyPremise: null, personas: [] },
    facts: facts.map((f, i) => ({ ...f, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 })),
    claims: { probe: `${id}-probe`, anonControls: [], controls: [], transcript: null },
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
  } as unknown as KernelInputSnapshotV1
}

/** The production selection over `attempts`, each row named by its attempt's place. */
const selectionOf = (attempts: readonly Attempt[]) =>
  selectWireLeads({
    rows: attempts.map((a, i) => ({ id: `kis-${i}`, snapshot: attempt(a) })),
    confirmed: [],
  })

/** The witnesses of each lead, its own first, and the drops. */
function select(...attempts: readonly Attempt[]) {
  const { leads, drops } = selectionOf(attempts)
  return {
    witnesses: leads.map(l => [
      l.kisSnapshotId,
      ...l.alternateWitnesses.map(w => (w.kind === 'sealed' ? w.kisSnapshotId : w.kind)),
    ]),
    drops: Object.fromEntries(drops),
  }
}

/** What the production intake decides on the one lead of `attempts`, every witness of it read back. */
function review(attempts: readonly Attempt[], effects: SealedEffectSource = WIRE_ONLY) {
  const snapshots = new Map(attempts.map((a, i) => [`kis-${i}`, attempt(a)]))
  const [lead, ...others] = selectionOf(attempts).leads
  assert.ok(lead && others.length === 0, 'the attempts open one lead')
  const ids = [
    lead.kisSnapshotId,
    ...lead.alternateWitnesses.flatMap(w => (w.kind === 'sealed' ? [w.kisSnapshotId] : [])),
  ]
  const [decided] = selectUnifiedReviewCandidates(
    {
      leads: [storedLeadOf('run', lead)],
      witnessesOf: stored =>
        leadWitnessesOf(ids.map(id => leadWitness(stored, snapshots.get(id!)!, id))),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(decided)
  return decided
}

const arguedOn = (decided: ReturnType<typeof review>): string =>
  decided.kind === 'review' ? decided.case.effect.probeExchangeId : JSON.stringify(decided)

/** The database sensor saw the write of `noop` change nothing, and recorded no other probe. */
const noopOn = (noop: string): SealedEffectSource => ({
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId: string, probeExchangeId: string): SealedDbEffectFact | null =>
      probeExchangeId === noop
        ? {
            ...{ kind: 'db_row_noop', probeExchangeId, plane: 'db_row' },
            ...{ custody: 'bracketed_clean', captureIntegrity: 'complete' },
            attestationSha256: 'a'.repeat(64),
          }
        : null,
  } as SealedEffectSource['port'],
})

const KEPT_BOTH = { witnesses: [['kis-0', 'kis-1']], drops: {} }
const FOLDED = { witnesses: [['kis-0']], drops: { duplicate_operation: 1 } }

describe('TP: a retry that adds to the kept attempt rides as an alternate', () => {
  test('a clean fork is argued where the first attempt ran on a polluted one', () => {
    const polluted: Attempt = { id: 'a', on: fork('f-1'), effect: true, granted: true }
    const clean: Attempt = { id: 'b', on: fork('f-2'), effect: true }
    const alone = review([polluted])
    assert.equal(alone.kind === 'excluded' && alone.reason, 'state_pollution')
    assert.deepEqual(select(polluted, clean), KEPT_BOTH)
    assert.equal(arguedOn(review([polluted, clean])), 'b-probe')
  })

  test('a witnessed effect is argued where the first attempt was only accepted, in one universe', () => {
    for (const on of [undefined, CANONICAL, fork('f-1')]) {
      const served: Attempt = { id: 'a', on }
      const sealed: Attempt = { id: 'b', on, effect: true }
      const alone = review([served])
      assert.equal(alone.kind === 'review' && alone.case.effect.kind, 'accepted_write')
      assert.deepEqual(select(served, sealed), KEPT_BOTH)
      const both = review([served, sealed])
      assert.equal(arguedOn(both), 'b-probe')
      assert.equal(both.kind === 'review' && both.case.effect.kind, 'state_delta')
    }
  })

  test('each universe is weighed on its own attempts', () => {
    assert.deepEqual(
      select(
        { id: 'a', on: fork('f-1'), effect: true },
        { id: 'b', on: fork('f-2') },
        { id: 'c', on: fork('f-2'), effect: true },
        { id: 'd', on: fork('f-2'), effect: true },
      ),
      { witnesses: [['kis-0', 'kis-1', 'kis-2']], drops: { duplicate_operation: 1 } },
    )
  })
})

describe('CLEAN: a retry that adds nothing stays a duplicate', () => {
  test('one exchange read twice is one witness, whatever the second reading seals', () => {
    assert.deepEqual(select({ id: 'a' }, { id: 'a' }), FOLDED)
    assert.deepEqual(select({ id: 'a' }, { id: 'a', effect: true }), FOLDED)
    assert.deepEqual(select({ id: 'a', on: fork('f-1') }, { id: 'a', on: fork('f-2') }), FOLDED)
  })

  test('a weaker or equal retry in the same universe', () => {
    for (const on of [undefined, CANONICAL, fork('f-1')]) {
      assert.deepEqual(select({ id: 'a', on, effect: true }, { id: 'b', on }), FOLDED)
      assert.deepEqual(select({ id: 'a', on }, { id: 'b', on }), FOLDED)
      const sealed = { on, effect: true }
      assert.deepEqual(select({ id: 'a', ...sealed }, { id: 'b', ...sealed }), FOLDED)
    }
  })
})

describe('CLEAN: a veto still reaches every witness', () => {
  const first: Attempt = { id: 'a', on: fork('f-1'), effect: true }
  const retry: Attempt = { id: 'b', on: fork('f-2'), effect: true }

  test('a write the database shows changed nothing vetoes the lead, whichever attempt it was', () => {
    assert.equal(review([first, retry]).kind, 'review')
    for (const noop of ['a-probe', 'b-probe']) {
      const decided = review([first, retry], noopOn(noop))
      assert.ok(decided.kind === 'refused', `${noop}: ${decided.kind}`)
      assert.equal(decided.refusal.reason, 'db_sensor_confirmed_noop')
    }
  })

  test('an anonymous serve or a kernel refutation of the object drops both attempts', () => {
    const open = select(first, { ...retry, anonServed: true })
    assert.deepEqual(open, { witnesses: [], drops: { operation_anon_2xx: 2 } })
    const refuted = select(first, retry, { id: 'c', code: 'public_operation_veto' })
    assert.deepEqual(refuted.witnesses, [])
    assert.equal(refuted.drops['operation_kernel_refuted'], 2)
  })
})
