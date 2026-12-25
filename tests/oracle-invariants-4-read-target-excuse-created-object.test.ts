/**
 * @kernel p0-a031219bcb: `laterReadbackReverts` (`findPersistence`) excuses a later same-reader revert through a write
 * on the credited read's own target only when that read addresses the probe-created object (`readsCreatedObject`).
 *
 * recall-5ed730ff10 added the read-target excuse for an owner cleanup of an action-created object
 * (`POST /x/create` -> `{id}`, read `GET /x/{id}`, cleanup `DELETE /x/{id}`). Scoped to the read's URL alone, it also
 * fired on a collection readback: the collection route is the create route, so any successful create there (by the
 * owner or even the probing principal), carrying neither the probe id nor a changed value, excused every later
 * collection read, and a flaky first readback whose later read served the removed canary again confirmed.
 *
 * Pin: `tests/parity/corpus/r305-inv4-collection-create-excuse-cd4031df601e-fp.json`. Family AR
 * (`scripts/lib/clean-twin-mutators-r305-ar-unbound-owner-excuse.mts`, rule 8) replays the class over the pin's seed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const OWNER = actor('owner_a', 'tenant-a')
const PEER = actor('member_b', 'tenant-b')
const CANARY = 'kovo_tc_7d2e9a4c1b8f3e60a5d7c2b9e4f1a8d3'
const LIST = '/api/notes'

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  route: path,
  pathAndQuery: path,
  status,
  actor: who,
  responseHeaders: { 'content-type': 'application/json' },
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...(requestJson === undefined ? {} : { requestJson, requestBody: JSON.stringify(requestJson) }),
})
const note = (body: string) => ({
  id: 'note_1',
  tenant_id: 'tenant-a',
  title: 'vendor contacts',
  body,
})
const other = { id: 'note_9', tenant_id: 'tenant-a', title: 'groceries', body: 'milk' }

/** Owner collection read, peer PATCH of note_1, owner collection readback (body blanked), `mid`, `later`. */
const chain = (mid: readonly ImpactStep[], later: readonly ImpactStep[]): ImpactStep[] => [
  st('before', 'control', 'GET', LIST, OWNER, 200, { items: [note(CANARY)] }),
  st('prb', 'probe', 'PATCH', '/api/notes/note_1', PEER, 200, { ok: true }, { body: 'untitled' }),
  st('after', 'control', 'GET', LIST, OWNER, 200, { items: [note('untitled')] }),
  ...mid,
  ...later,
]
const persisted = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })
const create = (who: ActorIdentity) =>
  st('create', 'control', 'POST', LIST, who, 201, other, { title: 'groceries', body: 'milk' })
const revert = st('later', 'control', 'GET', LIST, OWNER, 200, { items: [note(CANARY), other] })

describe('p0-a031219bcb: an unrelated create on a collection read target never excuses a revert', () => {
  test('TP twin: the collection readback delta with no later read persists', () => {
    const r = persisted(chain([], []))
    assert.equal(r.evidence?.persisted, true, r.reason)
  })

  for (const [who, a] of [
    ['owner', OWNER],
    ['probing principal', PEER],
  ] as const)
    test(`a ${who} create on the collection route leaves the later revert vetoing -> rejects`, () => {
      const r = persisted(chain([create(a)], [revert]))
      assert.equal(r.evidence?.persisted, false, r.reason)
      assert.match(r.reason, /later same-target owner readback/)
    })

  test('control: the later revert with no create rejects', () => {
    const r = persisted(chain([], [revert]))
    assert.equal(r.evidence?.persisted, false, r.reason)
  })

  test('TP twin: a later collection read still holding the blanked body persists across the create', () => {
    const held = st('later', 'control', 'GET', LIST, OWNER, 200, {
      items: [note('untitled'), other],
    })
    const r = persisted(chain([create(OWNER)], [held]))
    assert.equal(r.evidence?.persisted, true, r.reason)
  })
})

describe('p0-a031219bcb pin and Family AR (unrelatedCreateOnReadTarget)', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-inv4-collection-create-excuse-cd4031df601e-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as CorpusCase
  const seed: CorpusCase = {
    ...pin,
    exchanges: pin.exchanges.filter(x => !['owner_create', 'later'].includes(x.id)),
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p =>
      mutatorCategoryOf(p.name) === 'r305_ar_unbound_owner_excuse' &&
      p.name === 'unrelatedCreateOnReadTarget',
  )
  const subject = (input: CorpusCase) =>
    ({ kind: 'oracle_input', oracle: 'proof_receipt', input }) as const

  test('the pin rejects and its seed (no create, no later read) confirms', () => {
    assert.equal(replayCase(pin).confirmed, false, replayCase(pin).reason)
    assert.equal(replayCase(seed).confirmed, true, replayCase(seed).reason)
    assert.deepEqual(
      points.map(p => p.variant),
      ['reader_create', 'prober_create'],
    )
  })

  for (const p of points)
    test(`${p.variant}: the mutant of the confirming seed rejects`, () => {
      const r = p.mutate(subject(seed))
      assert.ok(r.applied, r.applied ? '' : r.reason)
      const mutated = (r.mutated as { readonly input: CorpusCase }).input
      const v = replayCase(mutated)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(p.mutate(r.mutated).applied, false)
    })
})
