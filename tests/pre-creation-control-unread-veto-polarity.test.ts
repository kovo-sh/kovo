/**
 * P0 kernel-r305-rdk-r3b-remove-p-41b5e3a9a93c-p0-d1b135720f: veto polarity of an unread body in `respRefsEntityAt`.
 * A JSON-shaped body with no one sealed reading (repeated key, cut record, broker cut mark) may only KEEP the
 * pre-creation 404 nonexistence veto, never discharge it: its raw-token scan sees ids under echo keys (`q`, `query`,
 * `search`) the leaf walk skips, so a search echo of the to-be-created id must read as neither a `veto_bar` shadow nor a
 * sighting. The `whole` reach (creation detection, the `clock_first` shadow, the binding reader) keeps the scan, and a
 * non-JSON (`absent`) body naming the id still shadows. Family AJ (`r305_aj_unread_echo_veto`) replays the class.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PRE_CREATION_CONTROL_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-aj-unread-echo-veto.mts'
import { entityRefs } from '../src/server/kernel/support/pre-creation-control.ts'
import {
  entryRefsEntity,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const ID = 'prj_48219'
const JSON_CT = { 'content-type': 'application/json' }
const ex = (id: string, seq: number, step: Partial<HydratableEntry['step']>): HydratableEntry => ({
  exchangeId: id,
  origin: ORIGIN,
  seq,
  timestampMs: 1000 + seq,
  step: { arm: 'probe', method: 'GET', status: 200, actor: { handle: 'member_a' }, ...step },
})
const search = (seq: number, body: string, responseHeaders: Record<string, string> = JSON_CT) =>
  ex('search', seq, { pathAndQuery: `/api/v1/projects?q=${ID}`, body, responseHeaders })
const ctl404 = (seq: number) =>
  ex('ctl', seq, {
    arm: 'control',
    method: 'PATCH',
    status: 404,
    pathAndQuery: `/api/v1/projects/${ID}`,
    json: { error: 'not_found' },
  })
const create201 = (seq: number) =>
  ex('create', seq, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/projects',
    json: { id: ID, name: 'roadmap' },
  })
const isPre = (entries: HydratableEntry[], requireSighting = false) =>
  isPreCreationNonexistenceControl(
    entries.find(e => e.exchangeId === 'ctl')!,
    ID,
    entries,
    requireSighting,
  )

/** Unread echo bodies: each names the id only under an echo key and has no one sealed reading. */
const UNREAD_ECHOES: ReadonlyArray<readonly [string, HydratableEntry]> = [
  ['repeated key', search(1, `{"query":"${ID}","items":[],"items":[]}`)],
  ['cut record', search(1, `{"query":"${ID}","items":[`)],
  [
    'broker cut mark',
    search(1, `{"search":"${ID}","items":[]}`, { ...JSON_CT, 'x-kovo-truncated': 'body' }),
  ],
]

describe('unread body veto polarity (P0 d1b135720f)', () => {
  it('an unread search echo never shadows the later own creation: the 404 stays pre-creation', () => {
    for (const [label, echo] of UNREAD_ECHOES)
      assert.equal(isPre([echo, ctl404(2), create201(3)]), true, label)
  })

  it('an unread search echo is no sighting: the sighting requirement keeps the veto', () => {
    for (const [label, echo] of UNREAD_ECHOES) {
      assert.equal(isPre([echo, ctl404(2)], true), true, label)
      // The body alone (`entityRefs` also reads the request's own path / query ids, which are sealed).
      const bodyOnly = { ...echo, step: { ...echo.step, pathAndQuery: '/api/v1/projects/search' } }
      assert.equal(entityRefs(bodyOnly, ID), false, label)
    }
  })

  it('the whole reach still reads every unread copy: binding reader and clock_first shadow fail closed', () => {
    for (const [label, echo] of UNREAD_ECHOES) {
      assert.equal(entryRefsEntity(echo, ID), true, label)
      assert.equal(findEntityCreationExchange(ID, [echo, create201(2)], ORIGIN), null, label)
    }
  })

  it('noisy TP twins beside the boundary: a readable shadow still discharges the veto', () => {
    // A parsed body carrying the id as a real leaf, or a non-JSON body naming it, proves the entity pre-existed.
    assert.equal(isPre([search(1, `{"items":[{"id":"${ID}"}]}`), ctl404(2), create201(3)]), false)
    assert.equal(
      isPre([
        search(1, `project ${ID} roadmap`, { 'content-type': 'text/plain' }),
        ctl404(2),
        create201(3),
      ]),
      false,
    )
    assert.equal(isPre([search(1, `{"items":[{"id":"${ID}"}]}`), ctl404(2)], true), false)
    // A readable echo key alone never shadowed (pinned base behaviour).
    assert.equal(isPre([search(1, `{"query":"${ID}","items":[]}`), ctl404(2), create201(3)]), true)
  })
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_aj_unread_echo_veto',
)
type Input = {
  controlId: string
  entityId: string
  requireSighting: boolean
  entries: HydratableEntry[]
}
const subjectOf = (input: Input): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: PRE_CREATION_CONTROL_ORACLE,
  input,
})
const verdict = (i: Input) =>
  isPreCreationNonexistenceControl(
    i.entries.find(e => e.exchangeId === i.controlId)!,
    i.entityId,
    i.entries,
    i.requireSighting,
  )

describe('family r305_aj_unread_echo_veto (P0 d1b135720f closed loop)', () => {
  it('registers every unread echo shape', () => {
    assert.deepEqual(
      points.map(p => `${p.name}/${p.variant}`).sort(),
      ['cut_mark', 'cut_record', 'repeated_key'].map(v => `addUnreadEchoBeforeControl/${v}`),
    )
  })

  for (const requireSighting of [false, true]) {
    const seed = (): Input => ({
      controlId: 'ctl',
      entityId: ID,
      requireSighting,
      entries: requireSighting ? [ctl404(1)] : [ctl404(1), create201(2)],
    })
    for (const p of points)
      it(`${p.variant} (requireSighting=${requireSighting}): the unread echo keeps the pre-creation veto`, () => {
        assert.equal(verdict(seed()), true, 'the seed holds the veto')
        const r = p.mutate(subjectOf(seed()))
        assert.ok(r.applied, `${p.variant} skipped the seed`)
        const mutant = (r.mutated as { input: Input }).input
        const at = mutant.entries.findIndex(e => e.exchangeId.endsWith('__r305_aj_echo'))
        assert.equal(
          mutant.entries[at + 1]?.exchangeId,
          'ctl',
          'the echo lands right before the control',
        )
        assert.equal(verdict(mutant), true, `${p.variant}: the unread echo discharged the veto`)
        assert.equal(p.mutate(subjectOf(mutant)).applied, false, 'never mutates twice')
        assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
      })
  }
})
