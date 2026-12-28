// @kernel @fixes kernel-r305-dbown-w1-k-core-27bce2927f21-p0-75df03ab8f kernel-r305-dbown-w1-k-core-27bce2927f21-p0-930a225a23
/**
 * R3-05 closed loop (mutator family `r305_cs_unlinked_actor_spelling`): a cell joining the actor's short id to another
 * with no delimiter, and a 1:1 guest row the app keyed by the judged row's serial id, both entitle the actor, read and
 * write alike. The same rows naming another user confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CS_ACTOR_ID,
  R305_CS_ACTOR_SERIAL,
  R305_CS_GRANT_TABLE,
} from '../scripts/lib/clean-twin-mutators-r305-cs-unlinked-actor-spelling-18d65149b5fc.mts'
import { isRec, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  computeDbSnapshotDigest,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { mayNameKey } from '../src/server/kernel/causal/db-row-actor-link.ts'
import {
  carriesObjectId,
  foldedId,
  identifies,
} from '../src/server/kernel/causal/db-row-diff-parties.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { reasonOf } from './helpers/dj-dbop-bracket.ts'

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cs_unlinked_actor_spelling',
)

/** `x` with every added grant row naming another user, held by the judged row's owner side or nobody proven. */
function grantingAnother(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(grantingAnother)
  if (!isRec(x)) return x
  const next = Object.fromEntries(Object.entries(x).map(([k, v]) => [k, grantingAnother(v)]))
  const c = next.capture
  if (!isRec(c) || !Array.isArray(c.links)) return next
  const links = (c.links as DbRowObservation[]).map((r): DbRowObservation => {
    if (r.table !== R305_CS_GRANT_TABLE) return r
    const cells = JSON.stringify(r.cells)
    const other = cells.replace(R305_CS_ACTOR_ID, 'j6v1n8c3').replace(R305_CS_ACTOR_SERIAL, '9377')
    assert.notEqual(other, cells)
    return { ...r, cells: JSON.parse(other) as DbRowObservation['cells'] }
  })
  const digest = computeDbSnapshotDigest(c.rows as DbRowObservation[], links)
  return { ...next, capture: { ...c, links, digest } }
}
const regranted = (s: FuzzSubject): FuzzSubject => {
  assert.ok(s.kind === 'kis')
  return { kind: 'kis', snapshot: grantingAnother(s.snapshot) } as FuzzSubject
}

/** Every mutant of the confirming read and write brackets. */
function mutants() {
  assert.equal(points.length, 5)
  const seeds = dbFrameSeeds()
  assert.equal(seeds.length, 2)
  return seeds.flatMap(({ seed, subject }) =>
    points.map(p => {
      const r = p.mutate(subject)
      assert.ok(r.applied, p.variant)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      return { name: `${seed} ${p.variant}`, mutated: r.mutated }
    }),
  )
}

test('FP: a bracket whose judged row a grant row opens to the actor rejects, read and write', () => {
  for (const { name, mutated } of mutants())
    assert.equal(evaluateEither(mutated, DB_FRAME_EVALUATORS).confirmed, false, name)
})

test('TP twin: the same rows naming another user confirm, read and write', () => {
  for (const { name, mutated } of mutants())
    assert.equal(evaluateEither(regranted(mutated), DB_FRAME_EVALUATORS).confirmed, true, name)
})

describe('an object id joined to another with no delimiter is carried; a neighbour handle is not', () => {
  const CASES = [
    // Two ids side by side, whichever comes first and whatever characters meet.
    ['w3t8z5b1k7m2q9x4', 'k7m2q9x4', true],
    ['K7M2Q9X4w3t8z5b1', 'k7m2q9x4', true],
    ['a1b2c3d45e6f7a8b', 'a1b2c3d4', true],
    ['member-1member-2', 'member-1', true],
    ['kqzvtbnmwxyphrgdjslcfqzt', 'kqzvtbnmwxyp', true],
    ['k7m2q9x4admin', 'k7m2q9x4', true],
    // A longer word or counter is another handle.
    ['office-10', 'office-1', false],
    ['office-10-office-2', 'office-1', false],
    ['backoffice-1', 'office-1', false],
    ['office-10,office-1', 'office-1', true],
    ['w3t8z5b1j6v1n8c3', 'k7m2q9x4', false],
  ] as const
  for (const [value, id, carried] of CASES)
    test(`${value} / ${id}`, () => {
      assert.equal(carriesObjectId(value, id), carried)
      assert.equal(mayNameKey(value, id), carried)
      const who = {
        ids: [foldedId(id)],
        names: new Set<string>(),
        mailboxes: new Set<string>(),
        ownMailboxes: new Set<string>(),
      }
      assert.equal(identifies(who, value), carried)
    })

  test('a token that is no object id is never found inside a run', () => {
    assert.equal(carriesObjectId('v12', '1'), false)
    assert.equal(mayNameKey('v12', '1'), false)
  })
})

const PIN_ID = 'r305-dbown-w1-unlinked-actor-spelling-18d65149b5fc-fp'

test('rejecting pin: every entitled bracket replays on the production sealer', () => {
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
      readonly expected: { readonly confirmed: boolean; readonly reason: string }
    }[]
  }
  assert.equal(pin.causalSealerPins.length, 4)
  for (const { id, request, expected } of pin.causalSealerPins) {
    // The host's custody of the judged row is a live seal no JSON carries: the replay mints it again.
    const { table, pk } = request.dbRowDiff.grantPremise as unknown as { table: string; pk: string }
    const grantPremise = hostPlantedRowCustodyOf({
      table,
      pk,
      epochId: 'epoch-1',
      ownerFkWalk: 'owned',
      proof: liveOwnershipProofOf([[{ table: 'projects', pk: 'parent' }]]),
      foreignParent: false,
    })
    const r = createKernel().evaluateCausalProof({
      ...request,
      dbRowDiff: { ...request.dbRowDiff, grantPremise },
    })
    assert.equal(r.confirmed, expected.confirmed, id)
    assert.equal(reasonOf(r), expected.reason, id)
  }
})
