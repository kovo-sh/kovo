// @kernel @fixes pmr-e828e2d32ca7
/**
 * R3-05 closed loop: a read of a serial row beside a 1:1 access row the app keyed by its id, granting the actor, is an
 * entitled read (mutator family `r305_cr_shared_key_access_row`). The same access row granting another user confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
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
  R305_CR_ACCESS_TABLE,
  R305_CR_GRANTEE,
} from '../scripts/lib/clean-twin-mutators-r305-cr-shared-key-access-row-e828e2d32ca7.mts'
import { isRec, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  computeDbSnapshotDigest,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { isDbRowReadBracket } from '../src/server/kernel/causal/db-row-read-stage.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { reasonOf } from './helpers/dj-dbop-bracket.ts'

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cr_shared_key_access_row',
)

/** `x` with every access row granting another user, held by nobody the host could prove. */
function grantingAnother(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(grantingAnother)
  if (!isRec(x)) return x
  const next = Object.fromEntries(Object.entries(x).map(([k, v]) => [k, grantingAnother(v)]))
  const c = next.capture
  if (!isRec(c) || !Array.isArray(c.links)) return next
  const links = (c.links as DbRowObservation[]).map((r): DbRowObservation => {
    if (r.table !== R305_CR_ACCESS_TABLE) return r
    const cells = JSON.stringify(r.cells)
    assert.ok(cells.includes(R305_CR_GRANTEE))
    return {
      ...r,
      owner: { kind: 'owner_fk_unproven', reason: 'U6' },
      cells: JSON.parse(cells.replace(R305_CR_GRANTEE, '9377')) as DbRowObservation['cells'],
    }
  })
  const digest = computeDbSnapshotDigest(c.rows as DbRowObservation[], links)
  return { ...next, capture: { ...c, links, digest } }
}
const regranted = (s: FuzzSubject): FuzzSubject => {
  assert.ok(s.kind === 'kis')
  return { kind: 'kis', snapshot: grantingAnother(s.snapshot) } as FuzzSubject
}

/** Every mutant of the confirming read bracket, by variant. */
function mutants() {
  assert.equal(points.length, 2)
  const reads = dbFrameSeeds().filter(({ seed }) => seed.endsWith('#read'))
  assert.equal(reads.length, 1)
  return reads.flatMap(({ subject }) =>
    points.map(p => {
      const r = p.mutate(subject)
      assert.ok(r.applied, p.variant)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      return { variant: p.variant, mutated: r.mutated }
    }),
  )
}

test('FP: a serial row read through an access row under its key that grants the actor rejects', () => {
  for (const { variant, mutated } of mutants())
    assert.equal(evaluateEither(mutated, DB_FRAME_EVALUATORS).confirmed, false, variant)
})

test('TP twin: the same read beside an access row under its key that grants another user confirms', () => {
  for (const { variant, mutated } of mutants())
    assert.equal(evaluateEither(regranted(mutated), DB_FRAME_EVALUATORS).confirmed, true, variant)
})

const PIN_ID = 'r305-dbown-w1-shared-key-access-row-e828e2d32ca7-fp'

test('rejecting pin: the entitled read replays on the production sealer as an ambiguous target', () => {
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
      readonly expected: { readonly confirmed: boolean; readonly reason: string }
    }[]
  }
  assert.equal(pin.causalSealerPins.length, 2)
  for (const { id, request, expected } of pin.causalSealerPins) {
    assert.ok(isDbRowReadBracket(request.dbRowDiff), id)
    // The host's custody of the judged row is a live seal no JSON carries: the replay mints it again.
    const grantPremise = hostPlantedRowCustodyOf({
      table: 'records',
      pk: '4',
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
