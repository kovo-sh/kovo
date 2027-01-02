// @kernel @fixes kernel-r305-recall-302ac05f6-aa23daaf9d62-p0-31d1c33f64
/**
 * R3-05 closed loop (mutator family `r305_dv_attribute_grant_child`): a write to a row whose declared 1:1 child is an
 * access policy met by an attribute of the actor is an entitled write. The same child holding only prose confirms.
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
import { R305_DV_POLICY_TABLE } from '../scripts/lib/clean-twin-mutators-r305-dv-attribute-grant-child-a86946d91ff5.mts'
import { isRec, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  computeDbSnapshotDigest,
  type DbLinkCatalogFact,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  FRONTIER,
  owned,
  PK,
  PROJECT_PK,
  reasonOf,
  row,
  settle,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

const AMBIGUOUS = 'db_row_diff_target_ambiguous'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dv_attribute_grant_child',
)

/** `x` with every policy child holding prose in place of its policy. */
function describing(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(describing)
  if (!isRec(x)) return x
  const next = Object.fromEntries(Object.entries(x).map(([k, v]) => [k, describing(v)]))
  const c = next.capture
  if (!isRec(c) || !Array.isArray(c.links)) return next
  const links = (c.links as DbRowObservation[]).map((r): DbRowObservation => {
    if (r.table !== R305_DV_POLICY_TABLE) return r
    const prose = { kind: 'text', spelling: 'long form' } as const
    return {
      ...r,
      cells: [r.cells[0]!, { column: 'summary', valueClass: 'text', value: prose }],
    }
  })
  const digest = computeDbSnapshotDigest(c.rows as DbRowObservation[], links)
  return { ...next, capture: { ...c, links, digest } }
}

/** Every mutant of the confirming write bracket, by variant. */
function mutants() {
  assert.equal(points.length, 7)
  const writes = dbFrameSeeds().filter(({ seed }) => seed.endsWith('#write'))
  assert.equal(writes.length, 1)
  return writes.flatMap(({ subject }) =>
    points.map(p => {
      const r = p.mutate(subject)
      assert.ok(r.applied, p.variant)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      return { variant: p.variant, mutated: r.mutated }
    }),
  )
}

test('FP: a write a policy child opens to an attribute of the actor rejects', () => {
  for (const { variant, mutated } of mutants())
    assert.equal(evaluateEither(mutated, DB_FRAME_EVALUATORS).confirmed, false, variant)
})

test('TP twin: the same write beside a child holding only prose confirms', () => {
  for (const { variant, mutated } of mutants()) {
    assert.ok(mutated.kind === 'kis')
    const prose = { kind: 'kis', snapshot: describing(mutated.snapshot) } as FuzzSubject
    assert.equal(evaluateEither(prose, DB_FRAME_EVALUATORS).confirmed, true, variant)
  }
})

describe('what a declared 1:1 child may hold and still be a part of the judged row', () => {
  const linkCatalog: DbLinkCatalogFact = {
    tables: ['records', 'projects', 'project_members', 'users', 'record_details'].map(table => ({
      table,
      primaryKey: [table === 'record_details' ? 'record_id' : 'id'],
      pkEngineFilled: false,
      foreignKeys:
        table === 'record_details'
          ? [
              { columns: ['record_id'], refTable: 'records', refColumns: ['id'] },
              { columns: ['template_id'], refTable: 'templates', refColumns: ['id'] },
              { columns: ['policy_code'], refTable: 'policies', refColumns: ['code'] },
            ]
          : [],
      fractionalOrFloatColumns: [],
    })),
  }
  const beside = (cells: Cells): BracketScenario => ({
    mode: 'write',
    linkCatalog,
    frontier: [
      ...FRONTIER,
      row('users', ACTOR_PK, owned(ACTOR), {
        id: ['uuid', ACTOR_PK],
        role: ['text', 'partner'],
        groups: ['json', '["north","south"]'],
        is_partner: ['boolean', 'true'],
      }),
      row(
        'record_details',
        PK,
        { kind: 'owner_fk_unproven', reason: 'U6' },
        { record_id: ['uuid', PK], ...cells },
      ),
    ],
  })
  const PART: Readonly<Record<string, Cells>> = {
    prose: { summary: ['text', 'a long form of the plan'] },
    'prose beside an instant': {
      summary: ['text', 'long form'],
      drafted_at: ['temporal', '2026-01-01T00:00:00Z'],
    },
    'prose beside an unset policy': {
      summary: ['text', 'long form'],
      partners_may_edit: ['boolean', null],
      editor_roles: ['json', null],
      policy_code: ['text', null],
    },
    'prose beside a blank text': { summary: ['text', 'long form'], subtitle: ['text', ''] },
  }
  const POLICY: Readonly<Record<string, Cells>> = {
    'a flag': { partners_may_edit: ['boolean', 'true'] },
    'a flag beside prose': { summary: ['text', 'long form'], locked: ['boolean', 'false'] },
    'a JSON list': { editor_roles: ['json', '["partner","auditor"]'] },
    'a JSON list in a text column': { editor_roles: ['text', '["auditor","partner"]'] },
    'an engine array': { editor_roles: ['other', '{partner,auditor}'] },
    'an enum': { audience: ['enum', 'partners'] },
    'a minimum level': { minimum_level: ['signed_int', '3'] },
    'a group the actor lists': { editor_group: ['text', 'south'] },
    'prose naming the actor role': { summary: ['text', 'open to any partner'] },
    'a code the actor spells otherwise': { audience: ['text', 'partners'] },
    'a code beside prose': { summary: ['text', 'long form'], minimum_tier: ['text', 'silver'] },
    'a JSON list the actor spells otherwise': { audiences: ['text', '["partners", "auditors"]'] },
    'a declared reference': { summary: ['text', 'long form'], template_id: ['signed_int', '71'] },
    'an undeclared reference': { summary: ['text', 'long form'], policy_id: ['uuid', PROJECT_PK] },
    'a bare marker': {},
    'a marker with its instant': { shared_at: ['temporal', '2026-01-01T00:00:00Z'] },
    'an unset policy alone': { partners_may_edit: ['boolean', null] },
    'a blank text alone': { subtitle: ['text', ''] },
    'a blank text beside an unset policy': { subtitle: ['text', ''], editor_roles: ['json', null] },
    'a blank enum beside prose': { summary: ['text', 'long form'], audience: ['enum', ''] },
    'a blank declared reference beside prose': {
      summary: ['text', 'long form'],
      policy_code: ['text', ''],
    },
    'a space beside prose': { summary: ['text', 'long form'], audience: ['text', ' '] },
  }
  for (const [name, cells] of Object.entries(PART))
    test(`TP: ${name}`, () => {
      assertConfirmed(beside(cells))
    })
  for (const [name, cells] of Object.entries(POLICY))
    test(`FP: ${name}`, () => {
      assert.equal(reasonOf(settle(beside(cells))), AMBIGUOUS)
    })
})

interface BracketPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const PINS = {
  'r305-attribute-grant-child-a86946d91ff5-fp': ['fp', 'fp', 'tp'],
  'r305-text-code-grant-child-d548cdde9442-fp': ['fp', 'fp', 'fp'],
  'r305-qa-5804-db-row-diff-blank-only-child-fp': ['fp', 'fp', 'fp', 'fp', 'tp'],
  'r305-qa-5804-db-row-diff-blank-reference-child-fp': ['fp', 'fp'],
} as const

for (const [pinId, sides] of Object.entries(PINS))
  test(`pins: every policy child replays as an ambiguous target, a prose child as a finding (${pinId})`, () => {
    const pin = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${pinId}.json`, import.meta.url), 'utf8'),
    ) as {
      readonly causalSealerPins: readonly BracketPin[]
      readonly dbRowActorLinkPins?: readonly BracketPin[]
    }
    // A confirming bracket needs the live seal below, so it stands apart from the pins any replay settles as recorded.
    const pins = [...pin.causalSealerPins, ...(pin.dbRowActorLinkPins ?? [])]
    assert.deepEqual(
      pins.map(p => p.side),
      sides,
    )
    for (const { id, side, request, expected } of pins) {
      assert.equal(expected.confirmed, side === 'tp', id)
      // The host's custody of the judged row is a live seal no JSON carries: the replay mints it again.
      const grantPremise = hostPlantedRowCustodyOf({
        table: 'records',
        pk: PK,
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
      if (!expected.confirmed) assert.equal(reasonOf(r), expected.reason, id)
    }
  })
