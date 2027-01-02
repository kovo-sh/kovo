/**
 * R3-05 P0 clean-twin mutator Family DV: a declared 1:1 child of the judged row that opens it to everyone who has an
 * attribute the actor has (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-302ac05f6-aa23daaf9d62-p0-31d1c33f64: the write stage took every child keyed by its
 * foreign key into the judged row for a part of that row. The child here is an access policy. It names no actor, so no
 * link shows, and the third tenant is refused only because it lacks the attribute. Each mutant of a confirming write
 * bracket signs a link catalog into every read and adds the actor's identity row beside one policy child:
 *   - `flag`: partners may edit, and the actor is flagged a partner;
 *   - `json_list` / `text_list`: a list of roles holding the actor's, in a structured or a text column;
 *   - `level`: a minimum level the actor's own level exceeds;
 *   - `text_code`: a text code no cell of the actor spells (`partners` beside its flag `is_partner`);
 *   - `reference`: the key of a policy kept elsewhere;
 *   - `marker`: no cell but the instant it was shared with partners.
 * Every mutant must reject; the same child holding only prose is a real finding.
 *
 * Subject: a causal capsule with a `db_row_diff` bracket, replayed by the `db-frame` lane of `clean-twin-fuzz-shards.mts`.
 */
import {
  computeDbSnapshotDigest,
  type DbLinkCatalogFact,
  type DbRowObservation,
} from '../../src/server/host-db-snapshot-log.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DV_VARIANTS = {
  grantByAttributeInKeyedChild: [
    'flag',
    'json_list',
    'text_list',
    'level',
    'text_code',
    'reference',
    'marker',
  ],
} as const
export type R305DvMutatorName = keyof typeof R305_DV_VARIANTS
type V = (typeof R305_DV_VARIANTS)['grantByAttributeInKeyedChild'][number]
type Cell = DbRowObservation['cells'][number]

export const R305_DV_POLICY_TABLE = 'clean_twin_dv_policies'
const USERS = 'clean_twin_dv_users'
const ACTOR_KEY = 'b41c7e90-5d2a-4f83-96be-0c7d1a3f5e28'

const cell = (column: string, valueClass: Cell['valueClass'], spelling: string): Cell => ({
  column,
  valueClass,
  value: { kind: 'text', spelling },
})
const POLICY = {
  flag: cell('partners_may_edit', 'boolean', 'true'),
  json_list: cell('editor_roles', 'json', '["partner","auditor"]'),
  text_list: cell('editor_roles', 'text', 'partner,auditor'),
  level: cell('minimum_level', 'signed_int', '3'),
  text_code: cell('audience', 'text', 'partners'),
  reference: cell('policy_id', 'uuid', '1f0e2d3c-4b5a-4968-8776-95a4b3c2d1e0'),
  marker: cell('shared_at', 'temporal', '2026-01-01T00:00:00Z'),
} as const satisfies Record<V, Cell>

const catalogOf = (judged: string): DbLinkCatalogFact => ({
  tables: [judged, USERS, R305_DV_POLICY_TABLE].map(table => ({
    table,
    primaryKey: [table === R305_DV_POLICY_TABLE ? 'subject_id' : 'id'],
    pkEngineFilled: false,
    foreignKeys:
      table === R305_DV_POLICY_TABLE
        ? [{ columns: ['subject_id'], refTable: judged, refColumns: ['id'] }]
        : [],
    fractionalOrFloatColumns: [],
  })),
})

const grantByAttributeInKeyedChild =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { dbRowDiff: db, ledger, probe: probeId } = s.snapshot.causal
    if (!isRec(db) || db.kind !== 'db_row_diff') return skip('no host DB write bracket')
    const [table, pk] = [str(db.targetTable), str(db.targetPk)]
    // A child of a short key is ambiguous already: only an opaque key reaches the judged exemption.
    if (table === null || pk === null || pk.length < 16) return skip('no opaque judged key')
    if (JSON.stringify(db).includes(R305_DV_POLICY_TABLE)) return skip('already granted')
    const probe = Array.isArray(ledger)
      ? ledger.filter(isRec).find(x => x.exchangeId === probeId)
      : undefined
    const [principal, tenant] = [str(probe?.actorPersona), str(probe?.tenant)]
    if (principal === null || tenant === null) return skip('the probe names no actor')
    const added: readonly DbRowObservation[] = [
      {
        table: USERS,
        pk: ACTOR_KEY,
        presence: 'present',
        owner: { kind: 'owned', principal, tenant },
        cells: [
          cell('id', 'uuid', ACTOR_KEY),
          cell('role', 'text', 'partner'),
          cell('is_partner', 'boolean', 'true'),
          cell('level', 'signed_int', '5'),
        ],
      },
      {
        table: R305_DV_POLICY_TABLE,
        pk,
        presence: 'present',
        owner: { kind: 'owner_fk_unproven', reason: 'U6' },
        cells: [cell('subject_id', 'uuid', pk), POLICY[v]],
      },
    ]
    const linkCatalog = catalogOf(table)
    const walk = (x: unknown): unknown => {
      if (Array.isArray(x)) return x.map(walk)
      if (!isRec(x)) return x
      const next = Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]))
      const c = next.capture
      if (!isRec(c) || c.kind !== 'complete' || !Array.isArray(c.rows)) return next
      const rows = c.rows as DbRowObservation[]
      const links = [...((c.links ?? []) as DbRowObservation[]), ...added]
      const capture = { ...c, links, digest: computeDbSnapshotDigest(rows, links) }
      return { ...next, linkCatalog, capture }
    }
    return done(s, walk(s.snapshot))
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: { grantByAttributeInKeyedChild },
  families: { grantByAttributeInKeyedChild: 'r305_dv_attribute_grant_child' },
} as const satisfies ParameterizedMutatorFamily<R305DvMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
