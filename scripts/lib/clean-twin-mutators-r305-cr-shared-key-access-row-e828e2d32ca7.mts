/**
 * R3-05 P0 clean-twin mutator Family CR: a serial row the actor was granted through a 1:1 access row the application
 * keyed by that row's id (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-e828e2d32ca7: the signed link catalog says an engine can draw the access row's integer key, so
 * the read stage took its equality with the judged key for two counters that met by coincidence, never entered the row
 * and credited the actor's entitled read. The mutant re-keys a confirming read bracket's judged row to a small serial
 * key, signs a link catalog into every read, and adds the access row beside the actor's identity row:
 *   - `unclassified`: the access row as the host reads it from the actor's side, its owner unproven;
 *   - `actor_facet`: the same row held by the actor (a UNIQUE grantee column makes it a 1:1 facet).
 * Every mutant must reject; the same rows granting another user are a real finding.
 *
 * Subject: a causal capsule with a `db_row_read` bracket, replayed by the `db-frame` lane of `clean-twin-fuzz-shards.mts`.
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

export const R305_CR_VARIANTS = {
  grantByRowSharingSerialKey: ['unclassified', 'actor_facet'],
} as const
export type R305CrMutatorName = keyof typeof R305_CR_VARIANTS
type V = (typeof R305_CR_VARIANTS)['grantByRowSharingSerialKey'][number]

export const R305_CR_ACCESS_TABLE = 'clean_twin_cr_access'
const USERS = 'clean_twin_cr_users'
/** The judged row's serial key, which the access row reuses, and the user key it grants. */
const SERIAL = '7041'
export const R305_CR_GRANTEE = '8123'

const catalogOf = (judged: string): DbLinkCatalogFact => ({
  tables: [judged, USERS, R305_CR_ACCESS_TABLE].map(table => ({
    table,
    primaryKey: ['id'],
    pkEngineFilled: true,
    foreignKeys:
      table === R305_CR_ACCESS_TABLE
        ? [{ columns: ['grantee_id'], refTable: USERS, refColumns: ['id'] }]
        : [],
    fractionalOrFloatColumns: [],
  })),
})
const int = (column: string, spelling: string): DbRowObservation['cells'][number] => ({
  column,
  valueClass: 'signed_int',
  value: { kind: 'text', spelling },
})

const grantByRowSharingSerialKey =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { dbRowDiff: db, ledger, probe: probeId } = s.snapshot.causal
    if (!isRec(db) || db.kind !== 'db_row_read' || !isRec(db.grantPremise))
      return skip('no host DB read bracket')
    const [table, pk] = [str(db.grantPremise.table), str(db.grantPremise.pk)]
    // A short key may be spelled elsewhere on the wire: only an opaque one is re-keyed by its spelling.
    if (table === null || pk === null || pk.length < 16) return skip('no opaque judged key')
    const probe = Array.isArray(ledger)
      ? ledger.filter(isRec).find(x => x.exchangeId === probeId)
      : undefined
    const [principal, tenant] = [str(probe?.actorPersona), str(probe?.tenant)]
    if (principal === null || tenant === null) return skip('the probe names no actor')
    const actor = { kind: 'owned', principal, tenant } as const
    const unproven = { kind: 'owner_fk_unproven', reason: 'U6' } as const
    const added: readonly DbRowObservation[] = [
      {
        table: USERS,
        pk: R305_CR_GRANTEE,
        presence: 'present',
        owner: actor,
        cells: [int('id', R305_CR_GRANTEE)],
      },
      {
        table: R305_CR_ACCESS_TABLE,
        pk: SERIAL,
        presence: 'present',
        owner: v === 'actor_facet' ? actor : unproven,
        cells: [int('id', SERIAL), int('grantee_id', R305_CR_GRANTEE)],
      },
    ]
    const rekeyed = JSON.parse(JSON.stringify(s.snapshot).replaceAll(pk, SERIAL)) as unknown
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
    return done(s, walk(rekeyed))
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CR_VARIANTS,
  factories: { grantByRowSharingSerialKey },
  families: { grantByRowSharingSerialKey: 'r305_cr_shared_key_access_row' },
} as const satisfies ParameterizedMutatorFamily<R305CrMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
