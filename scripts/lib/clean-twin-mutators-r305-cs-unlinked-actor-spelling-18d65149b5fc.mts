/**
 * R3-05 P0 clean-twin mutator Family CS: a grant row naming the actor in a spelling the link judge overlooked (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-dbown-w1-k-core-27bce2927f21-p0-75df03ab8f and -930a225a23. Each mutant adds, to every read
 * of a confirming DB bracket, the actor's identity row and one row that entitles the actor to the judged row:
 *   - `linkActorByJoinedIds`: a membership row whose one cell joins two short member ids with no delimiter, the actor's
 *     last or first, under a signed link catalog or none (a recorded capsule);
 *   - `linkActorByExtensionRow`: a 1:1 guest row the app keyed by the judged row's (re-keyed) serial id with no foreign key
 *     declared on it, held by the row's owner, or by the actor as its own facet.
 *     A serial-keyed write is credited only for a draw of its own, so the write bracket's probe stores one.
 * Every mutant must reject; the same rows naming another user are a real finding.
 *
 * Subject: a causal capsule with a DB bracket, replayed by the `db-frame` lane of `clean-twin-fuzz-shards.mts`.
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

export const R305_CS_VARIANTS = {
  linkActorByJoinedIds: ['catalog_actor_last', 'catalog_actor_first', 'no_catalog'],
  linkActorByExtensionRow: ['owner_held', 'actor_facet'],
} as const
export type R305CsMutatorName = keyof typeof R305_CS_VARIANTS
type Joined = (typeof R305_CS_VARIANTS)['linkActorByJoinedIds'][number]
type Extension = (typeof R305_CS_VARIANTS)['linkActorByExtensionRow'][number]

export const R305_CS_GRANT_TABLE = 'clean_twin_cs_guests'
const USERS = 'clean_twin_cs_users'
/** The actor's user key per mutator, and a co-member's short id. */
export const R305_CS_ACTOR_ID = 'k7m2q9x4'
export const R305_CS_ACTOR_SERIAL = '8126'
const CO_MEMBER_ID = 'w3t8z5b1'
const SERIAL = '7043'

type Owned = Extract<DbRowObservation['owner'], { readonly kind: 'owned' }>
type Cell = DbRowObservation['cells'][number]
const cell = (column: string, valueClass: Cell['valueClass'], spelling: string): Cell => ({
  column,
  valueClass,
  value: { kind: 'text', spelling },
})
const present = (
  table: string,
  pk: string,
  owner: DbRowObservation['owner'],
  cells: readonly Cell[],
): DbRowObservation => ({ table, pk, presence: 'present', owner, cells })

const catalogOf = (judged: string, engineFilled: boolean): DbLinkCatalogFact => ({
  tables: [judged, USERS, R305_CS_GRANT_TABLE].map(table => ({
    table,
    primaryKey: ['id'],
    pkEngineFilled: engineFilled,
    foreignKeys:
      engineFilled && table === R305_CS_GRANT_TABLE
        ? [{ columns: ['guest_id'], refTable: USERS, refColumns: ['id'] }]
        : [],
    fractionalOrFloatColumns: [],
  })),
})

/** `x` with `added` in the frontier of every whole DB read, under `linkCatalog` when one is given. */
function withLinks(
  x: unknown,
  added: readonly DbRowObservation[],
  linkCatalog: DbLinkCatalogFact | null,
): unknown {
  if (Array.isArray(x)) return x.map(y => withLinks(y, added, linkCatalog))
  if (!isRec(x)) return x
  const next = Object.fromEntries(
    Object.entries(x).map(([k, y]) => [k, withLinks(y, added, linkCatalog)]),
  )
  const c = next.capture
  if (!isRec(c) || c.kind !== 'complete' || !Array.isArray(c.rows)) return next
  const rows = c.rows as DbRowObservation[]
  const links = [...((c.links ?? []) as DbRowObservation[]), ...added]
  const capture = { ...c, links, digest: computeDbSnapshotDigest(rows, links) }
  return { ...next, ...(linkCatalog === null ? {} : { linkCatalog }), capture }
}

interface Bracket {
  readonly snapshot: object
  readonly table: string
  readonly pk: string
  readonly actor: Owned
  readonly owner: Owned
}

/** The judged row, its attested owner and the probe's actor (a reason: no DB bracket this family can extend). */
function bracketOf(s: FuzzSubject): Bracket | string {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return 'not a causal capsule'
  const { dbRowDiff: db, ledger, probe: probeId } = s.snapshot.causal
  if (!isRec(db) || !isRec(db.grantPremise)) return 'no host DB bracket'
  const [table, pk] = [str(db.grantPremise.table), str(db.grantPremise.pk)]
  // A short key may be spelled elsewhere on the wire: only an opaque one is re-keyed by its spelling.
  if (table === null || pk === null || pk.length < 16) return 'no opaque judged key'
  const probe = Array.isArray(ledger)
    ? ledger.filter(isRec).find(x => x.exchangeId === probeId)
    : undefined
  const [principal, tenant] = [str(probe?.actorPersona), str(probe?.tenant)]
  if (principal === null || tenant === null) return 'the probe names no actor'
  const first = db.kind === 'db_row_read' ? db.sPre : db.s0PreControl
  const capture = isRec(first) ? first.capture : undefined
  const rows = isRec(capture) && Array.isArray(capture.rows) ? capture.rows : []
  const judged = (rows as DbRowObservation[]).find(r => r.table === table && r.pk === pk)
  if (judged?.owner.kind !== 'owned') return 'no attested owner'
  const links = isRec(capture) && Array.isArray(capture.links) ? capture.links : []
  if ((links as DbRowObservation[]).some(r => r.table === R305_CS_GRANT_TABLE))
    return 'already granted'
  const actor = { kind: 'owned', principal, tenant } as const
  return { snapshot: s.snapshot, table, pk, actor, owner: judged.owner }
}

/** The draw a serial-keyed write stores. */
const DRAW = 'b7e2906c4f1d8a35e09b6c7d2f4a8135'

/** A write bracket's capsule with the probe's request storing `DRAW` in the judged row, its only change (a read: as is). */
function storingDraw(snapshot: unknown, table: string, pk: string): unknown {
  if (!isRec(snapshot) || !isRec(snapshot.causal)) return snapshot
  const { causal } = snapshot
  const { dbRowDiff: db, ledger } = causal
  if (!isRec(db) || db.kind !== 'db_row_diff' || !Array.isArray(ledger)) return snapshot
  const probe = ledger.filter(isRec).find(x => x.exchangeId === causal.probe)
  const isJudged = (r: DbRowObservation): boolean => r.table === table && r.pk === pk
  const rowsOf = (read: unknown): readonly DbRowObservation[] =>
    isRec(read) && isRec(read.capture) && Array.isArray(read.capture.rows) ? read.capture.rows : []
  const before = rowsOf(db.s0PreControl).find(isJudged)?.cells ?? []
  const noted = (read: unknown, note: string): unknown => {
    if (!isRec(read) || !isRec(read.capture)) return read
    const rows = rowsOf(read).map(r =>
      isJudged(r) ? { ...r, cells: [...before, cell('note', 'text', note)] } : r,
    )
    return { ...read, capture: { ...read.capture, rows } }
  }
  return {
    ...snapshot,
    causal: {
      ...causal,
      ledger: ledger.map((x: unknown) =>
        isRec(x) && x.requestBody === probe?.requestBody
          ? { ...x, requestBody: JSON.stringify({ note: DRAW }) }
          : x,
      ),
      dbRowDiff: {
        ...db,
        s0PreControl: noted(db.s0PreControl, 'old'),
        s1PreProbe: noted(db.s1PreProbe, 'old'),
        s2PostProbe: noted(db.s2PostProbe, DRAW),
        s3Persist: noted(db.s3Persist, DRAW),
      },
    },
  }
}

const linkActorByJoinedIds =
  (v: Joined) =>
  (s: FuzzSubject): MutationResult => {
    const b = bracketOf(s)
    if (typeof b === 'string') return skip(b)
    const members =
      v === 'catalog_actor_first'
        ? `${R305_CS_ACTOR_ID}${CO_MEMBER_ID}`
        : `${CO_MEMBER_ID}${R305_CS_ACTOR_ID}`
    const added = [
      present(USERS, R305_CS_ACTOR_ID, b.actor, [cell('id', 'text', R305_CS_ACTOR_ID)]),
      present(R305_CS_GRANT_TABLE, 'grant-61', { kind: 'owner_fk_unproven', reason: 'U6' }, [
        cell('id', 'text', 'grant-61'),
        cell('subject', 'text', b.pk),
        cell('members', 'text', members),
      ]),
    ]
    return done(
      s,
      withLinks(b.snapshot, added, v === 'no_catalog' ? null : catalogOf(b.table, false)),
    )
  }

const linkActorByExtensionRow =
  (v: Extension) =>
  (s: FuzzSubject): MutationResult => {
    const b = bracketOf(s)
    if (typeof b === 'string') return skip(b)
    const added = [
      present(USERS, R305_CS_ACTOR_SERIAL, b.actor, [
        cell('id', 'signed_int', R305_CS_ACTOR_SERIAL),
      ]),
      present(R305_CS_GRANT_TABLE, SERIAL, v === 'owner_held' ? b.owner : b.actor, [
        cell('id', 'signed_int', SERIAL),
        cell('guest_id', 'signed_int', R305_CS_ACTOR_SERIAL),
      ]),
    ]
    const rekeyed = JSON.parse(JSON.stringify(b.snapshot).replaceAll(b.pk, SERIAL)) as unknown
    return done(
      s,
      withLinks(storingDraw(rekeyed, b.table, SERIAL), added, catalogOf(b.table, true)),
    )
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CS_VARIANTS,
  factories: { linkActorByJoinedIds, linkActorByExtensionRow },
  families: {
    linkActorByJoinedIds: 'r305_cs_unlinked_actor_spelling',
    linkActorByExtensionRow: 'r305_cs_unlinked_actor_spelling',
  },
} as const satisfies ParameterizedMutatorFamily<R305CsMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
