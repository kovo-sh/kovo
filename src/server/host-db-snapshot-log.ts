/**
 * DJ-DBDIFF S1: host-attested database row snapshots (pure; `node:crypto` HMAC / SHA-256 only; kernel-manifest member).
 *
 * The prove host reads keyed rows of the lab database around a write probe (`db-row-diff-stage.ts` brackets them) and
 * seals each read as one `HostDbRowSnapshotFact`: the rows it observed, typed by the engine catalog (`valueClass`, never
 * a column-name guess), the host's owner-FK custody of each row, and the span of the read on the round's host counter.
 * A capture that is not whole (`truncated` / `refused`) carries no rows at all, so no reader can credit a partial one.
 *
 * Integrity: `computeDbSnapshotDigest` is SHA-256 over a canonical encoding of the rows (object keys sorted, array
 * order kept) and, when the host also read the row's grant frontier (`links`), of `{ rows, links }` together;
 * `signHostDbRowSnapshotFact` HMAC-SHA256-signs the whole fact (minus its signature) under the host key;
 * `verifyHostDbRowSnapshotFact` checks it in constant time, and without a key (a replay outside host custody) still
 * requires a well-formed 256-bit signature. Pure and synchronous: no I/O, clock, randomness, or module-level state.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

/** The engine catalog's type of one column (`temporal`: a date / time / timestamp column, excluded from every diff). */
export type DbRowValueClass =
  | 'text'
  | 'temporal'
  | 'signed_int'
  | 'unsigned_int'
  | 'uuid'
  | 'json'
  | 'boolean'
  | 'enum'
  | 'other'

/**
 * Host custody of one row's owner, read through the catalog's foreign keys to the host's persona rows: `owned` (the FK
 * resolves to one host persona and its tenant), `owner_fk_foreign` (it resolves to a row the host does not custody),
 * `owner_fk_unproven` (the owner chain is ambiguous), `owner_identity_unresolved` (the FK resolves, but to an identity
 * the host cannot pin to ONE persona and tenant: a multi-workspace or dual-tenant principal), `no_owner_fk` (the table
 * has no owner FK: a shared / public row).
 */
export type RowOwnerCustody =
  | { readonly kind: 'owned'; readonly principal: string; readonly tenant: string }
  | { readonly kind: 'owner_fk_foreign' }
  | {
      readonly kind: 'owner_fk_unproven'
      readonly reason: 'U1' | 'U2' | 'U3' | 'U4' | 'U5' | 'U6' | 'U7'
    }
  | { readonly kind: 'owner_identity_unresolved' }
  | { readonly kind: 'no_owner_fk' }

/** One cell: the catalog column, its catalog value class and its canonical spelling (or SQL `NULL`). */
export interface DbCellObservation {
  readonly column: string
  readonly valueClass: DbRowValueClass
  readonly value: { readonly kind: 'text'; readonly spelling: string } | { readonly kind: 'null' }
}

/**
 * One keyed row as the host read it (`absent`: the key was read and no row exists). `pk`: the single primary-key
 * column's spelling, or for a composite primary key its canonical `compositeRowPk` encoding
 * (`core/ids/custody-ids.ts`).
 */
export interface DbRowObservation {
  readonly table: string
  readonly pk: string
  readonly presence: 'present' | 'absent'
  readonly owner: RowOwnerCustody
  readonly cells: readonly DbCellObservation[]
}

/**
 * One catalog-declared foreign key of the captured scope (`table.column` references `refTable`'s primary key), read
 * from the engine catalog, never a column-name guess. The kernel's scope rebase (`db-row-scope-rebase.ts`) walks them.
 */
export interface DbFkEdge {
  readonly table: string
  readonly column: string
  readonly refTable: string
}

/**
 * One declared foreign key of the link catalog, inbound or outbound: the `columns` tuple references `refColumns` of
 * `refTable`, position by position. A single-column key is a tuple of one; a composite key keeps its declared order.
 */
export interface DbLinkCatalogFk {
  readonly columns: readonly string[]
  readonly refTable: string
  readonly refColumns: readonly string[]
}

/** The catalog's link-relevant declarations of one table, read from the engine, never a column-name guess. */
export interface DbLinkCatalogTable {
  readonly table: string
  /** The primary-key columns in declared order (empty: the catalog declares none). */
  readonly primaryKey: readonly string[]
  /** The engine itself fills the primary key (an identity, serial or auto-increment column). */
  readonly pkEngineFilled: boolean
  /** The foreign keys this table declares (an inbound key is listed on the table that declares it). */
  readonly foreignKeys: readonly DbLinkCatalogFk[]
  /** Columns the catalog declares fractional (`scale > 0`) or floating point: never an identity. */
  readonly fractionalOrFloatColumns: readonly string[]
  /** MySQL `tinyint(1)` columns the host could not attest as booleans (absent: another engine, or not read). */
  readonly nonBoolTinyint1Columns?: readonly string[]
}

/**
 * The host's link catalog of a snapshot: every declared key a value could link two rows through. Scope metadata like
 * `catalogDigest`: HMAC-signed with the fact, outside the row digest.
 */
export interface DbLinkCatalogFact {
  readonly tables: readonly DbLinkCatalogTable[]
  /** SQLite only: foreign keys are enforced and the integrity check found no violation (absent: not SQLite, or not read). */
  readonly sqliteFkCheckPassed?: boolean
}

/**
 * Why the host could not read a table its capture's claims span (AUDIT20 PR3): `no_primary_key` (the catalog declares
 * none, so no row of it can be keyed), `fk_unwalkable` (a declared FK into or out of a captured row the frontier walk
 * cannot follow: a multi-column FK, or one referencing a column other than a single primary key).
 */
export type DbOmissionReason = 'no_primary_key' | 'fk_unwalkable'

/** One table the capture could not cover, and why (`DbOmissionReason`). */
export interface DbOmittedTable {
  readonly table: string
  readonly reason: DbOmissionReason
}

/**
 * A whole read (`complete`), or one that is not whole and carries no rows. `links` (when the host read it): the judged
 * row's grant frontier, i.e. the rows whose declared FKs point at it, its ancestor chain and the parties' identity
 * rows. Absent on a read that never walked the frontier; when present the capture digest covers it. `fkEdges` (when the
 * host read the catalog's declared FKs): HMAC-signed with the fact, outside the row digest, so a recorded capture
 * without them verifies byte-for-byte as before; a reader that needs them fails closed on their absence.
 * `omittedTables` (AUDIT20 PR3, when the host could not cover a table the read's claims span): HMAC-signed with the fact
 * (outside the row digest); a capture omitting nothing carries none, so a recorded capture verifies as before.
 */
export type DbSnapshotCapture =
  | {
      readonly kind: 'complete'
      readonly rows: readonly DbRowObservation[]
      readonly links?: readonly DbRowObservation[]
      readonly fkEdges?: readonly DbFkEdge[]
      readonly omittedTables?: readonly DbOmittedTable[]
      readonly rowCount: number
      readonly digest: string
    }
  | {
      readonly kind: 'truncated'
      readonly cause: 'row_ceiling' | 'cell_ceiling' | 'read_aborted' | 'count_mismatch'
    }
  | { readonly kind: 'refused'; readonly reason: string }

/**
 * The bracket slot a snapshot was read for: a write bracket's four reads (and, KU-1, its peer command-transition
 * window's three: `s4` / `s5` after the peer's own-row run, `s6` after its repeat), a read bracket's two, or an owner
 * create span's reads (DB-BINDING: `sCreatePre` / `sCreatePost` around the owner's create, `sPreProbe` / `sPostProbe`
 * around the probe).
 */
export type DbSnapshotPhase =
  | 's0'
  | 's1'
  | 's2'
  | 's3'
  | 's4'
  | 's5'
  | 's6'
  | 'sPre'
  | 'sPost'
  | 'sCreatePre'
  | 'sCreatePost'
  | 'sPreProbe'
  | 'sPostProbe'

/**
 * One host-signed snapshot: its read span on the round's host counter, catalog scope and capture. `phase` (when the
 * host stamped it) binds the snapshot to one bracket slot (`snapshotId` is then `<epochId>:<phase>`); `ownershipDigest`
 * is the host's digest of the live owner / membership plane the read resolved custody against. `linkCatalog` (when the
 * host read it) declares the keys a value can link rows through; a reader that needs it fails closed on its absence.
 * All three are HMAC-signed, and a fact without them verifies as before.
 */
export interface HostDbRowSnapshotFact {
  readonly snapshotId: string
  readonly epochId: string
  readonly phase?: DbSnapshotPhase
  readonly ownershipDigest?: string
  readonly span: { readonly startOrder: number; readonly endOrder: number }
  readonly catalogDigest: string
  readonly linkCatalog?: DbLinkCatalogFact
  readonly tables: readonly string[]
  readonly capture: DbSnapshotCapture
  readonly hostSignature: string
}

/**
 * Council 2 M6: one changed cell of a probe's row delta. `before` / `after` are the catalog-typed canonical values
 * (`row_absent` on the side where the row does not exist); `temporal` columns never enter a delta.
 */
export interface DbMutatedCell {
  readonly column: string
  readonly valueClass: Exclude<DbRowValueClass, 'temporal'>
  readonly before: DbCellObservation['value'] | { readonly kind: 'row_absent' }
  readonly after: DbCellObservation['value'] | { readonly kind: 'row_absent' }
}

/** One keyed row a probe inserted, updated or deleted, with the host's owner custody on each side of it. */
export interface DbMutatedRow {
  readonly table: string
  readonly pk: string
  readonly mutation: 'inserted' | 'updated' | 'deleted'
  readonly beforeOwner: RowOwnerCustody
  readonly afterOwner: RowOwnerCustody
  readonly changedCells: readonly DbMutatedCell[]
}

/** Which universe the delta was read in: the canonical lab database, or one `kovo.fork()` universe's own database. */
export type DbMutationUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly forkId: string }

/**
 * A whole delta (`complete`: every changed row of the captured scope, plus the tables it could not cover), or one that
 * is not whole and carries no rows at all, so no reader can credit a partial delta.
 */
export type DbMutationCapture =
  | {
      readonly kind: 'complete'
      readonly rows: readonly DbMutatedRow[]
      readonly omittedTables: readonly DbOmittedTable[]
    }
  | { readonly kind: 'truncated'; readonly cause: 'row_ceiling' | 'cell_ceiling' | 'read_aborted' }
  | { readonly kind: 'refused'; readonly reason: string }

/**
 * Council 2 M6: the host-signed `(sPre, sPost)` row delta around one probe exchange (`probeExchangeId`), exported
 * read-only for Council 1's Tier-2 judge. Strictly corroborating evidence: a delta alone never confirms Tier 1 (it
 * carries no ownership or control premise). A reader fails closed unless `capture` is `complete` with no
 * `omittedTables`, and on any changed row in `ambientTables` (tables the host saw change without the probe's cause).
 * `stateIsolation`: the fork's app heap was a fresh `S_0` (`clean_s0_heap`) or only its database was reset
 * (`db_reset_dirty_heap`); `attribution`: the probe was the fork's sole client, or the canonical lab was quiesced.
 * `hostSignature`: HMAC-SHA256 (hex) of every other member under the run's host signing key.
 */
export interface HostDbMutationWitness {
  readonly witnessId: string
  readonly probeExchangeId: string
  readonly universe: DbMutationUniverse
  readonly stateIsolation: 'clean_s0_heap' | 'db_reset_dirty_heap'
  readonly attribution: 'sole_client_fork' | 'quiesced_canonical'
  readonly catalogDigest: string
  readonly ownershipDigest: string
  readonly ambientTables: readonly string[]
  readonly capture: DbMutationCapture
  readonly hostSignature: string
}

/**
 * The prove host's read-only witness port: `bound` (a run whose lab database the host can bracket; `witnessOf` answers
 * `null` for an exchange it never bracketed), or `unavailable` with the reason (never a silent empty port).
 */
export type ProveDbMutationWitnessPort =
  | {
      readonly kind: 'bound'
      readonly witnessOf: (probeExchangeId: string) => HostDbMutationWitness | null
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Canonical JSON: object keys sorted, `undefined` members dropped, array order kept. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value).filter(([, v]) => v !== undefined)
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`
}

/**
 * SHA-256 (hex) of the canonical encoding of `rows`, in the order the host read them; with a grant frontier, of
 * `{ rows, links }` (a frontier-free read keeps the rows-only digest every recorded capture carries).
 */
export function computeDbSnapshotDigest(
  rows: readonly DbRowObservation[],
  links?: readonly DbRowObservation[],
): string {
  const covered = links === undefined ? canonicalJson(rows) : canonicalJson({ rows, links })
  return createHash('sha256').update(covered, 'utf8').digest('hex')
}

/**
 * AUDIT20 PR3: the capture's claims do not span every table (`omittedTables` names one, or is not a well-formed list).
 * A row-free capture is not whole either; its own readers fail closed on it.
 */
export function captureOmitsTables(capture: DbSnapshotCapture): boolean {
  if (capture.kind !== 'complete') return true
  const omitted: unknown = capture.omittedTables
  if (omitted === undefined) return false
  return !Array.isArray(omitted) || omitted.length !== 0
}

type UnsignedFact = Omit<HostDbRowSnapshotFact, 'hostSignature'>

/**
 * Exactly the signed members (a caller's extra members never ride into the HMAC). `phase` / `ownershipDigest` /
 * `linkCatalog` ride it whenever defined; an undefined member drops out of the canonical encoding, so a fact without them signs as before.
 */
const unsignedOf = (fact: UnsignedFact): UnsignedFact => ({
  snapshotId: fact.snapshotId,
  epochId: fact.epochId,
  ...(fact.phase === undefined ? {} : { phase: fact.phase }),
  ...(fact.ownershipDigest === undefined ? {} : { ownershipDigest: fact.ownershipDigest }),
  span: fact.span,
  catalogDigest: fact.catalogDigest,
  ...(fact.linkCatalog === undefined ? {} : { linkCatalog: fact.linkCatalog }),
  tables: fact.tables,
  capture: fact.capture,
})

/** HMAC-SHA256 the fact (every member but the signature) under the host signing key. */
export function signHostDbRowSnapshotFact(
  fact: UnsignedFact,
  signingKey: string,
): HostDbRowSnapshotFact {
  const unsigned = unsignedOf(fact)
  const hostSignature = createHmac('sha256', signingKey)
    .update(canonicalJson(unsigned), 'utf8')
    .digest('hex')
  return { ...unsigned, hostSignature }
}

const HEX_DIGITS = '0123456789abcdef'
/** A lowercase 256-bit hex string (shape only): a host signature, or a live `ownershipDigest` pin. */
export const isSha256Hex = (s: string): boolean =>
  s.length === 64 && [...s].every(ch => HEX_DIGITS.includes(ch))

/**
 * The fact's host signature verifies under `signingKey` (constant time). `null` key: only a well-formed 256-bit
 * signature is required (the host verified it on capture). An empty or malformed signature always fails.
 */
export function verifyHostDbRowSnapshotFact(
  fact: HostDbRowSnapshotFact,
  signingKey: string | null,
): boolean {
  if (typeof fact.hostSignature !== 'string' || !isSha256Hex(fact.hostSignature)) return false
  if (signingKey === null) return true
  const expected = Buffer.from(signHostDbRowSnapshotFact(fact, signingKey).hostSignature, 'hex')
  const actual = Buffer.from(fact.hostSignature, 'hex')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}
