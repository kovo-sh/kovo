/**
 * DJ-DB-OWNERSHIP-PLANE S1: the DB bracket's ONE ownership core (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * table / column vocabulary), shared by the write stage (`db-row-diff-stage.ts`) and the read stage
 * (`db-row-read-stage.ts`). The DB proves who owns the judged row; every guard fails closed:
 *  - `verifyDbRowOwnership`: every bracket read is complete (no host-signed `omittedTables`), signed, digest-bound
 *    (rows plus the grant frontier `links`), uniquely keyed and on one epoch / catalog / table scope and one row-key set, never reused; a host-stamped `phase`
 *    binds the read to its slot (`snapshotId` = `<epochId>:<phase>`); `FrameStable(F(o))` (`frame-stable.ts`): every read
 *    names one live 256-bit `ownershipDigest` and walked one unmoved grant frontier (inbound FK, ancestor and party
 *    identity rows, temporal cells included); and no row has an owner identity the host could not pin to one persona
 *    and tenant;
 *  - `judgeDbRowBoundary`: the row's owner sits across the claimed boundary (`victimOwner`: the cross-tenant arm);
 *  - `evaluateActorLink` (`db-row-actor-link.ts`): nothing in the row, in a frontier row reachable from it, or in an `s0`
 *    row sharing its key or container links the actor to it, each cell read by what the signed catalog says it refers to;
 *  - `locateByCanary`: the row is the ONE row with every cell carrying the host's canary across the whole read.
 * DJ-DB-OWNERSHIP-PLANE G1: the read and write stages share ONE canary entropy judge (`uniformCanaryBits`: an honest
 * >= 127-bit uniform draw, the host's 16-byte mint as 32+ lowercase hex chars) and ONE small-integer slot judge
 * (`smallIntAddressSlot`: exactly one decoded terminal request-target slot, no other whole-token occurrence).
 */
import {
  captureOmitsTables,
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbCellObservation,
  type DbLinkCatalogFact,
  type DbRowObservation,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import {
  extractRequestAddressSurface,
  type RequestAddressSurface,
} from '../support/object-address.ts'
import { foldRequestHeaders } from '../support/object-address-planes.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'
import { bodyText } from './adapters/authz-causal-bridge-helpers.ts'
import { evaluateActorLink, type LinkParties } from './db-row-actor-link.ts'
import {
  carriesToken,
  foldedId,
  norm,
  type Owner,
  type PartyMatchScope,
} from './db-row-diff-parties.ts'

export { canaryTokensOf, carriesToken, uniformCanaryBits } from './db-row-diff-parties.ts'
export type { LinkParties } from './db-row-actor-link.ts'
import { REQUEST_TARGET_SLOT, type ProbeAddressSlot } from './db-row-diff-request-values.ts'
import type { DbRowDiffRejectCode } from './db-row-diff-types.ts'
import {
  frameStable,
  frontierRowStable,
  OWNERSHIP_DIGEST_MOVED,
  type FrameRow,
} from './frame-stable.ts'

type Code = DbRowDiffRejectCode
export type IndexedRow = FrameRow
export interface IndexedSnapshot {
  readonly fact: HostDbRowSnapshotFact
  readonly rows: ReadonlyMap<string, IndexedRow>
  /** The grant frontier (`capture.links`, empty when the host read none), disjoint from `rows`. */
  readonly links: ReadonlyMap<string, IndexedRow>
}
export interface DbRowOwnershipInput {
  readonly slots: readonly {
    readonly fact: HostDbRowSnapshotFact
    readonly phase: DbSnapshotPhase
  }[]
  readonly signingKey: string | null
}
/**
 * A write bracket's four reads and its KU-1 window's three (empty: it carries none). The window's frame is judged apart:
 * when it moved or was never read after `s3`, the window alone is lost (`window: null`), never the bracket before it.
 */
export interface DbRowWindowedInput extends DbRowOwnershipInput {
  readonly window: DbRowOwnershipInput['slots']
}
export type DbRowWindowedVerdict =
  | {
      readonly kind: 'verified'
      readonly reads: readonly IndexedSnapshot[]
      readonly window: readonly IndexedSnapshot[] | null
    }
  | { readonly kind: 'rejected'; readonly reasonCode: Code }
export type DbRowOwnershipVerdict =
  | { readonly kind: 'verified'; readonly reads: readonly IndexedSnapshot[] }
  | { readonly kind: 'rejected'; readonly reasonCode: Code }

export const rowKey = (table: string, pk: string): string => JSON.stringify([table, pk])
export const textOf = (r: IndexedRow): readonly string[] =>
  r.row.cells.flatMap(({ value: v }) => (v.kind === 'text' ? [v.spelling] : []))

function indexRows(rows: readonly DbRowObservation[], into: Map<string, IndexedRow>): boolean {
  for (const row of rows) {
    const key = rowKey(row.table, row.pk)
    if (into.has(key) || (row.presence === 'absent' && row.cells.length !== 0)) return false
    const cells = new Map<string, DbCellObservation>()
    for (const cell of row.cells) {
      if (cells.has(cell.column)) return false
      cells.set(cell.column, cell)
    }
    into.set(key, { row, cells })
  }
  return true
}

/**
 * One signed, complete, digest-bound read indexed by row key and column (`Code`: the first integrity miss). AUDIT20 PR3
 * (`pmr-d6581f3c532d`): a signed read naming a table it could not cover (`captureOmitsTables`) proves no absence, so
 * every stage reading it (write, read, owner-create binding) fails closed here, after the host signature.
 */
export function indexSnapshot(
  s: HostDbRowSnapshotFact,
  signingKey: string | null,
): IndexedSnapshot | Code {
  const capture = s.capture
  if (capture.kind !== 'complete') return 'db_row_diff_snapshot_truncated'
  if (!verifyHostDbRowSnapshotFact(s, signingKey)) return 'db_row_diff_snapshot_unsigned'
  if (
    capture.rowCount !== capture.rows.length ||
    capture.digest !== computeDbSnapshotDigest(capture.rows, capture.links)
  )
    return 'db_row_diff_snapshot_digest_mismatch'
  if (capture.rows.some(r => !s.tables.includes(r.table))) return 'db_row_diff_scope_mismatch'
  const [rows, links] = [new Map<string, IndexedRow>(), new Map<string, IndexedRow>()]
  // A frontier row is never also a bracket row: one row read twice is no single reading.
  if (!indexRows(capture.rows, rows) || !indexRows(capture.links ?? [], links))
    return 'db_row_diff_snapshot_ambiguous'
  if ([...links.keys()].some(k => rows.has(k))) return 'db_row_diff_snapshot_ambiguous'
  if (captureOmitsTables(capture)) return 'db_row_diff_snapshot_truncated'
  return { fact: s, rows, links }
}

const sameRowKeys = (a: ReadonlyMap<string, IndexedRow>, b: ReadonlyMap<string, IndexedRow>) =>
  a.size === b.size && [...a.keys()].every(k => b.has(k))
/**
 * Two reads carry one link catalog: both none, or both (or neither) checked by SQLite and every table both describe
 * declared alike. What that check found is a fact about rows, never schema: `typedAsOpened` judges it. A row born between
 * them may bring its own table in (the frame judges that row), and which `tinyint(1)` columns are flags is read from the
 * rows themselves, so neither is a change of schema.
 */
function sameLinkCatalog(a: DbLinkCatalogFact | undefined, b: DbLinkCatalogFact | undefined) {
  if (a === undefined || b === undefined) return a === b
  const declared = (c: DbLinkCatalogFact) =>
    new Map(
      c.tables.map(t => [
        t.table,
        JSON.stringify([
          t.primaryKey,
          t.pkEngineFilled,
          t.foreignKeys.map(f => [f.columns, f.refTable, f.refColumns]),
          t.fractionalOrFloatColumns,
        ]),
      ]),
    )
  const [da, db] = [declared(a), declared(b)]
  return (
    (a.sqliteFkCheckPassed === undefined) === (b.sqliteFkCheckPassed === undefined) &&
    [...da].every(([table, t]) => !db.has(table) || db.get(table) === t)
  )
}
/** Two reads of one epoch, catalog (keys included) and ordered table scope. */
export const sameScope = (a: HostDbRowSnapshotFact, b: HostDbRowSnapshotFact): boolean =>
  a.epochId === b.epochId &&
  a.catalogDigest === b.catalogDigest &&
  a.tables.length === b.tables.length &&
  a.tables.every((t, i) => b.tables[i] === t) &&
  sameLinkCatalog(a.linkCatalog, b.linkCatalog)

/**
 * The stages type every read's cells by the FIRST read's catalog, trusted while SQLite found its foreign keys to hold. A
 * later read that fails the check (a delete orphaned the row's children) may lose rows, but brings no cell the first did
 * not hold: a dangling value the probe wrote refers to nothing its declaration names, so it may name the actor. A first
 * read that failed already types nothing (every cell `open`).
 */
function typedAsOpened(first: IndexedSnapshot, later: IndexedSnapshot): boolean {
  const passed = (s: IndexedSnapshot) => s.fact.linkCatalog?.sqliteFkCheckPassed
  if (passed(first) !== true || passed(later) !== false) return true
  return [...later.rows].every(([key, r]) => {
    const opened = first.rows.get(key)
    return r.row.presence === 'absent' || (opened !== undefined && frontierRowStable(opened, r))
  })
}

/** The first miss of `reads`' ownership frame, or `null` when it is stable. */
function frameMiss(reads: readonly IndexedSnapshot[]): Code | null {
  const frame = frameStable(reads)
  switch (frame.kind) {
    case 'stable':
      return null
    case 'unread':
      return 'db_row_diff_grant_frontier_unread'
    case 'moved':
      return frame.detail === OWNERSHIP_DIGEST_MOVED
        ? 'db_row_diff_ownership_digest_mismatch'
        : 'db_row_diff_grant_frontier_moved'
    default: {
      const unreachable: never = frame
      throw new TypeError(`unknown frame ${JSON.stringify(unreachable)}`)
    }
  }
}

/** Verifies the bracket's reads (module doc); `reads` keeps the slots' order. */
export function verifyDbRowOwnership(input: DbRowOwnershipInput): DbRowOwnershipVerdict {
  const v = verifyDbRowWindow({ ...input, window: [] })
  return v.kind === 'rejected' ? v : { kind: 'verified', reads: v.reads }
}

/** `verifyDbRowOwnership` over a bracket and its window (`DbRowWindowedInput`): only the frame is judged apart. */
export function verifyDbRowWindow(input: DbRowWindowedInput): DbRowWindowedVerdict {
  const rejected = (reasonCode: Code) => ({ kind: 'rejected', reasonCode }) as const
  const slots = [...input.slots, ...input.window]
  const all: IndexedSnapshot[] = []
  for (const { fact } of slots) {
    const s = indexSnapshot(fact, input.signingKey)
    if (typeof s === 'string') return rejected(s)
    all.push(s)
  }
  const reads = all.slice(0, input.slots.length)
  const [first, ...rest] = all
  if (first === undefined || reads.length === 0) return rejected('db_row_diff_target_unobserved')
  const facts = all.map(s => s.fact)
  if (!facts.every(f => sameScope(f, first.fact))) return rejected('db_row_diff_scope_mismatch')
  if (new Set(facts.map(f => f.snapshotId)).size !== facts.length)
    return rejected('db_row_diff_arm_reused')
  const stamped = slots.filter(s => s.fact.phase !== undefined).length
  const phaseBound = slots.every(
    ({ fact, phase }) => fact.phase === phase && fact.snapshotId === `${fact.epochId}:${phase}`,
  )
  if (stamped !== 0 && !phaseBound) return rejected('db_row_diff_snapshot_phase_mismatch')
  if (!rest.every(s => sameRowKeys(first.rows, s.rows) && typedAsOpened(first, s)))
    return rejected('db_row_diff_scope_mismatch')
  const unstable = frameMiss(reads)
  if (unstable !== null) return rejected(unstable)
  // The bracket's own reads agree by now, so any miss over all of them is the window's.
  const windowed = input.window.length > 0 && frameMiss(all) === null
  const judged = (windowed ? all : reads).flatMap(s => [...s.rows.values(), ...s.links.values()])
  if (judged.some(r => r.row.owner.kind === 'owner_identity_unresolved'))
    return rejected('db_row_diff_party_identity_unresolved')
  return { kind: 'verified', reads, window: windowed ? all.slice(reads.length) : null }
}

/**
 * P2-2A3 (`P0-05`, `P0-06`): the security boundary a DB bracket claims was crossed on the judged row. Every arm first
 * requires the row `owned` by ONE host persona in every read named; each then pins the parties on its own side:
 *  - `authn`: a credential-free actor (no principal to compare), any host persona's row;
 *  - `cross_tenant`: another principal of another tenant (`principal_or_tenant`: a shared tenant is no crossing);
 *  - `intra_tenant_role` (`principal_only`): `owner_row`, another principal of the actor's OWN tenant (another tenant's
 *    row is a cross-tenant claim, never this one); `self_role_grant_db`, the actor's OWN row whose ONE non-temporal
 *    cell moved exactly as the typed `SelfGrantDelta` names (every other cell unmoved) under a host-verified
 *    `SelfGrantAuthorityPremise` (`SelfGrantPremise`); an owner-row mutation never passes as a self-grant, nor the reverse;
 *  - `field_mask_differential`: another principal's row (`principal_only`: the mask, not the tenant, is the line);
 *  - `secondary_fk_attach`: the attach target is another principal's row of another tenant.
 */
/**
 * The host-verified authority premise a DB self-grant rides: `oracles/self-role-grant.ts`'s full
 * `SelfGrantAuthorityPremise` (a k3 module) is assignable to it, so the caller supplies the full premise and this k2
 * judge reads only its host verification, never importing the oracle layer upward.
 */
export interface SelfGrantPremise {
  readonly hostVerified: true
}
export interface SelfGrantDelta {
  readonly column: string
  readonly before: DbCellObservation['value']
  readonly after: DbCellObservation['value']
}
export type IntraTenantMutation =
  | { readonly kind: 'owner_row' }
  | {
      readonly kind: 'self_role_grant_db'
      readonly premise: SelfGrantPremise
      readonly delta: SelfGrantDelta
    }
export type DbRowBoundary =
  | { readonly kind: 'authn' }
  | { readonly kind: 'cross_tenant'; readonly actor: Owner }
  | {
      readonly kind: 'intra_tenant_role'
      readonly scope: Extract<PartyMatchScope, 'principal_only'>
      readonly actor: Owner
      readonly mutation: IntraTenantMutation
    }
  | { readonly kind: 'field_mask_differential'; readonly actor: Owner }
  | { readonly kind: 'secondary_fk_attach'; readonly actor: Owner }
export type DbRowBoundaryJudged<D extends DbRowBoundary> = D extends {
  readonly mutation: { readonly kind: 'self_role_grant_db' }
}
  ? { readonly kind: 'self_grant'; readonly holder: Owner; readonly delta: SelfGrantDelta }
  : { readonly kind: 'victim'; readonly owner: Owner }

const sameValue = (a: DbCellObservation['value'] | undefined, b: DbCellObservation['value']) =>
  a !== undefined && JSON.stringify(a) === JSON.stringify(b)

/** The row moved from its first to its last read by exactly `delta` on one non-temporal cell (`P0-06`). */
function exactSelfGrantDelta(rows: readonly DbRowObservation[], delta: SelfGrantDelta): boolean {
  const [a, b] = [rows[0], rows[rows.length - 1]]
  if (rows.length < 2 || a?.presence !== 'present' || b?.presence !== 'present') return false
  if (sameValue(delta.before, delta.after) || a.cells.length !== b.cells.length) return false
  return a.cells.every(c => {
    const o = b.cells.find(x => x.column === c.column)
    if (o === undefined || o.valueClass !== c.valueClass) return false
    if (c.column !== delta.column) return sameValue(o.value, c.value)
    return (
      c.valueClass !== 'temporal' &&
      sameValue(c.value, delta.before) &&
      sameValue(o.value, delta.after)
    )
  })
}

/** Judges the row's owner against `d` (doc above): the parameterized verdict, or the first miss's `Code`. */
export function judgeDbRowBoundary<D extends DbRowBoundary>(
  d: D,
  rows: readonly DbRowObservation[],
): DbRowBoundaryJudged<D> | Code {
  const [a, ...rest] = rows.map(r => r.owner)
  if (a?.kind !== 'owned') return 'db_row_diff_row_owner_unattested'
  const owner = { principal: norm(a.principal), tenant: norm(a.tenant) }
  for (const b of rest)
    if (
      b.kind !== 'owned' ||
      norm(b.principal) !== owner.principal ||
      norm(b.tenant) !== owner.tenant
    )
      return 'db_row_diff_row_owner_unattested'
  const victim = { kind: 'victim', owner } as DbRowBoundaryJudged<D>
  const b: DbRowBoundary = d
  const samePrincipal = 'actor' in b && owner.principal === b.actor.principal
  const sameTenant = 'actor' in b && owner.tenant === b.actor.tenant
  switch (b.kind) {
    case 'authn':
      return victim
    case 'cross_tenant':
    case 'secondary_fk_attach':
      return samePrincipal || sameTenant ? 'db_row_diff_row_owned_by_actor' : victim
    case 'field_mask_differential':
      return samePrincipal ? 'db_row_diff_row_owned_by_actor' : victim
    case 'intra_tenant_role': {
      const m = b.mutation
      switch (m.kind) {
        case 'owner_row':
          if (samePrincipal) return 'db_row_diff_row_owned_by_actor'
          return sameTenant ? victim : 'db_row_diff_scope_mismatch'
        case 'self_role_grant_db':
          if (!samePrincipal || !sameTenant) return 'db_row_diff_row_owner_unattested'
          if (m.premise?.hostVerified !== true) return 'db_row_diff_unattributed_change'
          if (!exactSelfGrantDelta(rows, m.delta)) return 'db_row_diff_no_creditable_change'
          return { kind: 'self_grant', holder: owner, delta: m.delta } as DbRowBoundaryJudged<D>
        default: {
          const unreachable: never = m
          throw new TypeError(`unknown intra-tenant mutation ${JSON.stringify(unreachable)}`)
        }
      }
    }
    default: {
      const unreachable: never = b
      throw new TypeError(`unknown db row boundary ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The row's owner custody, one host persona identical in every read (`Code`: unattested, or the actor's tenant). */
export function victimOwner(rows: readonly DbRowObservation[], actor: Owner): Owner | Code {
  const v = judgeDbRowBoundary({ kind: 'cross_tenant', actor }, rows)
  return typeof v === 'string' ? v : v.owner
}

/**
 * `evaluateActorLink` as a flag, for the callers that ask only whether the judged row (keyed `targetPk`) is linked.
 * Readings of any other row are no reading of it: linked (fail closed).
 */
export function actorLinked(
  s0: IndexedSnapshot,
  pre: readonly IndexedRow[],
  who: LinkParties,
  targetPk: string,
  scope: PartyMatchScope = 'principal_or_tenant',
): boolean {
  if (pre.length === 0 || pre.some(r => r.row.pk !== targetPk)) return true
  return evaluateActorLink(s0, pre, who, scope).kind === 'linked'
}

/**
 * The ONE present row of `s` whose cells carry `canary`, or `null`: every carrying cell of the whole read (rows and
 * frontier alike) sits in that one row. An application may mirror a value across one row's columns (a title and its
 * slug); a second carrying row, whoever owns it, is a copy and locates nothing.
 */
export function locateByCanary(s: IndexedSnapshot, canary: string): IndexedRow | null {
  const c = foldedId(canary)
  // `indexSnapshot` keys every row once across rows and frontier, so one entry here is one distinct row.
  const hits = [...s.rows.values(), ...s.links.values()].filter(
    r => c !== '' && textOf(r).some(v => foldedId(v).includes(c)),
  )
  const hit = hits.length === 1 ? hits[0]! : null
  if (hit === null || hit.row.presence !== 'present') return null
  return s.rows.has(rowKey(hit.row.table, hit.row.pk)) ? hit : null
}

// ---- G1: the ONE small-integer slot judge (the ONE canary entropy judge lives in `db-row-diff-parties.ts`) ----

/** `arm`'s decoded request address surface (`object-address.ts`; `null`: a plane is undecidable or the body lossy). */
export function addressSurfaceOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): Extract<RequestAddressSurface, { readonly kind: 'decoded' }> | null {
  const body = bodyText(p, arm, 'request')
  if (body === null) return null
  const surface = extractRequestAddressSurface({
    method: arm.fact.method,
    target: arm.fact.pathAndQuery,
    headers: foldRequestHeaders(arm.fact.requestHeaders),
    attestedAuthHeaders: arm.fact.attestedAuthHeaders,
    body: body === '' ? null : body,
  })
  return surface.kind === 'decoded' ? surface : null
}

/** A static sub-view literal (`view`, `edit`, `household`): ASCII letters, then letters / `_` / `-`, zero digits. */
function isStaticLiteralSegment(seg: string): boolean {
  if (seg === '') return false
  for (let i = 0; i < seg.length; i += 1) {
    const c = seg.charCodeAt(i)
    const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
    if (!letter && (i === 0 || (c !== 95 && c !== 45))) return false
  }
  return true
}

/**
 * G5a: `pk`'s ONE path slot is the deepest key of the path: the terminal segment, or one followed only by static
 * sub-view literals (`/notes/1/edit`, `/people/1/household/edit`); a trailing segment with any digit (`/orgs/1/items/2`
 * targeting `1`) names a deeper object, so `1` is a parent (`false`). The caller holds the one-occurrence guard.
 */
export function isDeepestSmallIntPathSlot(surface: RequestAddressSurface, pk: string): boolean {
  if (surface.kind !== 'decoded') return false
  const hits = surface.slots.filter(s => s.exact === pk)
  if (hits.length !== 1) return false
  const c = hits[0]!.carrier
  if (c.plane !== 'path') return false
  if (c.terminal) return true
  const trailing = surface.slots.flatMap(s =>
    s.carrier.plane === 'path' && s.carrier.index > c.index ? [s.exact] : [],
  )
  return trailing.length > 0 && trailing.every(isStaticLiteralSegment)
}

/**
 * A small integer key's ONE request-target slot (read and write stages alike): exactly one decoded path / query slot
 * spelled the key, the deepest key of the path (`isDeepestSmallIntPathSlot`) or a query value, and no other whole-token
 * occurrence anywhere in the request (`null`: unbound; `/orgs/1/items/1` names two objects).
 */
export function smallIntAddressSlot(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  pk: string,
): ProbeAddressSlot | null {
  const surface = addressSurfaceOf(p, probe)
  if (surface === null) return null
  const hits = surface.slots.filter(s => s.exact === pk)
  const occurrences = [...surface.rawPlanes, ...surface.incidental].filter(v => carriesToken(v, pk))
  const [hit] = hits
  if (hits.length !== 1 || occurrences.length !== 1) return null
  const leaf = hit!.carrier.plane === 'query' || isDeepestSmallIntPathSlot(surface, pk)
  return leaf ? REQUEST_TARGET_SLOT : null
}
