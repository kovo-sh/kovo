/**
 * DJ-DB-OWNERSHIP-PLANE S1: the DB bracket's ONE ownership core (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero
 * table / column vocabulary), shared by the write stage (`db-row-diff-stage.ts`) and the read stage
 * (`db-row-read-stage.ts`). The DB proves who owns the judged row; every guard fails closed:
 *  - `verifyDbRowOwnership`: every bracket read is complete, signed, digest-bound (rows plus the grant frontier `links`),
 *    uniquely keyed and on one epoch / catalog / table scope and one row-key set, never reused; a host-stamped `phase`
 *    binds the read to its slot (`snapshotId` = `<epochId>:<phase>`); a live `ownershipDigest` is identical on every read;
 *    the grant frontier (inbound FK, ancestor and party identity rows) does not move across the bracket; and no row has
 *    an owner identity the host could not pin to one persona and tenant;
 *  - `victimOwner`: the row is `owned` by one host persona of another tenant in every read named;
 *  - `actorLinked`: no target cell, no `s0` row carrying the row's key, and no frontier row reachable from the row names
 *    the actor (an id, handle, low-entropy key or mailbox, the key of a frontier row the actor holds, or the actor's
 *    non-owner mailbox domain) or is held by the actor, matched by whole token (`carriesToken`: a small integer key
 *    never matches inside `v1` or `12`);
 *  - `locateByCanary`: the row is the ONE row with the ONE cell carrying the host's canary across the whole read.
 * DJ-DB-OWNERSHIP-PLANE G1: the read and write stages share ONE canary entropy judge (`uniformCanaryBits`: an honest
 * >= 127-bit uniform draw, the host's 16-byte mint as 32 hex or 22 base64url chars) and ONE small-integer slot judge
 * (`smallIntAddressSlot`: exactly one decoded terminal request-target slot, no other whole-token occurrence).
 */
import {
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbCellObservation,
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
import { uniformSpanBits } from '../support/uniform-span-bits.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { extractMailboxes } from '../support/wire-identity-floor.ts'
import { bodyText } from './adapters/authz-causal-bridge-helpers.ts'
import {
  foldedId,
  holds,
  identifies,
  norm,
  type Owner,
  type PartyIdentities,
} from './db-row-diff-parties.ts'
import type { ProbeAddressSlot } from './db-row-diff-request-values.ts'
import type { DbRowDiffRejectCode } from './db-row-diff-types.ts'

type Code = DbRowDiffRejectCode
export interface IndexedRow {
  readonly row: DbRowObservation
  readonly cells: ReadonlyMap<string, DbCellObservation>
}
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
export type DbRowOwnershipVerdict =
  | { readonly kind: 'verified'; readonly reads: readonly IndexedSnapshot[] }
  | { readonly kind: 'rejected'; readonly reasonCode: Code }

export const rowKey = (table: string, pk: string): string => JSON.stringify([table, pk])
export const textOf = (r: IndexedRow): readonly string[] =>
  r.row.cells.flatMap(({ value: v }) => (v.kind === 'text' ? [v.spelling] : []))

/** Maximal letter / digit runs of `v`, case-folded (`foldedId` drops every other character). */
function tokensOf(v: string): readonly string[] {
  const out: string[] = []
  let run = ''
  for (const ch of v) {
    const kept = foldedId(ch)
    if (kept !== '') {
      run += kept
    } else if (run !== '') {
      out.push(run)
      run = ''
    }
  }
  return run === '' ? out : [...out, run]
}

/**
 * `value` carries `token`: a high-entropy id anywhere under the fold (a separator-less or case-variant spelling, fail
 * closed), any other token only as one whole letter / digit run (`1` never inside `v1`, `12` or `1a`).
 */
export function carriesToken(value: string, token: string): boolean {
  const t = foldedId(token)
  if (t === '') return false
  return isValidBaselineObjectId(token) ? foldedId(value).includes(t) : tokensOf(value).includes(t)
}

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

/** One signed, complete, digest-bound read indexed by row key and column (`Code`: the first integrity miss). */
function indexSnapshot(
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
  return { fact: s, rows, links }
}

const sameRowKeys = (a: ReadonlyMap<string, IndexedRow>, b: ReadonlyMap<string, IndexedRow>) =>
  a.size === b.size && [...a.keys()].every(k => b.has(k))
const sameScope = (a: HostDbRowSnapshotFact, b: HostDbRowSnapshotFact): boolean =>
  a.epochId === b.epochId &&
  a.catalogDigest === b.catalogDigest &&
  a.tables.length === b.tables.length &&
  a.tables.every((t, i) => b.tables[i] === t)

/** Two reads of one frontier row agree on presence, owner custody and every non-temporal cell. */
function frontierRowStable(a: IndexedRow, b: IndexedRow): boolean {
  if (a.row.presence !== b.row.presence || a.cells.size !== b.cells.size) return false
  if (JSON.stringify(a.row.owner) !== JSON.stringify(b.row.owner)) return false
  return [...a.cells].every(([column, c]) => {
    const o = b.cells.get(column)
    if (o === undefined || o.valueClass !== c.valueClass) return false
    return c.valueClass === 'temporal' || JSON.stringify(o.value) === JSON.stringify(c.value)
  })
}

/** Verifies the bracket's reads (module doc); `reads` keeps the slots' order. */
export function verifyDbRowOwnership(input: DbRowOwnershipInput): DbRowOwnershipVerdict {
  const rejected = (reasonCode: Code): DbRowOwnershipVerdict => ({ kind: 'rejected', reasonCode })
  const reads: IndexedSnapshot[] = []
  for (const { fact } of input.slots) {
    const s = indexSnapshot(fact, input.signingKey)
    if (typeof s === 'string') return rejected(s)
    reads.push(s)
  }
  const [first, ...rest] = reads
  if (first === undefined) return rejected('db_row_diff_target_unobserved')
  const facts = reads.map(s => s.fact)
  if (!facts.every(f => sameScope(f, first.fact))) return rejected('db_row_diff_scope_mismatch')
  if (new Set(facts.map(f => f.snapshotId)).size !== facts.length)
    return rejected('db_row_diff_arm_reused')
  const stamped = input.slots.filter(s => s.fact.phase !== undefined).length
  const phaseBound = input.slots.every(
    ({ fact, phase }) => fact.phase === phase && fact.snapshotId === `${fact.epochId}:${phase}`,
  )
  if (stamped !== 0 && !phaseBound) return rejected('db_row_diff_snapshot_phase_mismatch')
  if (!rest.every(s => sameRowKeys(first.rows, s.rows)))
    return rejected('db_row_diff_scope_mismatch')
  const digests = new Set(facts.map(f => f.ownershipDigest))
  const digest = [...digests][0]
  if (digests.size !== 1 || digest === '') return rejected('db_row_diff_ownership_digest_mismatch')
  const walked = facts.filter(f => f.capture.kind === 'complete' && f.capture.links !== undefined)
  if (walked.length !== 0 && walked.length !== facts.length)
    return rejected('db_row_diff_grant_frontier_moved')
  for (const s of rest) {
    if (!sameRowKeys(first.links, s.links)) return rejected('db_row_diff_grant_frontier_moved')
    for (const [key, r] of first.links)
      if (!frontierRowStable(r, s.links.get(key)!))
        return rejected('db_row_diff_grant_frontier_moved')
  }
  const all = reads.flatMap(s => [...s.rows.values(), ...s.links.values()])
  if (all.some(r => r.row.owner.kind === 'owner_identity_unresolved'))
    return rejected('db_row_diff_party_identity_unresolved')
  return { kind: 'verified', reads }
}

/** The row's owner custody, one host persona identical in every read (`Code`: unattested, or the actor's tenant). */
export function victimOwner(rows: readonly DbRowObservation[], actor: Owner): Owner | Code {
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
  if (owner.principal === actor.principal || owner.tenant === actor.tenant)
    return 'db_row_diff_row_owned_by_actor'
  return owner
}

/** The frontier rows reachable from `pre`: carrying a reached row's key, or keyed by a value a reached row carries. */
function reachableFrontier(
  s: IndexedSnapshot,
  pre: readonly IndexedRow[],
  pk: string,
): IndexedRow[] {
  const tokens = new Set([pk])
  const reached = [...pre]
  const pending = new Set(s.links.values())
  for (let grew = true; grew;) {
    grew = false
    for (const r of pending) {
      const inbound = textOf(r).some(v => [...tokens].some(t => carriesToken(v, t)))
      if (!inbound && !reached.some(x => textOf(x).some(v => carriesToken(v, r.row.pk)))) continue
      reached.push(r)
      tokens.add(r.row.pk)
      pending.delete(r)
      grew = true
    }
  }
  return reached.slice(pre.length)
}

export interface LinkParties {
  readonly actor: Owner
  readonly owner: Owner
  readonly actorIds: PartyIdentities
  readonly ownerIds: PartyIdentities
}
const domainsOf = (values: Iterable<string>): Set<string> =>
  new Set([...values].flatMap(extractMailboxes).map(m => norm(m.slice(m.lastIndexOf('@') + 1))))

/**
 * The judged row already links the actor before the probe (module doc): a pre-probe target cell, an `s0` row carrying
 * the row's key, or a reachable frontier row names the actor, the key of a frontier row the actor holds, or the actor's
 * mailbox domain the owner does not share; or a reachable frontier row is the actor's own.
 */
export function actorLinked(
  s0: IndexedSnapshot,
  pre: readonly IndexedRow[],
  who: LinkParties,
  targetPk: string,
): boolean {
  const frontier = reachableFrontier(s0, pre, targetPk)
  const held = (o: Owner) => [...s0.links.values()].filter(r => holds(r.row, o)).flatMap(textOf)
  const ownerMail = [...(who.ownerIds.mailboxes ?? []), ...who.ownerIds.ownMailboxes]
  const ownerDomains = domainsOf([...ownerMail, ...held(who.owner)])
  const actorDomains = [...domainsOf([...who.actorIds.ownMailboxes, ...held(who.actor)])].filter(
    d => !ownerDomains.has(d),
  )
  const domainHit = (v: string): boolean => {
    const n = norm(v)
    const bare = n.startsWith('@') ? n.slice(1) : n
    return actorDomains.includes(bare) || [...domainsOf([v])].some(d => actorDomains.includes(d))
  }
  // The actor's own frontier rows (its identity row, a membership it holds): `partyIdentitiesOf` harvests ids from the
  // bracket rows only, so a frontier row keyed by one of these keys (a membership by actor user key) is a link too.
  const actorKeys = [...s0.links.values()].filter(r => holds(r.row, who.actor)).map(r => r.row.pk)
  const links = (r: IndexedRow): boolean =>
    holds(r.row, who.actor) ||
    textOf(r).some(
      v => identifies(who.actorIds, v) || domainHit(v) || actorKeys.some(k => carriesToken(v, k)),
    )
  if (pre.some(links) || frontier.some(links)) return true
  return [...s0.rows.values()].some(
    r => !pre.includes(r) && textOf(r).some(v => carriesToken(v, targetPk)) && links(r),
  )
}

/** The ONE present row of `s` with exactly one cell carrying `canary` (rows and frontier alike), or `null`. */
export function locateByCanary(s: IndexedSnapshot, canary: string): IndexedRow | null {
  const c = foldedId(canary)
  const hits = [...s.rows.values(), ...s.links.values()].flatMap(r =>
    textOf(r).flatMap(v => (c !== '' && foldedId(v).includes(c) ? [r] : [])),
  )
  const hit = hits.length === 1 ? hits[0]! : null
  if (hit === null || hit.row.presence !== 'present') return null
  return s.rows.has(rowKey(hit.row.table, hit.row.pk)) ? hit : null
}

// ---- G1: the ONE canary entropy judge and the ONE small-integer slot judge ----

const HEX = '0123456789abcdef'
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
/** The host's 16-byte draw: 32 hex chars are `127` honest bits (`uniformSpanBits`), so the bar is 127. */
const CANARY_FLOOR_BITS = 127
/** A uniform draw of the bar's length spans many code points; a trivial or periodic string does not. */
const CANARY_MIN_DISTINCT = 8

/**
 * `token`'s honest uniform bits as ONE host draw, or `null` below the 127-bit bar: an all-lowercase-hex token over 16
 * code points (32+ chars: 127+ bits; 31 chars: 123), else a base64url token over 64 (22+ chars: 131+ bits; 21: 125).
 * A base64url token must carry a letter past `f` in either case: a hex layout with separators (a UUID v4's 121 random
 * bits) or case-varied hex is a 16-symbol draw, never a 64-symbol one. Fewer than 8 distinct code points is no draw.
 */
export function uniformCanaryBits(token: string): number | null {
  const chars = [...token]
  if (new Set(chars).size < CANARY_MIN_DISTINCT) return null
  const hex = chars.every(ch => HEX.includes(ch))
  const wide = chars.some(ch => ch !== '-' && ch !== '_' && !HEX.includes(ch.toLowerCase()))
  if (!hex && !(wide && chars.every(ch => BASE64URL.includes(ch)))) return null
  const bits = uniformSpanBits(hex ? HEX.length : BASE64URL.length, chars.length)
  return bits !== null && bits >= CANARY_FLOOR_BITS ? bits : null
}

/** Maximal runs of `v` over `alphabet`'s code points. */
function runsOver(v: string, alphabet: string): string[] {
  const out: string[] = []
  let run = ''
  for (const ch of v) {
    if (alphabet.includes(ch)) {
      run += ch
    } else if (run !== '') {
      out.push(run)
      run = ''
    }
  }
  return run === '' ? out : [...out, run]
}

/** Every maximal base64url run and maximal lowercase-hex run of `v` that is a >= 127-bit draw (`uniformCanaryBits`). */
export function canaryTokensOf(v: string): readonly string[] {
  const runs = new Set([...runsOver(v, BASE64URL), ...runsOver(v, HEX)])
  return [...runs].filter(t => uniformCanaryBits(t) !== null)
}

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

/**
 * A small integer key's ONE request-target slot (read and write stages alike): exactly one decoded path / query slot
 * spelled the key, a terminal path segment or a query value, and no other whole-token occurrence anywhere in the
 * request (`null`: unbound; `/orgs/1/items/1` names two objects).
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
  const leaf =
    hit!.carrier.plane === 'query' || (hit!.carrier.plane === 'path' && hit!.carrier.terminal)
  return leaf ? Object.freeze({ kind: 'target' }) : null
}
