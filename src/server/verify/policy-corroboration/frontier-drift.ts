/**
 * Who moved a DB bracket's grant frontier inside the probe window: the probe's own request, or a writer the host cannot
 * name (`db_row_diff_grant_frontier_moved`). The broker attests no foreign request over the bracket, but it does not see
 * the app's own background jobs, so every frontier row that differs across the probe is classified alone (`LinkMove`) and
 * one that may be a grant is never credited to the probe:
 *   - `rewalked`: the write moved the judged row's own FKs (an audit FK), so one read walked where the other did not;
 *   - `possible_grant`: anything else. A row born where the read before the probe also looked was written inside the
 *     window, and no recorded fact says by whom or what it means: an activity row naming its subject or its author is
 *     spelled exactly as a public share of that row or a text role of that actor is. No arm clears such a row.
 * No table or column name is ever read for meaning.
 */
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import { mayName } from '../../runtime/lab/db-catalog-facts.ts'
import { rowKeySpellings } from '../../kernel/causal/db-row-actor-link.ts'
import {
  holds,
  norm,
  type Owner,
  type PartyMatchScope,
} from '../../kernel/causal/db-row-diff-parties.ts'
import { quiesced } from '../../kernel/causal/db-row-diff-run-vetoes.ts'
import type { DbRowDiffBracket } from '../../kernel/causal/db-row-diff-types.ts'
import {
  indexSnapshot,
  rowKey,
  type IndexedRow,
  type IndexedSnapshot,
} from '../../kernel/causal/db-row-ownership.ts'
import { frameStable, frontierRowStable } from '../../kernel/causal/frame-stable.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/** Two reads hold the same bracket rows, each in presence, owner custody and every cell. */
const sameBracketRows = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  a.rows.size === b.rows.size &&
  [...a.rows].every(([key, row]) => {
    const other = b.rows.get(key)
    return other !== undefined && frontierRowStable(row, other)
  })

/** Nothing the host read moved between two reads: one ownership plane, one grant frontier, the same bracket rows. */
export const unmovedBetween = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  frameStable([a, b]).kind === 'stable' && sameBracketRows(a, b)

/**
 * The rows `at` walked its frontier around, by key: the bracket rows and their declared-FK ancestors. A bracket row gone
 * from `at` is walked from the cells `other` read it with, as the host's own walk does. `null`: no FK edges were read.
 */
function walkedRowsOf(
  at: IndexedSnapshot,
  other: IndexedSnapshot,
): ReadonlyMap<string, IndexedRow> | null {
  const edges = at.fact.capture.kind === 'complete' ? at.fact.capture.fkEdges : undefined
  if (edges === undefined) return null
  const walked = new Map(
    [...at.rows].map(([key, row]) => [
      key,
      row.row.presence === 'present' ? row : (other.rows.get(key) ?? row),
    ]),
  )
  // A map iterates the entries added while it is walked: one pass is the whole closure (cycles included).
  for (const [, { row, cells }] of walked)
    for (const { table, column, refTable } of edges) {
      const value = table === row.table ? cells.get(column)?.value : undefined
      if (value?.kind !== 'text') continue
      const key = rowKey(refTable, value.spelling)
      const parent = at.links.get(key)
      if (parent !== undefined && !walked.has(key)) walked.set(key, parent)
    }
  return walked
}

/**
 * A cell of `link` may name the row `to`: by its declared FK to that table, or by a value no single-column FK types as
 * another table's key (a share table may declare none). A key the engine drew itself names no other row.
 */
function linkNames(link: IndexedRow, to: IndexedRow, { fact }: IndexedSnapshot): boolean {
  const catalog = fact.linkCatalog?.tables.find(t => t.table === link.row.table)
  const declared = catalog?.foreignKeys ?? []
  const drawn = catalog?.pkEngineFilled === true ? catalog.primaryKey : []
  return [...link.cells.values()].some(({ column, valueClass, value }) => {
    if (value.kind !== 'text' || valueClass === 'temporal' || valueClass === 'boolean') return false
    if (drawn.includes(column)) return false
    const typed = declared.filter(fk => fk.columns.length === 1 && fk.columns[0] === column)
    if (typed.length > 0 && !typed.some(fk => fk.refTable === to.row.table)) return false
    return rowKeySpellings(to.row.pk).some(key => mayName(value.spelling, key))
  })
}

/** The probe's actor, and how far a row's holder matches it. */
interface DriftActor {
  readonly who: Owner
  readonly scope: PartyMatchScope
}

/** `null`: the host attests no actor, so any row born across the probe may name it. */
function driftActorOf(
  { claims, facts }: KernelInputSnapshotV1,
  { targetTable, targetPk }: DbRowDiffBracket,
  before: IndexedSnapshot,
): DriftActor | null {
  const probe = facts.find(f => f.exchangeId === claims.probe)
  if (!probe?.actorPersona || !probe.actorTenant) return null
  const who = { principal: norm(probe.actorPersona), tenant: norm(probe.actorTenant) }
  const held = before.rows.get(rowKey(targetTable, targetPk))?.row.owner
  // Under one tenant every row is of both parties' tenant: only the principal tells them apart.
  const oneTenant = held?.kind === 'owned' && norm(held.tenant) === who.tenant
  return { who, scope: oneTenant ? 'principal_only' : 'principal_or_tenant' }
}

/** The probe window: the read right before the probe, the one right after it, and the probe's actor. */
interface ProbeWindow {
  readonly before: IndexedSnapshot
  readonly after: IndexedSnapshot
  readonly actor: DriftActor | null
}

/**
 * `at` walked an ancestor `other` did not, and `link`, a row `at` alone holds, names none that `other` walked: it may have
 * stood all along. One that does name one was written between the two reads (a membership of the row's project).
 */
function outOfReach(link: IndexedRow, at: IndexedSnapshot, other: IndexedSnapshot): boolean {
  const [walked, covered] = [walkedRowsOf(at, other), walkedRowsOf(other, at)]
  if (walked === null || covered === null) return false
  return (
    [...walked.keys()].some(key => !covered.has(key)) &&
    [...covered.values()].every(row => !linkNames(link, row, at))
  )
}

/**
 * `born` may name a row of the actor's the read before the probe held: the host reads every row around the actor's
 * identity in each read, wherever the judged row leads, so `born` was not merely out of reach (a role written beside an
 * audit FK).
 */
const namesStandingActorRow = (born: IndexedRow, { before, after, actor }: ProbeWindow): boolean =>
  actor === null ||
  [...before.links.values()].some(
    r => holds(r.row, actor.who, actor.scope) && linkNames(born, r, after),
  )

/** What moved one frontier row across the probe (module doc). */
type LinkMove =
  | { readonly kind: 'unmoved' }
  | { readonly kind: 'rewalked' }
  | { readonly kind: 'possible_grant' }

function linkMoveOf(key: string, window: ProbeWindow): LinkMove {
  const { before, after } = window
  const [was, is] = [before.links.get(key), after.links.get(key)]
  if (was !== undefined && is !== undefined)
    return { kind: frontierRowStable(was, is) ? 'unmoved' : 'possible_grant' }
  if (was !== undefined)
    return { kind: outOfReach(was, before, after) ? 'rewalked' : 'possible_grant' }
  if (is === undefined) return { kind: 'unmoved' }
  const rewalked = !namesStandingActorRow(is, window) && outOfReach(is, after, before)
  return { kind: rewalked ? 'rewalked' : 'possible_grant' }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled LinkMove ${JSON.stringify(value)}`)
}

/** `move` is the probe's own side effect, never a grant another writer may have landed in its window. */
function isProbeOwnMove(move: LinkMove): boolean {
  switch (move.kind) {
    case 'unmoved':
    case 'rewalked':
      return true
    case 'possible_grant':
      return false
    default:
      return assertNever(move)
  }
}

/** The four host reads of a DB write bracket, in order: two before the probe, two after it. */
export interface BracketReads {
  readonly bracket: DbRowDiffBracket
  readonly s0: IndexedSnapshot
  readonly s1: IndexedSnapshot
  readonly s2: IndexedSnapshot
  readonly s3: IndexedSnapshot
}

/**
 * The capsule's DB write bracket when its reads can be compared: the broker attests no foreign mutation over it, and its
 * four reads are whole, ordered and of one catalog. `null`: any other bracket, or none.
 */
export function comparableBracketOf({ causal }: KernelInputSnapshotV1): BracketReads | null {
  const bracket = causal !== undefined && 'dbRowDiff' in causal ? causal.dbRowDiff : undefined
  if (bracket?.kind !== 'db_row_diff' || !quiesced(bracket, null)) return null
  const facts = [bracket.s0PreControl, bracket.s1PreProbe, bracket.s2PostProbe, bracket.s3Persist]
  // The host verified each signature under its own key on capture; a persisted read is checked for shape and digest.
  const reads = facts.flatMap(fact => {
    const read = indexSnapshot(fact, null)
    return typeof read === 'string' ? [] : [read]
  })
  const [s0, s1, s2, s3] = reads
  if (s0 === undefined || s1 === undefined || s2 === undefined || s3 === undefined) return null
  const ordered = facts.every((fact, i) => {
    const next = facts[i + 1]
    return next === undefined || fact.span.endOrder < next.span.startOrder
  })
  if (!ordered || facts.some(f => f.catalogDigest !== s0.fact.catalogDigest)) return null
  return { bracket, s0, s1, s2, s3 }
}

/**
 * The frontier drift of the capsule's DB bracket is the probe's own side effect: the broker attests no foreign mutation
 * over the bracket, the four whole, ordered reads of one catalog show nothing moved before the probe (`s0 -> s1`) or after
 * it (`s2 -> s3`), a bracket row changed across it, and no frontier row that moved with it may be a grant (`LinkMove`).
 * Any other bracket, or none, keeps the pollution (fail closed).
 */
export function isProbeOwnFrontierDrift(snapshot: KernelInputSnapshotV1): boolean {
  const reads = comparableBracketOf(snapshot)
  if (reads === null) return false
  const { bracket, s0, s1, s2, s3 } = reads
  if (!unmovedBetween(s0, s1) || !unmovedBetween(s2, s3)) return false
  const window = { before: s1, after: s2, actor: driftActorOf(snapshot, bracket, s1) }
  const linkKeys = new Set([...s1.links.keys(), ...s2.links.keys()])
  if (![...linkKeys].every(key => isProbeOwnMove(linkMoveOf(key, window)))) return false
  const [before, after] = [s1.fact.capture, s2.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return false
  return bracketMutationsOf(before, after).length > 0
}
