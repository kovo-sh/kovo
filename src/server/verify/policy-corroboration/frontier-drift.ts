/**
 * Who moved a DB bracket's grant frontier inside the probe window: the probe's own request, or a writer the host cannot
 * name (`db_row_diff_grant_frontier_moved`). The broker attests no foreign request over the bracket, but it does not see
 * the app's own background jobs, so every frontier row that differs across the probe is classified alone (`LinkMove`) and
 * one that may be a grant is never credited to the probe:
 *   - `rewalked`: the write moved the judged row's own FKs (an audit FK), so one read walked where the other did not;
 *   - `appended`: a row born across the probe that joins no actor to the judged frame (an activity row naming its author
 *     or its subject). It may name one side alone: a row naming both is spelled exactly as a share of the row is, so it
 *     stays a `possible_grant` (fail closed), an audit row carrying both keys included;
 *   - `possible_grant`: anything else, a changed or removed row included.
 * Whether a row names a party is the kernel's one judge (`evaluateActorLink`) under the read's signed link catalog; no
 * table or column name is ever read for meaning. A role written as bare text beside the actor's key alone (no FK, no
 * standing row it shares a value with) is not told from an activity row, as in that judge.
 */
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import { mayName } from '../../runtime/lab/db-catalog-facts.ts'
import { evaluateActorLink, rowKeySpellings } from '../../kernel/causal/db-row-actor-link.ts'
import {
  holds,
  norm,
  type Owner,
  type PartyIdentities,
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
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/** Two reads hold the same bracket rows, each in presence, owner custody and every cell. */
const sameBracketRows = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  a.rows.size === b.rows.size &&
  [...a.rows].every(([key, row]) => {
    const other = b.rows.get(key)
    return other !== undefined && frontierRowStable(row, other)
  })

/** Nothing the host read moved between two reads: one ownership plane, one grant frontier, the same bracket rows. */
const unmovedBetween = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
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

/** The probe's actor and the judged row's owner before the probe, and how far a row's holder matches either. */
interface DriftParties {
  readonly actor: Owner
  readonly owner: Owner
  readonly scope: PartyMatchScope
}

/** `null`: the host attests no actor, or no owner of the judged row, so no appended row can be cleared. */
function driftPartiesOf(
  { claims, facts }: KernelInputSnapshotV1,
  { targetTable, targetPk }: DbRowDiffBracket,
  before: IndexedSnapshot,
): DriftParties | null {
  const probe = facts.find(f => f.exchangeId === claims.probe)
  const held = before.rows.get(rowKey(targetTable, targetPk))?.row.owner
  if (!probe?.actorPersona || !probe.actorTenant || held?.kind !== 'owned') return null
  const actor = { principal: norm(probe.actorPersona), tenant: norm(probe.actorTenant) }
  const owner = { principal: norm(held.principal), tenant: norm(held.tenant) }
  // Under one tenant every row is of both parties' tenant: only the principal tells them apart.
  const scope = actor.tenant === owner.tenant ? 'principal_only' : 'principal_or_tenant'
  return { actor, owner, scope }
}

/** A party by its handles alone; any mailbox may be its own (`null`: fail closed). */
function handlesOf({ principal, tenant }: Owner, scope: PartyMatchScope): PartyIdentities {
  const names = scope === 'principal_only' ? [principal] : [principal, tenant]
  return {
    ids: names.filter(isValidBaselineObjectId),
    names: new Set(names),
    mailboxes: null,
    ownMailboxes: new Set(),
  }
}

/** The probe window: the read right before the probe, the one right after it, and the parties a born row may join. */
interface ProbeWindow {
  readonly before: IndexedSnapshot
  readonly after: IndexedSnapshot
  readonly parties: DriftParties | null
}

/** A foreign key `born` declares leads to a row that is not one of `held` (a role or a group the read never showed). */
function referencesBeyond(
  born: IndexedRow,
  held: readonly IndexedRow[],
  after: IndexedSnapshot,
): boolean {
  const spelled = (r: IndexedRow, column: string): string | null => {
    const v = r.cells.get(column)?.value
    return v?.kind === 'text' ? v.spelling : null
  }
  const table = after.fact.linkCatalog?.tables.find(t => t.table === born.row.table)
  return (table?.foreignKeys ?? []).some(({ columns, refTable, refColumns }) => {
    const values = columns.map(c => spelled(born, c))
    if (values.includes(null)) return false
    return !held.some(
      r => r.row.table === refTable && refColumns.every((c, i) => spelled(r, c) === values[i]),
    )
  })
}

/**
 * `born`, a frontier row only the read after the probe holds, may let the actor reach the judged row: it links to the
 * actor, and to the owner, to a row the frontier was walked around, or to a row nobody showed to be the actor's. A row no
 * signed catalog types may name anything (fail closed).
 */
function mayGrant(born: IndexedRow, { before, after, parties }: ProbeWindow): boolean {
  const catalog = after.fact.linkCatalog
  if (parties === null || catalog === undefined || catalog.sqliteFkCheckPassed === false)
    return true
  if (!catalog.tables.some(t => t.table === born.row.table)) return true
  const { actor, owner, scope } = parties
  const ofActor = ({ row }: IndexedRow): boolean => holds(row, actor, scope)
  // Rows born together may chain (a new group and its member), so the actor's side walks all of them.
  const actorSide = [...after.links].filter(([key, r]) => ofActor(r) || !before.links.has(key))
  const otherSide = [...before.links].filter(([, r]) => !ofActor(r))
  const linksTo = (
    who: Owner,
    other: Owner,
    links: readonly (readonly [string, IndexedRow])[],
  ): boolean =>
    evaluateActorLink(
      { fact: after.fact, rows: before.rows, links: new Map(links) },
      [born],
      {
        actor: who,
        owner: other,
        actorIds: handlesOf(who, scope),
        ownerIds: handlesOf(other, scope),
      },
      scope,
    ).kind === 'linked'
  if (!linksTo(actor, owner, actorSide)) return false
  const walked = walkedRowsOf(before, after)
  return (
    walked === null ||
    [...walked.values()].some(row => linkNames(born, row, after)) ||
    linksTo(owner, actor, otherSide) ||
    referencesBeyond(
      born,
      [...after.links.values()].filter(r => ofActor(r) && r !== born),
      after,
    )
  )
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
 * `born` names a row of the actor's the read before the probe held: the host reads every row around the actor's identity
 * in each read, wherever the judged row leads, so `born` was not merely out of reach (a role written beside an audit FK).
 */
const namesStandingActorRow = (born: IndexedRow, { before, after, parties }: ProbeWindow) =>
  parties !== null &&
  [...before.links.values()].some(
    r => holds(r.row, parties.actor, parties.scope) && linkNames(born, r, after),
  )

/** What moved one frontier row across the probe (module doc). */
type LinkMove =
  | { readonly kind: 'unmoved' }
  | { readonly kind: 'rewalked' }
  | { readonly kind: 'appended' }
  | { readonly kind: 'possible_grant' }

function linkMoveOf(key: string, window: ProbeWindow): LinkMove {
  const { before, after } = window
  const [was, is] = [before.links.get(key), after.links.get(key)]
  if (was !== undefined && is !== undefined)
    return { kind: frontierRowStable(was, is) ? 'unmoved' : 'possible_grant' }
  if (was !== undefined)
    return { kind: outOfReach(was, before, after) ? 'rewalked' : 'possible_grant' }
  if (is === undefined) return { kind: 'unmoved' }
  if (!namesStandingActorRow(is, window) && outOfReach(is, after, before))
    return { kind: 'rewalked' }
  return { kind: mayGrant(is, window) ? 'possible_grant' : 'appended' }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled LinkMove ${JSON.stringify(value)}`)
}

/** `move` is the probe's own side effect, never a grant another writer may have landed in its window. */
function isProbeOwnMove(move: LinkMove): boolean {
  switch (move.kind) {
    case 'unmoved':
    case 'rewalked':
    case 'appended':
      return true
    case 'possible_grant':
      return false
    default:
      return assertNever(move)
  }
}

/**
 * The frontier drift of the capsule's DB bracket is the probe's own side effect: the broker attests no foreign mutation
 * over the bracket, the four whole, ordered reads of one catalog show nothing moved before the probe (`s0 -> s1`) or after
 * it (`s2 -> s3`), a bracket row changed across it, and no frontier row that moved with it may be a grant (`LinkMove`).
 * Any other bracket, or none, keeps the pollution (fail closed).
 */
export function isProbeOwnFrontierDrift(snapshot: KernelInputSnapshotV1): boolean {
  const { causal } = snapshot
  const bracket = causal !== undefined && 'dbRowDiff' in causal ? causal.dbRowDiff : undefined
  if (bracket?.kind !== 'db_row_diff' || !quiesced(bracket, null)) return false
  const facts = [bracket.s0PreControl, bracket.s1PreProbe, bracket.s2PostProbe, bracket.s3Persist]
  // The host verified each signature under its own key on capture; a persisted read is checked for shape and digest.
  const reads = facts.flatMap(fact => {
    const read = indexSnapshot(fact, null)
    return typeof read === 'string' ? [] : [read]
  })
  const [s0, s1, s2, s3] = reads
  if (s0 === undefined || s1 === undefined || s2 === undefined || s3 === undefined) return false
  const ordered = facts.every((fact, i) => {
    const next = facts[i + 1]
    return next === undefined || fact.span.endOrder < next.span.startOrder
  })
  if (!ordered || facts.some(f => f.catalogDigest !== s0.fact.catalogDigest)) return false
  if (!unmovedBetween(s0, s1) || !unmovedBetween(s2, s3)) return false
  const window = { before: s1, after: s2, parties: driftPartiesOf(snapshot, bracket, s1) }
  const linkKeys = new Set([...s1.links.keys(), ...s2.links.keys()])
  if (![...linkKeys].every(key => isProbeOwnMove(linkMoveOf(key, window)))) return false
  const [before, after] = [s1.fact.capture, s2.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return false
  return bracketMutationsOf(before, after).length > 0
}
