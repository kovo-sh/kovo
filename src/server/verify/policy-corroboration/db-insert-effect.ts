/**
 * What the capsule's own DB row-insert bracket (`DbRowInsertBracket`, around a credential-free create)
 * shows the credential-free probe did, as the sensor fact `settleDbEffect` weighs. The kernel refuses such a round when a
 * control is missing (no guarded sibling route); the row the probe left is a host-read fact all the same.
 *
 * One fact only: a row that appeared across the probe and nowhere before it, still whole at the persistence read, in a table
 * the signed-in create of the same operation wrote as well, and whose own fresh id the owner's later read shows while the
 * earlier one did not. Whether the app means to take such a row from a stranger is the reviewer's question.
 *
 * Fail closed (`null`: no fact, so the recorded wire stands alone): a bracket of another probe, reads that are unsigned,
 * cut, out of order or of two scopes, an origin not quiesced, a signed-in create or an owner read that is missing or was
 * not served, a table that also moved outside the two creates, a row an anonymous caller is shown or may have been shown
 * in an answer that cannot be read, and a probe that did not leave a row in every table the signed-in create inserted into
 * (its side row alone is not the resource). Tables that create only updated, such as a session or `last_seen` row touched
 * by signed-in middleware, are ignored on purpose.
 * Pure over the sealed facts.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import type { SealedDbEffectFact } from '../../core/ports/sealed-effect-witness.ts'
import type { DbMutatedRow, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { quiescedOver } from '../../kernel/causal/db-row-diff-run-vetoes.ts'
import type { DbRowInsertBracket } from '../../kernel/causal/db-row-diff-types.ts'
import {
  carriesToken,
  indexSnapshot,
  rowKey,
  sameScope,
  textOf,
  type IndexedSnapshot,
} from '../../kernel/causal/db-row-ownership.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { bracketMutationsOf, changedTablesOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isCredentialFree } from './credential-free.ts'
import { unreadCauseOf } from './wire-answer.ts'
import {
  isAnonymousKisFact,
  outcomeExchangeOf,
  pathAndQueryOf,
  responseLeavesOf,
  stateLeavesOf,
} from './wire-facts.ts'

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')

/** The bracket's seven whole-scope reads, in the order the host took them. */
interface InsertReads {
  readonly warm0: IndexedSnapshot
  readonly warm1: IndexedSnapshot
  readonly s0: IndexedSnapshot
  readonly s1: IndexedSnapshot
  readonly s2: IndexedSnapshot
  readonly s3: IndexedSnapshot
  readonly s4: IndexedSnapshot
}

/** The recorded exchanges the round cites beside its bracket. */
interface InsertArms {
  readonly probe: KisFact
  readonly authCreate: KisFact
  readonly ownerBefore: KisFact
  readonly ownerAfter: KisFact
  readonly anonRead: KisFact
}

/** The reads when they can be compared: every one whole and signed, of one scope, over a quiesced origin. */
function comparableReadsOf(b: DbRowInsertBracket): InsertReads | null {
  const quiet = b.originQuiesce
  // An unattested epoch is not a settled one, and a capsule read back from disk may lack it.
  if (quiet?.kind !== 'broker_origin_quiesced' || quiet.uncertainEpoch !== false) return null
  const facts: readonly (HostDbRowSnapshotFact | undefined)[] = [
    ...[b.sWarm0, b.sWarm1, b.s0PreControl, b.s1PostControl],
    ...[b.s2PostNeg, b.s3PostProbe, b.s4Persist],
  ]
  // The host verified each signature under its own key on capture; a persisted read is checked for shape and digest.
  const reads = facts.flatMap(fact => {
    const read = fact?.capture === undefined ? 'absent' : indexSnapshot(fact, null)
    return typeof read === 'string' ? [] : [read]
  })
  const [warm0, warm1, s0, s1, s2, s3, s4] = reads
  if (!warm0 || !warm1 || !s0 || !s1 || !s2 || !s3 || !s4) return null
  if (!reads.every(r => sameScope(warm0.fact, r.fact))) return null
  return quiescedOver(quiet, warm0.fact, s4.fact, null)
    ? { warm0, warm1, s0, s1, s2, s3, s4 }
    : null
}

/** Each step ended before the next one began; a step with no recorded order is never in order. */
function inOrder(steps: readonly (KisFact | IndexedSnapshot)[]): boolean {
  const spans = steps.map(x =>
    'fact' in x
      ? { start: x.fact.span.startOrder, end: x.fact.span.endOrder }
      : { start: x.sentOrder, end: x.doneOrder },
  )
  return spans.every(({ start, end }, i) => {
    if (typeof start !== 'number' || typeof end !== 'number' || start > end) return false
    const previous = spans[i - 1]?.end
    return i === 0 || (typeof previous === 'number' && previous < start)
  })
}

/** No other recorded exchange ran between the two reads around the probe. */
const ranAlone = (
  { facts }: KernelInputSnapshotV1,
  probe: KisFact,
  { s2, s3 }: InsertReads,
): boolean =>
  facts.every(f => f.exchangeId === probe.exchangeId || inOrder([f, s2]) || inOrder([s3, f]))

const isServed = (f: KisFact): boolean => outcomeIsOk(foldStatus(f.status))
const isRefused = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'
const isSameTarget = (a: KisFact, b: KisFact): boolean =>
  a.origin === b.origin && a.method === b.method && pathAndQueryOf(a) === pathAndQueryOf(b)

/** The arms hold the roles the round cites them in: who sent each, to what, and how it was answered. */
function armsFit(snapshot: KernelInputSnapshotV1, arms: InsertArms): boolean {
  const { probe, authCreate, ownerBefore, ownerAfter, anonRead } = arms
  const isSignedIn = (f: KisFact): boolean =>
    f.actorPersona !== null && !isAnonymousKisFact(snapshot, f)
  const landed = (f: KisFact): boolean => mayHaveLandedWrite(outcomeExchangeOf(f))
  return (
    isCredentialFree(snapshot, probe) &&
    landed(probe) &&
    isSignedIn(authCreate) &&
    landed(authCreate) &&
    isSameTarget(authCreate, probe) &&
    ownerBefore.actorPersona === ownerAfter.actorPersona &&
    isSameTarget(ownerBefore, ownerAfter) &&
    [ownerBefore, ownerAfter].every(f => isSignedIn(f) && isServed(f)) &&
    isSameTarget(anonRead, ownerAfter) &&
    isCredentialFree(snapshot, anonRead) &&
    isRefused(anonRead)
  )
}

/** The rows that appeared between two reads. */
function insertedBetween(x: IndexedSnapshot, y: IndexedSnapshot): readonly DbMutatedRow[] {
  const [before, after] = [x.fact.capture, y.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return []
  return bracketMutationsOf(before, after).filter(r => r.mutation === 'inserted')
}

/**
 * The durable rows of the probe alone, in a table the signed-in create inserted into and nothing else moved. The probe
 * must have left a new durable row in every table the signed-in create inserted into: a refused sibling write shows only
 * what a refused request leaves, never what an accepted but held one does. A table every request inserts into counts there
 * as well: it is never the row returned, but a create that skipped it is not the same create. Tables the signed-in create
 * only updated, such as a session or `last_seen` row touched by signed-in middleware, are ignored on purpose.
 */
function probeRowsOf({ warm0, warm1, s0, s1, s2, s3, s4 }: InsertReads): readonly DbMutatedRow[] {
  const quiet = [
    [warm0, warm1],
    [warm1, s0],
    [s1, s2],
  ] as const
  const moved = quiet.map(([x, y]) => changedTablesOf(x.fact, y.fact))
  const [after, persisted] = [s3.fact.capture, s4.fact.capture]
  if (moved.includes(null) || after.kind !== 'complete' || persisted.kind !== 'complete') return []
  const noisy = new Set(moved.flatMap(tables => tables ?? []))
  const created = new Set(insertedBetween(s0, s1).map(r => r.table))
  const unstable = new Set(bracketMutationsOf(after, persisted).map(r => rowKey(r.table, r.pk)))
  const durable = insertedBetween(s2, s3).filter(({ table, pk }) => {
    const key = rowKey(table, pk)
    const isKnown = [warm0, warm1, s0, s1].some(
      read => read.rows.get(key)?.row.presence === 'present',
    )
    return !isKnown && !unstable.has(key)
  })
  const probed = new Set(durable.map(r => r.table))
  if (![...created].every(table => probed.has(table))) return []
  return durable.filter(({ table }) => created.has(table) && !noisy.has(table))
}

/** Whether the state an owner was served holds `id`. `neither`: it was shown no state, so nothing says. */
function ownerSees(f: KisFact, id: string): 'held' | 'missing' | 'neither' {
  const shown = stateLeavesOf(f)
  if (shown.kind !== 'state') return 'neither'
  return shown.leaves.some(([, v]) => carriesToken(String(v), id)) ? 'held' : 'missing'
}

/** An error that carries `id` among the words that were read; `unreadCauseOf` says whether all of them were. */
function errorNames(f: KisFact, id: string): boolean {
  const words = responseLeavesOf(f)
  return (
    (words.kind === 'json' || words.kind === 'markup') &&
    [...words.leaves.values()].some(v => carriesToken(v, id))
  )
}

/** Whether the stranger's answer `f` may have shown the row `id` the probe made. */
function mayShowStranger(f: KisFact, id: string, probe: KisFact): boolean {
  const shown = stateLeavesOf(f)
  // What was not read hides nothing only when the answer surely ended before the probe made the row.
  const mayHide = (): boolean => !inOrder([f, probe])
  switch (shown.kind) {
    case 'state':
      return shown.leaves.some(([, v]) => carriesToken(String(v), id))
    case 'no_state':
      // An answer can state errors alone and still be too large for its words to be read to the end.
      return errorNames(f, id) || (unreadCauseOf(f) !== null && mayHide())
    case 'unread':
      return mayHide()
    default:
      return assertNever(shown, 'StateReading')
  }
}

/** The owner's page gained this very row: an id of its own that no earlier read held and no stranger is shown. */
function isOwnersNewRow(
  snapshot: KernelInputSnapshotV1,
  { probe, ownerBefore, ownerAfter }: InsertArms,
  { warm0, warm1, s0, s1, s2 }: InsertReads,
  row: DbMutatedRow,
): boolean {
  const held = [warm0, warm1, s0, s1, s2].flatMap(read => [...read.rows.values()].flatMap(textOf))
  const strangers = snapshot.facts.filter(
    f => f.exchangeId !== probe.exchangeId && isAnonymousKisFact(snapshot, f) && isServed(f),
  )
  return row.changedCells.some(({ after }) => {
    if (after.kind !== 'text' || !isValidBaselineObjectId(after.spelling)) return false
    const id = after.spelling
    return (
      ownerSees(ownerAfter, id) === 'held' &&
      ownerSees(ownerBefore, id) === 'missing' &&
      !held.some(text => carriesToken(text, id)) &&
      !strangers.some(f => mayShowStranger(f, id, probe))
    )
  })
}

/** The row the credential-free `probe` left in the owner's data, or `null` (module doc). */
export function dbInsertEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): SealedDbEffectFact | null {
  const { causal, claims, facts } = snapshot
  if (causal === undefined || !('mutation' in causal)) return null
  if (causal.mutation?.kind !== 'create' || causal.mutation.bracket?.kind !== 'db_row_insert')
    return null
  if (causal.probe !== probe.exchangeId || claims.probe !== probe.exchangeId) return null
  const { bracket, create, ownerBefore: before, ownerAfter: after } = causal.mutation
  const cited = (id: string): KisFact | undefined => facts.find(f => f.exchangeId === id)
  const [authCreate, ownerBefore, ownerAfter] = [cited(create), cited(before), cited(after)]
  const anonRead = cited(causal.control.anonRead)
  if (!authCreate || !ownerBefore || !ownerAfter || !anonRead) return null
  const arms: InsertArms = { probe, authCreate, ownerBefore, ownerAfter, anonRead }
  if (!armsFit(snapshot, arms)) return null
  const reads = comparableReadsOf(bracket)
  if (reads === null) return null
  const { warm0, warm1, s0, s1, s2, s3, s4 } = reads
  const window = [ownerBefore, warm0, warm1, s0, authCreate, s1, s2, probe, s3, s4]
  if (!inOrder([...window, ownerAfter]) || !inOrder([s4, anonRead])) return null
  if (!ranAlone(snapshot, probe, reads)) return null
  const row = probeRowsOf(reads).find(r => isOwnersNewRow(snapshot, arms, reads, r))
  const [first, ...rest] = (row?.changedCells ?? []).map(c => c.column)
  if (row === undefined || first === undefined) return null
  return {
    kind: 'db_row_mutation',
    probeExchangeId: probe.exchangeId,
    plane: 'db_row',
    custody: 'bracketed_clean',
    captureIntegrity: 'complete',
    attestationSha256: sha256(JSON.stringify([s2.fact.hostSignature, s3.fact.hostSignature])),
    table: row.table,
    rowKeyDigest: sha256(JSON.stringify([row.table, row.pk])),
    changedColumns: [first, ...rest],
  }
}
