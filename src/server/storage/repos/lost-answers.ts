/**
 * Before a scan that was cut off goes on, and when it ends instead, what it has on record is looked at: a stored answer whose file
 * is gone or damaged, as after a power cut, or cannot be read is named in the log of the run and as a gap of its report. Every
 * reader takes such an answer for missing, and a finding keeps its confirmation: that rests on its sealed snapshot, which is in
 * the database with the bodies it cites. What is lost is the record to show the finding again from, so the user is told which ones
 * to test again.
 */
import { desc, eq } from 'drizzle-orm'
import { isActiveFinding } from '../../../report-summary.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { inSlices } from '../../core/async/sliced-steps.ts'
import { hideSecrets, type HiddenText } from '../../core/redact/hidden-text.ts'
import * as tables from '../schema.ts'
import type { DbSession } from '../store-session.ts'
import type { BlobLost } from '../store-session-types.ts'

/**
 * Run event: stored answers were lost when the scan was taken up or had ended (`{ answers, requests, findingIds }`). The report
 * names it as a gap.
 */
export const STORED_ANSWERS_LOST_EVENT = 'run.stored_answers_lost'

/** Reads every blob that `ids` name, one per step. */
function* lostAmong(
  session: DbSession,
  runId: string,
  ids: ReadonlySet<string>,
): Generator<void, ReadonlyMap<string, BlobLost>> {
  const lost = new Map<string, BlobLost>()
  for (const id of ids) {
    const read = session.findBlobBytes(id, runId)
    if (!read.ok) lost.set(id, read.error)
    yield
  }
  return lost
}

/** The findings that stand and cite one of `exchangeIds`, themselves or in the receipt of their proof. */
function findingsOn(
  { db }: DbSession,
  runId: string,
  exchangeIds: ReadonlySet<string>,
): readonly string[] {
  const receipts = db
    .select({ findingId: tables.replaySpecs.findingId, proof: tables.replaySpecs.proofReceipt })
    .from(tables.replaySpecs)
    .where(eq(tables.replaySpecs.runId, runId))
    .all()
  const proven = new Set(
    receipts
      .filter(({ proof }) => proof?.receipt?.exchangeIds.some(id => exchangeIds.has(id)))
      .map(({ findingId }) => findingId),
  )
  return db
    .select({ id: tables.findings.id, finding: tables.findings.finding })
    .from(tables.findings)
    .where(eq(tables.findings.runId, runId))
    .all()
    .filter(({ finding }) => isActiveFinding(finding) && finding.status !== 'dismissed')
    .filter(
      ({ id, finding }) =>
        proven.has(id) || finding.exchangeIds?.some(cited => exchangeIds.has(cited)),
    )
    .map(({ id }) => id)
}

const counted = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`

/** What became of the answers in `lost`. One that the disk refuses to read now may still be there. */
function fateOf(lost: ReadonlyMap<string, BlobLost>): string {
  const refusals = [...lost.values()].flatMap(answer => {
    switch (answer.kind) {
      case 'blob_missing':
        return []
      case 'blob_unreadable':
        return [answer.code]
      default:
        return assertNever(answer)
    }
  })
  const gone = lost.size - refusals.length
  const fates = [
    `${counted(gone, 'stored answer was', 'stored answers were')} gone or damaged, as after a power cut.`,
    `${counted(refusals.length, 'stored answer', 'stored answers')} could not be read (${[...new Set(refusals)].join(', ')}).`,
  ]
  return fates.slice(gone > 0 ? 0 : 1, refusals.length > 0 ? 2 : 1).join(' ')
}

type Moment = 'went on' | 'ended'

interface Loss {
  readonly message: HiddenText
  readonly detail: {
    readonly answers: number
    readonly requests: number
    readonly findingIds: readonly string[]
  }
}

/** Which stored answers of the run are lost; `null`: none. The event loop goes on meanwhile. */
async function lossOf(session: DbSession, runId: string, moment: Moment): Promise<Loss | null> {
  session.flushNow()
  const x = tables.brokerExchanges
  const rows = session.db
    .select({ id: x.id, answer: x.bodyArtifactId, sent: x.reqBodyArtifactId })
    .from(x)
    .where(eq(x.runId, runId))
    .all()
  const ids = rows.flatMap(({ answer, sent }) => [answer, sent]).filter(id => id !== null)
  const lost = await inSlices(lostAmong(session, runId, new Set(ids)))
  if (lost.size === 0) return null
  const hit = rows.filter(({ answer, sent }) =>
    [answer, sent].some(id => id !== null && lost.has(id)),
  )
  const findingIds = findingsOn(session, runId, new Set(hit.map(({ id }) => id)))
  const answers = fateOf(lost)
  const requests = `Kovo takes them for missing in the ${counted(hit.length, 'recorded request', 'recorded requests')} that used them.`
  const findings =
    findingIds.length === 0
      ? ''
      : ` ${counted(findingIds.length, 'finding rests', 'findings rest')} on them and may not be shown again in full from the record. ` +
        `Test again before you rely on it: ${findingIds.join(', ')}.`
  return {
    // Numbers, error codes of the disk and ids of findings.
    message: hideSecrets(`When this scan ${moment}, ${answers} ${requests}${findings}`, []),
    detail: { answers: lost.size, requests: hit.length, findingIds },
  }
}

/** Says which stored answers of the run are lost, if any, before it goes on. */
export async function recordLostAnswers(session: DbSession, runId: string): Promise<void> {
  const loss = await lossOf(session, runId, 'went on')
  if (loss) session.event(runId, STORED_ANSWERS_LOST_EVENT, loss.message, { ...loss.detail })
  session.noteAnswersKnown(runId)
}

/** The report of a run that is over was written before the loss was known. */
function addToReport({ db }: DbSession, runId: string, gap: string): void {
  const { reports } = tables
  const report = db
    .select({ id: reports.id, body: reports.body })
    .from(reports)
    .where(eq(reports.runId, runId))
    .orderBy(desc(reports.version))
    .limit(1)
    .get()
  if (!report || report.body.gaps.includes(gap)) return
  const body = { ...report.body, gaps: [...report.body.gaps, gap] }
  db.update(reports).set({ body }).where(eq(reports.id, report.id)).run()
}

/** What is still to be done for the stored answers of runs that were cut off, or that ended before their files were on the disk. */
export class LostAnswers {
  private readonly looking = new Map<string, Promise<void>>()
  private readonly settling = new Map<string, Promise<void>>()
  private readonly session: DbSession

  constructor(session: DbSession) {
    this.session = session
  }

  /** {@link recordLostAnswers} once for a run that an earlier server left. `null`: what it has on record is known. */
  lookBeforeGoingOn(runId: string): Promise<void> | null {
    if (this.session.areAnswersKnown(runId)) return null
    return onceAtATime(this.looking, runId, () => recordLostAnswers(this.session, runId))
  }

  /** `end` ends the run at once. Its files are forced after that: by {@link settleEnd}, which the caller or the next wake starts. */
  endBeforeForcing<T>(runId: string, end: () => T): T {
    return this.session.endBeforeForcing(runId, end)
  }

  /** The runs that are over, and that {@link settleEnd} is still to be called for. */
  unsettledEnds(): string[] {
    return this.session.unsettledEnds().filter(runId => !this.settling.has(runId))
  }

  /** The run is over: its files are on the disk when this resolves, and what was lost is in its log and its report. */
  settleEnd(runId: string): Promise<void> {
    return onceAtATime(this.settling, runId, () => this.settle(runId))
  }

  private async settle(runId: string): Promise<void> {
    const { session } = this
    if (!session.unsettledEnds().includes(runId)) return
    await session.forceEndedRun(runId)
    const loss = session.areAnswersKnown(runId) ? null : await lossOf(session, runId, 'ended')
    const refusal = session.transaction(() => {
      // A run that was deleted meanwhile has nothing to say it in.
      if (loss && session.effectiveRunTenant(runId) !== null) {
        session.event(runId, STORED_ANSWERS_LOST_EVENT, loss.message, { ...loss.detail })
        addToReport(session, runId, loss.message)
        session.dbContext.forceAtCommit()
      }
      session.noteAnswersKnown(runId)
      return session.clearUnsettledEnd(runId)
    })
    if (refusal) throw refusal.error
  }
}

function onceAtATime(
  running: Map<string, Promise<void>>,
  runId: string,
  start: () => Promise<void>,
): Promise<void> {
  const known = running.get(runId)
  if (known) return known
  const started = start().finally(() => running.delete(runId))
  running.set(runId, started)
  return started
}
