/**
 * Before a scan goes on, what it has on record is looked at: a stored answer whose file is gone or damaged, as after a power cut, is
 * named in the log of the run and as a gap of its report. Every reader takes such an answer for missing (`readBlobFile`), and a
 * finding keeps its confirmation: that rests on its sealed snapshot, which is in the database with the bodies it cites. What is
 * lost is the record to show the finding again from, so the user is told which ones to test again.
 */
import { eq } from 'drizzle-orm'
import { isActiveFinding } from '../../../report-summary.ts'
import { inSlices } from '../../core/async/sliced-steps.ts'
import * as tables from '../schema.ts'
import { BlobMissingError } from '../store-session-artifacts.ts'
import type { DbSession } from '../store-session.ts'

/** Run event: stored answers were lost when the scan was taken up (`{ answers, requests, findingIds }`). The report names it as a gap. */
export const STORED_ANSWERS_LOST_EVENT = 'run.stored_answers_lost'

/** Reads every blob that `ids` name, one per step. */
function* lostAmong(
  session: DbSession,
  runId: string,
  ids: ReadonlySet<string>,
): Generator<void, ReadonlySet<string>> {
  const lost = new Set<string>()
  for (const id of ids) {
    try {
      session.readBlobBytes(id, runId)
    } catch (error) {
      // A file that the disk refuses to read is as lost as one that is not there.
      const isRefused = (error as NodeJS.ErrnoException).syscall !== undefined
      if (!isRefused && !(error instanceof BlobMissingError)) throw error
      lost.add(id)
    }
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

/** Says which stored answers of the run are lost, if any. The event loop goes on meanwhile. */
export async function recordLostAnswers(session: DbSession, runId: string): Promise<void> {
  session.flushNow()
  const x = tables.brokerExchanges
  const rows = session.db
    .select({ id: x.id, answer: x.bodyArtifactId, sent: x.reqBodyArtifactId })
    .from(x)
    .where(eq(x.runId, runId))
    .all()
  const ids = rows.flatMap(({ answer, sent }) => [answer, sent]).filter(id => id !== null)
  const lost = await inSlices(lostAmong(session, runId, new Set(ids)))
  if (lost.size === 0) return
  const hit = rows.filter(({ answer, sent }) =>
    [answer, sent].some(id => id !== null && lost.has(id)),
  )
  const findingIds = findingsOn(session, runId, new Set(hit.map(({ id }) => id)))
  const answers = `${counted(lost.size, 'stored answer was', 'stored answers were')} gone or damaged, as after a power cut.`
  const requests = `Kovo takes them for missing in the ${counted(hit.length, 'recorded request', 'recorded requests')} that used them.`
  const findings =
    findingIds.length === 0
      ? ''
      : ` ${counted(findingIds.length, 'finding rests', 'findings rest')} on them and may not be shown again in full from the record. ` +
        `Test again before you rely on it: ${findingIds.join(', ')}.`
  session.event(
    runId,
    STORED_ANSWERS_LOST_EVENT,
    `When this scan went on, ${answers} ${requests}${findings}`,
    { answers: lost.size, requests: hit.length, findingIds },
  )
}
