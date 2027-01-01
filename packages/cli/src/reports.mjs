// @ts-check
// How a background job or a browser sign-in ended is a report: about one server, one start of this computer and one setup. Somebody reads
// it later, often much later. Whoever goes by such a report asks it three questions first, all of them here ({@link settleReport}):
//
// 1. Is it still about what is here now? One of another setup, or of a sandbox that Kovo has left or lost, is not (`setupId`); neither is
//    what could not be done before this computer restarted. Such a report decides nothing.
// 2. Does it hold something the user has to know, and nobody has said it? While it is so, it is said as it stands ({@link sayEnd}). Else
//    another start takes its place and looks for itself, so only what happened is said, as something of before ({@link forgetEnd}).
// 3. Is what it claims still so? The caller asks Kovo, Docker or the server (`isStill`), never the report. There are three answers: who was
//    asked may not have said it. Then the report counts as it did.
//
// A report that decides nothing is forgotten, so nobody after this reads it. What the user did (`kovo lab down`, a yes that Kovo keeps) is no
// report: it lasts until they say something else.
import { isStop, readJob, takeEnd } from './background-job.mjs'
import { newsOf, tellLabNews, tellPast } from './lab-news.mjs'
import { isInOtherServer, readSignInState, stopSignInListener } from './openrouter-signin.mjs'
import { isOfEarlierBoot } from './process-identity.mjs'
import { aboutNow, isOfOther } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./background-job.mjs').JobRecord} JobRecord
 * @typedef {import('./openrouter-signin.mjs').SavedProfile} SavedProfile
 * @typedef {{ platform: NodeJS.Platform }} BootCtx
 * @typedef {{ bootId: (ctx: any) => Promise<string> }} BootPort
 * @typedef {{ setup: { setupId?: string } | null, boot: () => Promise<string | null> }} Here what a report has to be about. `setup`: null
 *   while nobody knows which one is here (`aboutNow`); `boot`: this start of the computer, where a record names that apart from its process
 * @typedef {{ kind: 'job', name: string } | { kind: 'sign_in' }} ReportOf
 * @typedef {{ kind: 'none' } | { kind: 'counts' } | { kind: 'past' } | { kind: 'over' }} Settled `none`:
 *   there is no report, or the work goes on; `counts`: it is there for who acts on it; `past`: it was about something else, and is
 *   forgotten; `over`: what it claims is not so any more, and it is forgotten
 * @typedef {'yes' | 'no' | 'not_known'} Still is what a report claims so now? `not_known`: who was asked did not say it
 */

/** The browser sign-in that has saved its key in the server. @type {ReportOf} */
export const SIGN_IN = Object.freeze({ kind: 'sign_in' })
/** @param {string} name @returns {ReportOf} */
export const jobReport = name => ({ kind: 'job', name })

/** For a report whose claim is asked about later, by who goes by it. @returns {Promise<Still>} */
export const askedLater = async () => 'not_known'

/**
 * This start of the computer, for the record of a job that failed. On Linux every record names it already (`identity`).
 * @param {BootCtx} ctx @param {BootPort} deps @returns {Promise<string | null>} null too when the system does not say
 */
export async function bootNow(ctx, deps) {
  if (ctx.platform === 'linux') return null
  try {
    return await deps.bootId(ctx)
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/** One look: the computer does not restart under this process. @param {BootCtx} ctx @param {BootPort} deps @returns {() => Promise<string | null>} */
export function bootOnce(ctx, deps) {
  /** @type {Promise<string | null> | null} */
  let boot = null
  return () => (boot ??= bootNow(ctx, deps))
}

/**
 * Question 1, for the end of a job. What was done outlasts a restart of the computer; what could not be done is tried again after one. A lab
 * that was made ready belongs to no setup: only Docker knows whether it runs here. A killed job is started again by who finds it. What the
 * user did is never past.
 * @param {JobRecord} record @param {Here} here
 */
export async function isPast(record, here) {
  if (isByUser(record)) return false
  const isReady = record.kind === 'finished' && record.result.kind === 'ready'
  if (isReady && 'repo' in record.task) return false
  if (isOfOther(record, here.setup)) return true
  if (isReady || record.kind !== 'finished') return false
  if (isOfEarlierBoot(record.identity)) return true
  const now = typeof record.boot === 'string' ? await here.boot() : null
  return now !== null && now !== record.boot
}

/** What the user did, and no report: they stopped that lab, or said yes to a start that Kovo has to ask about first. @param {JobRecord} record */
const isByUser = record =>
  record.kind === 'finished' && (isStop({ kind: 'finished', result: record.result }) ||
    (record.result.kind === 'error' && record.result.status !== undefined && 'repo' in record.task && Boolean(record.task.sameApp)))

/**
 * Forget the end of job `name` that `which` accepts: it is not so any more. What happened then, and nobody has said, is in the answer of
 * this command. @param {{ now: () => number } & Parameters<typeof tellPast>[0]} ctx @param {string} home @param {string} name
 * @param {Parameters<typeof takeEnd>[3]} which
 */
export function forgetEnd(ctx, home, name, which) {
  const left = takeEnd(home, name, ctx.now(), which)
  if (left?.kind === 'finished') tellPast(ctx, left.result)
  return left
}

/**
 * The caller has seen that what job `name` was for is so now: all that its end has to say is about what is here, and is said as it stands.
 * A failure is not so any more.
 * @param {Parameters<typeof forgetEnd>[0]} ctx @param {string} home @param {string} name
 * @param {(note: string | null) => void} tell gets what a start has to say of itself
 */
export function sayEnd(ctx, home, name, tell) {
  const left = takeEnd(home, name, ctx.now(), () => true)
  if (left?.kind !== 'finished') return
  const { result } = left
  if (result.kind !== 'ready') return tellPast(ctx, result)
  tellLabNews(ctx, newsOf(result))
  if ('note' in result) tell(result.note)
}

/**
 * The three questions. The one way a report is read by who goes by it: afterwards it is there only if it counts.
 * @param {BootCtx & Parameters<typeof forgetEnd>[0]} ctx @param {string} home @param {ReportOf} of
 * @param {BootPort} deps
 * @param {(claim: any) => Promise<Still>} isStill asked about a report that something was done: whether that is so now. Gets the profile
 *   that a sign-in saved, or the result of a job
 * @returns {Promise<Settled>}
 */
export async function settleReport(ctx, home, of, deps, isStill) {
  if (of.kind === 'sign_in') {
    const state = readSignInState(home)
    if (state?.kind !== 'saved') return { kind: 'none' }
    const isOld = isInOtherServer(home, state)
    if (!isOld && (await isStill(state.profile)) !== 'no') return { kind: 'counts' }
    stopSignInListener(home)
    return { kind: isOld ? 'past' : 'over' }
  }
  const record = readJob(home, of.name)
  if (record === null) return { kind: 'none' }
  const forget = () => forgetEnd(ctx, home, of.name, (_end, now) => now.startedAt === record.startedAt)
  // One at work is no end: `takeEnd` leaves it alone.
  if (await isPast(record, { setup: aboutNow(home), boot: bootOnce(ctx, deps) })) return { kind: forget() === null ? 'none' : 'past' }
  if (record.kind !== 'finished') return { kind: 'none' }
  if (record.result.kind !== 'ready' || (await isStill(record.result)) !== 'no') return { kind: 'counts' }
  return { kind: forget() === null ? 'none' : 'over' }
}
