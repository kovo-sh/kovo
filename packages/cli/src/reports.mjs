// @ts-check
// How a background job or a browser sign-in ended is a report: about one server, one start of this computer and one setup. Somebody reads
// it later, often much later. Whoever goes by such a report asks it three questions first, all of them here ({@link settleReport}):
//
// 1. Is it still about what is here now? One of another setup, or of a sandbox that Kovo has left or lost, is not (`setupId`); neither is
//    what could not be done before this computer restarted. Such a report decides nothing.
// 2. Does it hold something the user has to know, and nobody has said it? Then the answer of this command says it, once, also where the
//    report decides nothing any more ({@link forgetEnd}).
// 3. Is what it claims still so? The caller asks Kovo, Docker or the server (`isStill`), never the report.
//
// A report that decides nothing is forgotten, so nobody after this reads it. What the user did (`kovo lab down`, a yes that Kovo keeps) is no
// report: it lasts until they say something else.
import { isStop, readJob, takeEnd } from './background-job.mjs'
import { tellUnsaid } from './lab-news.mjs'
import { isInOtherServer, readSignInState, stopSignInListener } from './openrouter-signin.mjs'
import { isOfEarlierBoot } from './process-identity.mjs'
import { aboutNow, isOfOther } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./background-job.mjs').JobRecord} JobRecord
 * @typedef {import('./background-job.mjs').FinishedRecord} FinishedRecord
 * @typedef {import('./openrouter-signin.mjs').SavedProfile} SavedProfile
 * @typedef {{ platform: NodeJS.Platform }} BootCtx
 * @typedef {{ bootId: (ctx: any) => Promise<string> }} BootPort
 * @typedef {{ setupId?: string, boot: () => Promise<string | null> }} Here what a report has to be about. `boot`: this start
 *   of the computer, where a record names that apart from its process
 * @typedef {{ kind: 'job', name: string } | { kind: 'sign_in' }} ReportOf
 * @typedef {{ kind: 'none' } | { kind: 'counts' } | { kind: 'past' } | { kind: 'over', record: FinishedRecord | null }} Settled `none`:
 *   there is no report, or the work goes on; `counts`: it is there for who acts on it; `past`: it was about something else, and is
 *   forgotten; `over`: what it claims is not so any more, or the caller finds that out itself, and it is forgotten. `record`: of a job
 */

/** The browser sign-in that has saved its key in the server. @type {ReportOf} */
export const SIGN_IN = Object.freeze({ kind: 'sign_in' })
/** @param {string} name @returns {ReportOf} */
export const jobReport = name => ({ kind: 'job', name })

/** For a report whose claim the caller does not go by: it looks itself. */
export const never = async () => false
/** For a report whose claim is asked about later, by who goes by it. */
export const later = async () => true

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
  if (isOfOther(record, here)) return true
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
 * Forget the end of job `name` that `which` accepts. What it has to tell the user, and nobody has said, is in the answer of this command.
 * @param {{ now: () => number } & Parameters<typeof tellUnsaid>[0]} ctx @param {string} home @param {string} name
 * @param {Parameters<typeof takeEnd>[3]} which
 */
export function forgetEnd(ctx, home, name, which) {
  const left = takeEnd(home, name, ctx.now(), which)
  if (left?.kind === 'finished') tellUnsaid(ctx, left.result)
  return left
}

/**
 * The three questions. The one way a report is read by who goes by it: afterwards it is there only if it counts.
 * @param {BootCtx & Parameters<typeof forgetEnd>[0]} ctx @param {string} home @param {ReportOf} of
 * @param {BootPort} deps
 * @param {(claim: any) => Promise<boolean>} isStill asked about a report that something was done: whether that is so now. Gets the profile
 *   that a sign-in saved, or the result of a job
 * @returns {Promise<Settled>}
 */
export async function settleReport(ctx, home, of, deps, isStill) {
  if (of.kind === 'sign_in') {
    const state = readSignInState(home)
    if (state?.kind !== 'saved') return { kind: 'none' }
    const isOld = isInOtherServer(home, state)
    if (!isOld && (await isStill(state.profile))) return { kind: 'counts' }
    stopSignInListener(home)
    return isOld ? { kind: 'past' } : { kind: 'over', record: null }
  }
  const record = readJob(home, of.name)
  if (record === null) return { kind: 'none' }
  const forget = () => forgetEnd(ctx, home, of.name, (_end, now) => now.startedAt === record.startedAt)
  // One at work is no end: `takeEnd` leaves it alone.
  if (await isPast(record, { ...aboutNow(home), boot: bootOnce(ctx, deps) })) return { kind: forget() === null ? 'none' : 'past' }
  if (record.kind !== 'finished') return { kind: 'none' }
  if (record.result.kind !== 'ready' || (await isStill(record.result))) return { kind: 'counts' }
  return forget() === null ? { kind: 'none' } : { kind: 'over', record }
}
