/**
 * The note on a merge-train ticket that a process is landing it right now (merge-train-noted-landing.mts writes and ends
 * it). A noted ticket is a claimed one: `in_flight`, claimed by the landing process, so every queue writer that leaves
 * claims alone (claim pass, orphan sweep, re-slice, same-SHA dedup) leaves it alone. The note adds what a claim does not
 * say: the head is past its checks and its push may be running, so a drop, a hold or a new head can no longer stop it.
 * Those are refused (`refuseWhileLanding`) until the landing ended.
 *
 * `before` is the claim the ticket had: what it goes back to when nothing landed. A note whose owner died (pid, start
 * time, boot id) ends the same way at the next read of the queue (merge-train-queue-store.mts `readQueue`), so it never
 * blocks a ticket, and the ticket's own crash recovery starts from where it stood.
 */
import { type BootIdentity, bootIdentity, ownerAlive } from './boot-safe-lock.mts'

/** The ticket fields a claim writes. */
interface ClaimFields {
  state: 'queued' | 'in_flight' | 'landed' | 'failed' | 'superseded'
  claimedBy?: number | null
  claimOwner?: unknown
  claimedAt?: string | null
  updatedAt: string
}
const CLAIM_FIELDS = [
  'state',
  'claimedBy',
  'claimOwner',
  'claimedAt',
  'updatedAt',
] as const satisfies readonly (keyof ClaimFields)[]

export interface LandingNote {
  /** The head being landed. */
  readonly sha: string
  readonly pid: number
  readonly owner: BootIdentity
  readonly since: string
  readonly before: Partial<ClaimFields>
}

interface NotedTicket extends ClaimFields {
  branch: string
  sha: string
  landingBy?: LandingNote
}

/** Who is landing `e`'s current head, or null. */
export function landingNoteOf(e: NotedTicket): LandingNote | null {
  const note = e.landingBy
  return note && e.state === 'in_flight' && note.sha === e.sha ? note : null
}

/** Is another process than this one landing `e`? */
export const landedByAnother = (e: NotedTicket): boolean => {
  const note = landingNoteOf(e)
  return note !== null && note.pid !== process.pid
}

export const landingLine = (e: NotedTicket, note: LandingNote): string =>
  `${e.branch} is being landed at ${note.sha.slice(0, 12)} by pid ${note.pid} since ${note.since}`

/** Note that this process lands `e` at its current head. A note it already holds stands. */
export function noteLanding(e: NotedTicket, at: string): void {
  if (landingNoteOf(e)) return
  const before = Object.fromEntries(CLAIM_FIELDS.filter(k => k in e).map(k => [k, e[k]]))
  const owner = bootIdentity(process.pid)
  e.landingBy = { sha: e.sha, pid: process.pid, owner, since: at, before }
  Object.assign(e, { state: 'in_flight', claimedBy: process.pid, claimOwner: owner })
  Object.assign(e, { claimedAt: at, updatedAt: at })
}

/** Nothing landed: `e` stands again as it did before the note. */
export function takeBackNote(e: NotedTicket): void {
  const note = landingNoteOf(e)
  delete e.landingBy
  if (!note) return
  for (const k of CLAIM_FIELDS) delete (e as Partial<ClaimFields>)[k]
  Object.assign(e, note.before)
}

/** Does `e` carry a note whose owner is no longer the process that wrote it? */
export const noteOutlivedOwner = (e: NotedTicket): boolean =>
  e.landingBy !== undefined && !ownerAlive(e.landingBy.pid, e.landingBy.owner)

/** `code` of a `TicketBeingLanded`: transient like a busy queue lock, the same request is taken once the landing ended. */
export const TICKET_BEING_LANDED = 'ETICKETBEINGLANDED'

/** Throws when `e` is being landed: `request` came too late to stop it, and would be lost if it were accepted. */
export function refuseWhileLanding(e: NotedTicket | undefined, request: string): void {
  const note = e && landingNoteOf(e)
  if (!note) return
  const why = `${request} refused: ${landingLine(e, note)}; nothing changed, ask again when it ended`
  throw Object.assign(new Error(why), { code: TICKET_BEING_LANDED })
}
