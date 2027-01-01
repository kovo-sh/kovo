/**
 * What a run got of private copies of its lab (`layer: app`), for the report the `kovo` command writes into the app's folder
 * (`packages/cli/src/run-export.mjs`). Read from the run's own events: one per checkout of a fork, one per reason why there
 * was no copy (`run-fork-launch-log.ts`).
 */
import { and, asc, eq, inArray } from 'drizzle-orm'
import { installedLabOf, isLabCopyFork } from '../../core/ports/universe-dial.ts'
import { runPrimaryOriginOf } from '../../orchestration/run-egress-seal.ts'
import { LAB_COPY_PRECONDITION } from '../../orchestration/run-fork-launch-log.ts'
import { labRunAttachScope } from '../../runtime/lab/lab-fork-adapter-attach.ts'
import { LAB_STANDS_STILL, LAB_STOOD_STILL } from '../../runtime/lab/lab-copy-standstill.ts'
import { LAB_COPIES_LOST } from '../../runtime/lab/lab-fork-adapter-installed.ts'
import { events } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'

export type RunLabCopies =
  /** `refusals`: why others could not be had, each a sentence without its period. */
  | { readonly kind: 'used'; readonly copies: number; readonly refusals: readonly string[] }
  /** As `used`, until the run lost its copies for good, which `reason` says: its later tests were on the lab itself. */
  | {
      readonly kind: 'lost'
      readonly copies: number
      readonly reason: string
      readonly refusals: readonly string[]
    }
  | { readonly kind: 'refused'; readonly refusals: readonly string[] }
  /** Copies of the run's target could be had, and nothing took one. */
  | { readonly kind: 'not_asked' }
  /** This server makes no copy of the run's target. */
  | { readonly kind: 'not_offered' }

/** What a run's lab stood still for its private copies, whatever came of them. */
export type RunLabStandstill =
  | { readonly kind: 'never' }
  /** It does now. */
  | { readonly kind: 'now' }
  /** `ms`: all its times together. */
  | { readonly kind: 'over'; readonly ms: number }
  /** The helper or the server went away in the middle of one. */
  | { readonly kind: 'not_known' }

export function runLabStandstill(db: Store, runId: string): RunLabStandstill {
  const kinds = [LAB_STANDS_STILL, LAB_STOOD_STILL, 'run.resumed']
  const rows = db.db
    .select({ kind: events.kind, detail: events.detail })
    .from(events)
    .where(and(eq(events.runId, runId), inArray(events.kind, kinds)))
    .orderBy(asc(events.id))
    .all()
  let ms = 0
  let times = 0
  let isStill = false
  let isKnown = true
  for (const { kind, detail } of rows) {
    if (kind === LAB_STANDS_STILL) {
      times += 1
      isStill = true
      continue
    }
    const { stoodMs } = detail as Readonly<Record<string, unknown>>
    if (kind === LAB_STOOD_STILL && typeof stoodMs === 'number') ms += stoodMs
    // A server that went away in the middle wrote no end. Its run goes on with another one.
    else if (kind === LAB_STOOD_STILL || isStill) isKnown = false
    isStill = false
  }
  if (times === 0) return { kind: 'never' }
  if (isStill) return { kind: 'now' }
  return isKnown ? { kind: 'over', ms } : { kind: 'not_known' }
}

export function runLabCopies(db: Store, run: ReturnType<Store['run']>): RunLabCopies {
  const origin = runPrimaryOriginOf(run)
  // The gate copies nothing else.
  if (installedLabOf(origin) === null) return { kind: 'not_offered' }
  const rows = db.db
    .select({ kind: events.kind, message: events.message, detail: events.detail })
    .from(events)
    .where(
      and(
        eq(events.runId, run.id),
        inArray(events.kind, [
          ...['fork_checkout.settled', 'coverage.precondition_unmet'],
          LAB_COPIES_LOST,
        ]),
      ),
    )
    .orderBy(asc(events.id))
    .all()
  const copies = new Set<string>()
  const refusals = new Set<string>()
  let lost: string | null = null
  for (const { kind, message, detail } of rows) {
    const { forkId, precondition } = detail as Readonly<Record<string, unknown>>
    if (kind === 'fork_checkout.settled') {
      if (typeof forkId === 'string' && isLabCopyFork(forkId)) copies.add(forkId)
    } else if (kind === LAB_COPIES_LOST) lost = message
    else if (precondition === LAB_COPY_PRECONDITION) refusals.add(message)
  }
  if (copies.size > 0 && lost !== null) {
    const others = [...refusals].filter(refusal => refusal !== lost)
    return { kind: 'lost', copies: copies.size, reason: lost, refusals: others }
  }
  if (copies.size > 0) return { kind: 'used', copies: copies.size, refusals: [...refusals] }
  if (refusals.size > 0) return { kind: 'refused', refusals: [...refusals] }
  const { kind } = labRunAttachScope(false, origin)
  return { kind: kind === 'installed_lab' ? 'not_asked' : 'not_offered' }
}
