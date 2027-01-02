/**
 * Tickets the dispatcher refuses. Its parser answers for a whole wave, so one refused ticket would stop every other one
 * in each round. After a refused wave each job is checked alone with the same parser (about 2 seconds each, so never
 * before); the refused tickets are named and left out, and the others are planned and checked once more.
 *
 * A refused ticket is not planned again until its content changes: its files, brief, priority, kernel permission or
 * approved wave plan. This is kept in memory only, so a new drainer process asks the parser once more.
 */
import type { WaveReadyJob } from '../wave-ledger.mts'
import type { BacklogItem } from './coord-backlog.mts'
import {
  type BriefLintSkip,
  dispatchedBrief,
  formatSkips,
  type RepeatPatchSkipped,
} from './coord-backlog-drainer-brief.mts'
import { checkWave, type planWave, waveItem } from './coord-backlog-drainer.mts'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'

type Plan = Awaited<ReturnType<typeof planWave>>
type Wave = Extract<Plan, { status: 'planned' }>['wave']
type Keep = (id: string) => boolean

/** What a refusal was about. `updatedAt` is no part of it: filing the same ticket again changes nothing. */
const contentOf = (item: BacklogItem, ready: WaveReadyJob | undefined): string =>
  JSON.stringify([
    ...[item.files, item.priority, item.allowKernel === true, item.briefPath ?? null],
    ...[dispatchedBrief(item), ready?.job ?? null],
  ])

const byStream = (ready: readonly WaveReadyJob[]) => new Map(ready.map(job => [job.stream, job]))

/** The wave with only the job of `stream`. */
const alone = (wave: Wave, stream: string): Wave => ({
  ...wave,
  manifest: { ...wave.manifest, jobs: wave.manifest.jobs.filter(job => job.stream === stream) },
})

const skipsOf = (lint: BriefLintSkip[], patch: RepeatPatchSkipped) => ({
  ...(lint.length ? { skippedBriefLint: lint } : {}),
  ...(patch.count ? { repeatPatchSkipped: patch } : {}),
})

export function refusedTickets(
  repoDir: string,
  env: Parameters<typeof checkWave>[1],
  emit: (event: object, line: string) => unknown,
) {
  const refused = new Map<string, string>()
  /** Only the parser's own refusal is about a ticket; any other error still ends the round. */
  const refusalOf = (wave: Wave): KovoDispatchUsageError | null => {
    try {
      checkWave(wave, env, repoDir)
      return null
    } catch (err) {
      if (err instanceof KovoDispatchUsageError) return err
      throw err
    }
  }
  return {
    holds: (id: string): boolean => refused.has(id),

    /** Forgets each refused ticket that is gone or whose content changed. */
    refresh(rows: readonly BacklogItem[], ready: readonly WaveReadyJob[]): void {
      if (refused.size === 0) return
      const jobs = byStream(ready)
      const items = new Map(rows.map(row => [row.id, row]))
      for (const [id, content] of refused) {
        const job = jobs.get(id)
        const item = job ? waveItem(job, repoDir) : items.get(id)
        if (!item || contentOf(item, job) !== content) refused.delete(id)
      }
    },

    /**
     * The plan of the tickets that `keep` lets through, without the refused ones. The others are planned anew, not cut
     * out: the wave's folder, pool and shares follow from the tickets in it.
     */
    async admit(keep: Keep, planOf: (keep: Keep) => Promise<Plan>): Promise<Plan> {
      const plan = await planOf(keep)
      if (plan.status !== 'planned') return plan
      const { wave } = plan
      const whole = refusalOf(wave)
      if (whole === null) return plan
      const jobs = byStream(wave.launches?.claims ?? [])
      const skips = wave.items.flatMap((item): BriefLintSkip[] => {
        const refusal = refusalOf(alone(wave, item.id))
        if (refusal === null) return []
        refused.set(item.id, contentOf(item, jobs.get(item.id)))
        const file = item.briefPath ?? `<generated ${item.id}.md>`
        return [{ id: item.id, file, reason: refusal.message }]
      })
      if (skips.length === 0) throw whole // no single ticket is at fault
      emit(
        { status: 'dispatch-refused', dispatchRefused: skips },
        `dispatch-refused ${formatSkips(skips)}`,
      )
      const { skippedBriefLint, repeatPatchSkipped } = wave
      const left = new Set(wave.items.map(item => item.id).filter(id => !refused.has(id)))
      if (left.size === 0)
        return {
          ...{ status: 'blocked', reason: 'no-eligible-items' },
          ...skipsOf(skippedBriefLint, repeatPatchSkipped),
        }
      const rest = await planOf(id => left.has(id))
      if (rest.status !== 'planned') return rest
      checkWave(rest.wave, env, repoDir)
      return { ...rest, wave: { ...rest.wave, skippedBriefLint, repeatPatchSkipped } }
    },
  }
}
