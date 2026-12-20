/**
 * kovo-dispatch sign-off wiring (scripts/pending-signoffs.mts): a job declaring the design-jam room it serves
 * (`originRoom` + `milestoneId` on a DAG job or the DAG manifest object, `--origin-room` / `--milestone-id` on a
 * single job) registers a pending sign-off at launch and turns it `SIGNOFF_DUE` once every implement branch of that
 * milestone landed on the mainline (git wire fact: `branchLandedOnMainline` against the launch base sha).
 *
 * Both fields are declared together or not at all (a room without a milestone has no ledger key); a non-string or
 * blank value fails the parse closed (the preflight reports it as `DAG_INVALID` / `ARGV_INVALID`).
 */
import {
  markSignoffDue,
  pendingSignoffsPath,
  registerPendingSignoff,
  signoffDueLine,
} from '../pending-signoffs.mts'
import { branchLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'

export const ORIGIN_ROOM_FLAG = '--origin-room'
export const MILESTONE_ID_FLAG = '--milestone-id'
export const SIGNOFF_ORIGIN_KEYS = ['originRoom', 'milestoneId'] as const
const PRE = '[kovo-dispatch]'

type UsageErrorCtor = new (message: string) => Error
export type SignoffOriginFields =
  | Record<string, never>
  | { readonly originRoom: string; readonly milestoneId: string }

const blank = (v: unknown): boolean => typeof v !== 'string' || !v.trim()

/** Validate a raw job / manifest object's `originRoom` + `milestoneId` pair -> the normalized fields (or none). */
export function signoffOriginFields(
  raw: { readonly originRoom?: unknown; readonly milestoneId?: unknown },
  where: string,
  UsageError: UsageErrorCtor,
): SignoffOriginFields {
  const { originRoom, milestoneId } = raw
  if (originRoom === undefined && milestoneId === undefined) return {}
  for (const [key, v] of [
    ['originRoom', originRoom],
    ['milestoneId', milestoneId],
  ] as const) {
    if (v === undefined)
      throw new UsageError(
        `${where}: originRoom and milestoneId must be declared together (${key} missing)`,
      )
    if (blank(v)) throw new UsageError(`${where}: ${key} must be a non-empty string`)
  }
  return { originRoom: String(originRoom).trim(), milestoneId: String(milestoneId).trim() }
}

interface DagJobNode {
  job?: { originRoom?: string; milestoneId?: string } | null
}

/** Apply the manifest object's pair to every DAG job that declares none of its own (in place; parse-time only). */
export function applyDagSignoffOrigin(
  nodes: readonly DagJobNode[],
  manifest: { readonly originRoom?: unknown; readonly milestoneId?: unknown },
  UsageError: UsageErrorCtor,
): void {
  const top = signoffOriginFields(manifest, '--dag manifest', UsageError)
  if (!('originRoom' in top)) return
  for (const n of nodes) if (n.job && n.job.originRoom === undefined) n.job = { ...n.job, ...top }
}

/** `--append` nodes never register (the launching run owns the ledger row): declaring the pair there fails closed. */
export function rejectAppendSignoffOrigin(
  entries: readonly unknown[],
  manifest: { readonly originRoom?: unknown; readonly milestoneId?: unknown },
  UsageError: UsageErrorCtor,
): void {
  const declares = (o: unknown): boolean =>
    typeof o === 'object' &&
    o !== null &&
    SIGNOFF_ORIGIN_KEYS.some(k => (o as Record<string, unknown>)[k] !== undefined)
  if (declares(manifest) || entries.some(declares)) {
    throw new UsageError(
      '--append: originRoom / milestoneId are not supported on appended nodes (declare them on the launching --dag)',
    )
  }
}

export interface SignoffJob {
  readonly stream: string
  readonly mode: string
  readonly originRoom?: string
  readonly milestoneId?: string
}
interface Group {
  readonly originRoom: string
  readonly milestoneId: string
  readonly branches: string[]
}
export interface DispatchSignoffs {
  /** Register every declared milestone (once; before any worker spawns). Ledger failures propagate (fail closed). */
  launch(at: { readonly runId: string | null; readonly baseSha: string }): void
  /** After the run (and any promotion): mark due the milestones whose implement branches all landed. */
  settle(at: { readonly repoRoot: string }): void
}

export function createDispatchSignoffs(
  jobs: readonly SignoffJob[],
  {
    env,
    say,
    now = () => new Date().toISOString(),
  }: {
    env: Readonly<Record<string, string | undefined>>
    say: (line: string) => void
    now?: () => string
  },
): DispatchSignoffs {
  const groups = new Map<string, Group>()
  for (const j of jobs) {
    if (j.originRoom === undefined || j.milestoneId === undefined) continue
    const key = JSON.stringify([j.originRoom, j.milestoneId])
    const g = groups.get(key) ?? {
      originRoom: j.originRoom,
      milestoneId: j.milestoneId,
      branches: [],
    }
    if (j.mode === 'implement') g.branches.push(`${STREAM_BRANCH_PREFIX}${j.stream}`)
    groups.set(key, g)
  }
  const file = pendingSignoffsPath(env)
  let launched: { readonly runId: string | null; readonly baseSha: string } | null = null
  return {
    launch(at) {
      if (launched || groups.size === 0) return
      launched = at
      for (const g of groups.values()) {
        const r = registerPendingSignoff(
          {
            originRoom: g.originRoom,
            milestoneId: g.milestoneId,
            expectedBranches: g.branches,
            dagRunIds: at.runId === null ? [] : [at.runId],
            baseSha: at.baseSha,
            note: null,
            now: now(),
          },
          file,
        )
        say(
          `${PRE} SIGNOFF_REGISTERED room=${g.originRoom} milestone=${g.milestoneId} action=${r.action} ` +
            `branches=${g.branches.join(',')}`,
        )
      }
    },
    settle({ repoRoot }) {
      if (!launched) return
      const { runId, baseSha } = launched
      for (const g of groups.values()) {
        const where = `room=${g.originRoom} milestone=${g.milestoneId}`
        if (g.branches.length === 0) continue // no implement job: nothing lands, the room signs off by hand
        const landings = g.branches.map(branch => ({
          branch,
          landing: branchLandedOnMainline({ repoRoot, branch, baseSha }),
        }))
        const unlanded = landings.filter(l => l.landing.kind !== 'landed').map(l => l.branch)
        if (unlanded.length) {
          say(`${PRE} SIGNOFF_PENDING ${where} unlanded=${unlanded.join(',')}`)
          continue
        }
        const shas = landings.flatMap(l => (l.landing.kind === 'landed' ? [l.landing.tip] : []))
        try {
          const input = { originRoom: g.originRoom, milestoneId: g.milestoneId, landedShas: shas }
          const due = markSignoffDue(
            { ...input, dagRunIds: runId === null ? [] : [runId], now: now() },
            file,
          )
          for (const r of due) say(`${PRE} ${signoffDueLine(r)}`)
        } catch (err) {
          // The work already landed: the run's exit stands; `pending-signoffs.mts overdue --check-git` re-derives it.
          say(`${PRE} SIGNOFF_LEDGER_FAILED ${where} error=${JSON.stringify(String(err))}`)
        }
      }
    },
  }
}
