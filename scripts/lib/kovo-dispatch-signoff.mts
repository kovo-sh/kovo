/**
 * kovo-dispatch sign-off wiring (scripts/pending-signoffs.mts): a job declaring the design-jam room it serves
 * (`originRoom` + `milestoneId` on a DAG job or the DAG manifest object, `--origin-room` / `--milestone-id` on a
 * single job) registers a pending sign-off at launch and turns it `SIGNOFF_DUE` once every implement branch of that
 * milestone landed on the mainline (git wire fact: `branchLandedOnMainline` against the launch base sha).
 *
 * Both fields are declared together or not at all (a room without a milestone has no ledger key); a non-string or
 * blank value fails the parse closed (the preflight reports it as `DAG_INVALID` / `ARGV_INVALID`).
 *
 * A brief whose heading cites a Design-Jam authority (`` `DESIGN-JAM-<ID>: <opt>` ``, `designJamAuthority`) MUST
 * declare the pair: otherwise the jam never learns its implement branches landed. The parse fails closed with
 * `SIGNOFF_ORIGIN_MISSING` (exit 2, pre-spawn); briefs without that heading stay ad-hoc and never need it.
 *
 * Read-only Opus 5.6 audits (`recordAuditDeliveries`) land nothing, so they never enter the milestone path: each
 * clean delivery is recorded in the same ledger and stays `overdue` until `pending-signoffs.mts verify-audit`.
 */
import { designJamAuthority } from './cutover-manifest-check.mts'
import {
  markSignoffDue,
  pendingSignoffsPath,
  recordAuditDelivery,
  registerPendingSignoff,
  signoffDueLine,
} from '../pending-signoffs.mts'
import { OPUS_CYBER_56_MODEL, OPUS_CYBER_MODEL } from './dispatch-cyber-env.mts'
import { branchLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import { OPUS56_MODEL } from './kovo-dispatch-escalation.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'

export const ORIGIN_ROOM_FLAG = '--origin-room'
export const MILESTONE_ID_FLAG = '--milestone-id'
export const SIGNOFF_ORIGIN_KEYS = ['originRoom', 'milestoneId'] as const
const PRE = '[kovo-dispatch]'
export const SIGNOFF_ORIGIN_MISSING = 'SIGNOFF_ORIGIN_MISSING'
export const SIGNOFF_ORIGIN_FIX_HINT =
  `A brief citing a \`DESIGN-JAM-<ID>: <opt>\` heading serves a jam milestone: pass ${ORIGIN_ROOM_FLAG} <room> ` +
  `${MILESTONE_ID_FLAG} <milestone> (single --stream job), or set "originRoom" + "milestoneId" on the --dag ` +
  'manifest object (every job) or on the job itself.'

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

interface JamJob {
  readonly stream: string
  readonly promptFile: string
  readonly originRoom?: string
  readonly milestoneId?: string
}
type ReadFile = (path: string) => string

/**
 * The jobs whose brief cites a Design-Jam authority heading but which carry no `originRoom` + `milestoneId` pair.
 * An unreadable brief is skipped here: the preflight reports it as `PROMPT_FILE_UNREADABLE` (and the plan re-reads
 * it fail-closed).
 */
function jamJobsMissingOrigin<J extends JamJob>(
  jobs: readonly J[],
  readFile: ReadFile,
): { job: J; authority: string }[] {
  return jobs.flatMap(job => {
    if (job.originRoom !== undefined && job.milestoneId !== undefined) return []
    let brief: string
    try {
      brief = readFile(job.promptFile)
    } catch {
      return [] // PROMPT_FILE_UNREADABLE owns this bounce (kovo-dispatch-preflight.mts)
    }
    const authority = designJamAuthority(brief)
    return authority === null ? [] : [{ job, authority }]
  })
}

/**
 * Fail closed (`SIGNOFF_ORIGIN_MISSING`) when a job's brief cites a Design-Jam authority heading but the job carries
 * no `originRoom` + `milestoneId` pair. The one check for a launch (parseDispatchArgs) and an append (planAppend).
 */
export function assertJamSignoffOrigin(
  jobs: readonly JamJob[],
  { readFile, UsageError }: { readFile: ReadFile; UsageError: UsageErrorCtor },
): void {
  failMissingOrigin(jamJobsMissingOrigin(jobs, readFile), UsageError, '')
}

function failMissingOrigin(
  missing: readonly { job: JamJob; authority: string }[],
  UsageError: UsageErrorCtor,
  context: string,
): void {
  if (!missing.length) return
  const list = missing.map(m => `${m.job.stream} (\`${m.authority}\`)`).join(', ')
  const message =
    `${SIGNOFF_ORIGIN_MISSING}: Design-Jam brief(s) dispatched without originRoom/milestoneId: ${list} ` +
    `(declare ${ORIGIN_ROOM_FLAG} + ${MILESTONE_ID_FLAG}, or DAG "originRoom" + "milestoneId")${context}`
  throw Object.assign(new UsageError(message), { code: SIGNOFF_ORIGIN_MISSING })
}

/** A live DAG node's declared sign-off origin (`meta.json`; null = none / pre-origin descriptor). */
export interface LiveSignoffOrigin {
  readonly originRoom: string | null
  readonly milestoneId: string | null
}

/**
 * `--append` admission (appender pre-check and runner pickup alike, via planAppend): a Design-Jam brief appended to
 * a run whose jobs declare exactly one `originRoom` + `milestoneId` pair inherits it (the runner then registers its
 * branch through `DispatchSignoffs.admit`); with no pair, or several, `assertJamSignoffOrigin` fails closed.
 * Ad-hoc appended jobs never inherit the pair.
 */
export function admitAppendSignoffOrigin<J extends JamJob>(
  nodes: readonly { job?: J | null }[],
  live: readonly LiveSignoffOrigin[],
  { readFile, UsageError }: { readFile: ReadFile; UsageError: UsageErrorCtor },
): void {
  const pairs = new Map<string, { originRoom: string; milestoneId: string }>()
  for (const { originRoom, milestoneId } of live)
    if (originRoom !== null && milestoneId !== null)
      pairs.set(JSON.stringify([originRoom, milestoneId]), { originRoom, milestoneId })
  const jobs = nodes.flatMap(n => (n.job ? [n.job] : []))
  const missing = jamJobsMissingOrigin(jobs, readFile)
  const [pair] = pairs.values()
  if (pairs.size === 1 && pair) {
    const heirs = new Set<J>(missing.map(m => m.job))
    for (const n of nodes) if (n.job && heirs.has(n.job)) n.job = { ...n.job, ...pair }
    return
  }
  const declared = [...pairs.keys()].join(', ') || 'none'
  const context = ` [--append inherits the run's single originRoom/milestoneId pair; run declares: ${declared}]`
  failMissingOrigin(missing, UsageError, context)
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

/**
 * An appended node never declares the pair itself (declaring it fails closed): an appended Design-Jam job inherits
 * the run's pair instead (`admitAppendSignoffOrigin`), so the launching run's ledger row stays the one key.
 */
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
  /**
   * A live `--append` admitted at runner pickup (after `launch`): register its declared milestones' branches now and
   * make `settle` wait on them too. Ledger failures propagate (the runner rejects the append record).
   */
  admit(jobs: readonly SignoffJob[]): void
}

/** The jobs' declared milestones, keyed by `[originRoom, milestoneId]` (implement jobs contribute a branch). */
function groupSignoffJobs(jobs: readonly SignoffJob[]): Map<string, Group> {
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
  return groups
}

/** A settled dispatch row (kovo-dispatch.mjs `executePlan`): `out` is set only once the report file was written. */
export interface SettledRow {
  readonly stream: string
  readonly mode: string
  readonly model: string
  readonly exit: number
  readonly out?: string | null
  readonly log?: string | null
}
/** The zero-trust model whose audits need a cross-family check. */
const OPUS56_AUDIT_MODEL = 'claude-opus-5-6'
/**
 * Settled rows carry the job's alias, not the model it ran. These are the aliases kovo-dispatch.mjs `MODEL_MAP` pins to
 * an Opus model (that module imports this one, so it cannot be read here); kovo-dispatch-opus56-audit-signoff.test.ts
 * fails when any `MODEL_MAP` alias resolves differently.
 */
const RESOLVED_OPUS_MODEL: ReadonlyMap<string, string> = new Map([
  ['opus', OPUS56_AUDIT_MODEL],
  [OPUS56_MODEL, OPUS56_AUDIT_MODEL],
  [OPUS_CYBER_MODEL, OPUS56_AUDIT_MODEL],
  [OPUS_CYBER_56_MODEL, OPUS56_AUDIT_MODEL],
])
/** Whether a row's model (alias or pinned id) resolves to Opus 5.6. */
const ranOpus56 = (model: string): boolean =>
  (RESOLVED_OPUS_MODEL.get(model) ?? model) === OPUS56_AUDIT_MODEL

/** Record every clean read-only Opus 5.6 research row as a delivered, still unverified audit. */
export function recordAuditDeliveries(
  rows: readonly SettledRow[],
  {
    env,
    say,
    now = () => new Date().toISOString(),
  }: {
    env: Readonly<Record<string, string | undefined>>
    say: (line: string) => void
    now?: () => string
  },
): void {
  for (const r of rows) {
    if (r.exit !== 0 || r.mode !== 'research' || !ranOpus56(r.model)) continue
    const report = r.out ?? r.log ?? null
    const where = `stream=${r.stream} model=${r.model} report=${report ?? ''}`
    try {
      const input = { stream: r.stream, model: r.model, report, now: now() }
      recordAuditDelivery(input, pendingSignoffsPath(env))
      say(`${PRE} AUDIT_DELIVERED ${where} (close with pending-signoffs.mts verify-audit)`)
    } catch (err) {
      // The report is already delivered: the job's exit stands, the missed record is reported loudly.
      say(`${PRE} AUDIT_LEDGER_FAILED ${where} error=${JSON.stringify(String(err))}`)
    }
  }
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
  const groups = groupSignoffJobs(jobs)
  const file = pendingSignoffsPath(env)
  let launched: { readonly runId: string | null; readonly baseSha: string } | null = null
  const register = (g: Group, at: { readonly runId: string | null; readonly baseSha: string }) => {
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
  return {
    launch(at) {
      if (launched) return
      launched = at
      for (const g of groups.values()) register(g, at)
    },
    admit(added) {
      const fresh = groupSignoffJobs(added)
      if (fresh.size === 0) return
      if (!launched)
        throw new Error('DispatchSignoffs.admit before launch: no base sha to register against')
      for (const g of fresh.values()) register(g, launched) // the ledger first: a failure admits nothing
      for (const [key, g] of fresh) {
        const cur = groups.get(key)
        if (cur) cur.branches.push(...g.branches)
        else groups.set(key, g)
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
          const scope = { kind: 'milestone', milestoneId: g.milestoneId } as const
          const input = { originRoom: g.originRoom, scope, landedShas: shas }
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
