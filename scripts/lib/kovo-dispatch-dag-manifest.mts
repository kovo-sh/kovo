/**
 * `kovo-dispatch --dag` manifest: entry parsing + validation (`parseDagManifest`: unknown reference, cycle, duplicate
 * id / stream fail fast) and the `--dry-run` plan rendering (waves, upstreams, edge table).
 */

import type { MustExistRule } from './cutover-manifest-check.mts'
import { parseRequires } from './dispatch-requires-preflight.mts'
import { OPS_MODE } from './dispatch-ops-mode.mjs'
import {
  LABEL_KEYS,
  labelLogFields,
  normalizeLabels,
  waveTitleLogField,
  type JobLabels,
} from './dispatch-title-why.mjs'
import { resolveDagNodeAutoMerge } from './kovo-dispatch-auto-merge.mts'
import { orderConcurrentLeases, orderingEdges } from './kovo-dispatch-dag-lease.mjs'
import { EARLY_START_KEY } from './kovo-dispatch-dag-early-rule.mts'
import { SOFT_DEPENDS_ON_KEY, parseOrderEdges } from './kovo-dispatch-dag-order.mts'
import {
  DAG_TARGET_KEYS,
  parseDagNodeTarget,
  type DagNodeTarget,
} from './kovo-dispatch-dag-targets.mts'
import { leaseGlobsOverlap } from './kovo-dispatch-greening.mjs'
import { targetBranchProblem } from './kovo-dispatch-helpers.mjs'
import { parseAfterBranches } from './kovo-dispatch-lease-queue.mts'
import { EXCLUSIVE_KEY, parseExclusive } from './kovo-dispatch-optimistic-lease.mts'
import { AUTO_RESUME_TIMEOUT_KEY } from './kovo-dispatch-timeout-rescue.mjs'
import { parseLeaseOrigin, type LeaseOrigin } from './merge-train-lease-source.mts'

type UsageErrorCtor = new (message: string) => Error

interface DagEdges {
  readonly dependsOn: readonly string[]
  readonly leaseWait?: readonly string[]
  afterBranches?: readonly string[]
}
/** The normalized job fields read here; `normalizeJob` (kovo-dispatch.mjs) owns the rest. */
interface DagJob extends JobLabels {
  readonly stream: string
  readonly mode: string
  readonly model: string
}
interface DagCmdNode extends DagEdges, JobLabels {
  readonly id: string
  readonly kind: 'cmd'
  readonly cmd: string
  readonly job?: undefined
}
interface DagJobNode extends DagEdges, DagNodeTarget {
  readonly id: string
  readonly kind: 'job'
  readonly job: DagJob
  readonly autoMerge: boolean | undefined
  readonly lease?: readonly string[]
  readonly leaseOrigin?: LeaseOrigin | null
  readonly exclusive?: true
  readonly allowLedgers?: boolean
  readonly requires?: readonly MustExistRule[]
  readonly [AUTO_RESUME_TIMEOUT_KEY]?: boolean
  readonly [EARLY_START_KEY]?: boolean
}
type DagNode = DagCmdNode | DagJobNode

interface ManifestDeps {
  readonly baseDir: string
  readonly normalizeJob: (
    raw: Record<string, unknown>,
    at: { baseDir: string; where: string },
  ) => DagJob
  readonly UsageError?: UsageErrorCtor
}

const DAG_KEYS = new Set<string>([
  'id',
  'dependsOn',
  'leaseWait',
  SOFT_DEPENDS_ON_KEY,
  'autoMerge',
  'hold',
  'cmd',
  'lease',
  'allowLedgers',
  'leaseOrigin',
  'requires',
])
DAG_KEYS.add(AUTO_RESUME_TIMEOUT_KEY).add('afterBranches').add(EXCLUSIVE_KEY).add(EARLY_START_KEY)
for (const k of DAG_TARGET_KEYS) DAG_KEYS.add(k) // per-node integration branch (kovo-dispatch-dag-targets.mts)
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

const LEASE_BAD_RE = /[[\]!\\]|^\/|(^|\/)\.\.(\/|$)/

/** Validate a job `lease` (repo-relative globs, see kovo-dispatch-greening.mjs) -> trimmed unique globs. */
export function parseLease(
  lease: unknown,
  where: string,
  UsageError: UsageErrorCtor = Error,
): string[] {
  const bad = (g: unknown) => typeof g !== 'string' || !g.trim() || LEASE_BAD_RE.test(g.trim())
  if (!Array.isArray(lease) || lease.length === 0 || lease.some(bad)) {
    throw new UsageError(
      `${where}: lease must be a non-empty array of repo-relative globs (no [], !, .., /x)`,
    )
  }
  const globs = lease as string[]
  for (const g of globs) {
    try {
      leaseGlobsOverlap(g, g) // compiles every brace alternative
    } catch (err) {
      throw new UsageError(`${where}: ${(err as Error).message}`)
    }
  }
  return [...new Set(globs.map(g => g.trim()))]
}

export function parseDagEntry(
  entry: unknown,
  where: string,
  { baseDir, normalizeJob, UsageError }: Required<ManifestDeps>,
): DagNode {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry))
    throw new UsageError(`${where} must be an object`)
  const raw = entry as Record<string, unknown>
  const jobFields = Object.fromEntries(Object.entries(raw).filter(([k]) => !DAG_KEYS.has(k)))
  const { dependsOn, leaseWait } = parseOrderEdges(raw, where, UsageError) // softDependsOn -> leaseWait
  const edges: DagEdges = { dependsOn, ...(leaseWait.length ? { leaseWait } : {}) }
  if (raw.afterBranches !== undefined)
    // external-branch queue edge (kovo-dispatch-lease-queue.mts)
    edges.afterBranches = parseAfterBranches(
      raw.afterBranches,
      `${where} afterBranches`,
      UsageError,
    )
  const autoMerge = resolveDagNodeAutoMerge(raw, where, UsageError)
  for (const k of ['allowLedgers', AUTO_RESUME_TIMEOUT_KEY, EARLY_START_KEY])
    if (raw[k] !== undefined && typeof raw[k] !== 'boolean')
      throw new UsageError(`${where}: ${k} must be a boolean`)
  if (raw.cmd !== undefined) {
    parseDagNodeTarget(raw, where, { UsageError, targetBranchProblem, isCmd: true, mode: null })
    parseExclusive(raw, { where, isCmd: true, lease: undefined }, UsageError)
    if (typeof raw.cmd !== 'string' || !raw.cmd.trim())
      throw new UsageError(`${where}: cmd must be a non-empty string`)
    if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) {
      throw new UsageError(`${where}: a cmd job needs an id ([A-Za-z0-9._-], max 64)`)
    }
    if (
      Object.keys(jobFields).some(k => !LABEL_KEYS.includes(k)) ||
      autoMerge !== undefined ||
      raw.lease !== undefined ||
      raw.allowLedgers !== undefined ||
      raw.leaseOrigin !== undefined ||
      raw.requires !== undefined ||
      raw[AUTO_RESUME_TIMEOUT_KEY] !== undefined ||
      raw[EARLY_START_KEY] !== undefined
    ) {
      throw new UsageError(
        `${where} (${raw.id}): a cmd job takes only id, dependsOn, cmd, title and why (and leaseWait, afterBranches)`,
      )
    }
    const labels = normalizeLabels(raw, `${where} (${raw.id})`, UsageError)
    return { id: raw.id, kind: 'cmd', cmd: raw.cmd, ...edges, ...labels }
  }
  const job = normalizeJob(jobFields, { baseDir, where })
  const id = raw.id ?? job.stream
  if (typeof id !== 'string' || !ID_RE.test(id))
    throw new UsageError(`${where}: invalid id ${JSON.stringify(id)}`)
  if (job.mode === OPS_MODE && raw.autoMerge)
    throw new UsageError(
      `${where} (${id}): autoMerge does not apply to mode ops (no commits, never merges)`,
    )
  const lease =
    raw.lease === undefined ? undefined : parseLease(raw.lease, `${where} (${id})`, UsageError)
  if (raw.leaseOrigin !== undefined && !lease)
    throw new UsageError(`${where} (${id}): leaseOrigin needs a lease`)
  // Who the lease belongs to (merge-train-lease-source.mts): absent = owner; an orphan repair's scope = derived.
  const leaseOrigin = lease
    ? parseLeaseOrigin(raw.leaseOrigin, `${where} (${id})`, UsageError)
    : null
  const targetDeps = { UsageError, targetBranchProblem, isCmd: false, mode: job.mode }
  const requires =
    raw.requires === undefined ? null : parseRequires(raw.requires, `${where} (${id})`, UsageError)
  return {
    id,
    kind: 'job',
    job,
    autoMerge,
    ...edges,
    ...parseDagNodeTarget(raw, `${where} (${id})`, targetDeps),
    ...(lease ? { lease, leaseOrigin } : {}),
    ...parseExclusive(raw, { where: `${where} (${id})`, isCmd: false, lease }, UsageError),
    ...(raw.allowLedgers === false ? { allowLedgers: false } : {}),
    ...(requires ? { requires } : {}),
    ...(raw[AUTO_RESUME_TIMEOUT_KEY] === false ? { [AUTO_RESUME_TIMEOUT_KEY]: false } : {}),
    ...(typeof raw[EARLY_START_KEY] === 'boolean'
      ? { [EARLY_START_KEY]: raw[EARLY_START_KEY] }
      : {}),
  }
}

/** Fail fast on a missing `dependsOn` / `leaseWait` reference or a cycle over both (reported as `a -> b -> a`). */
export function validateDag<N extends DagEdges & { readonly id: string }>(
  nodes: readonly N[],
  UsageError: UsageErrorCtor = Error,
): readonly N[] {
  const byId = new Map(nodes.map(n => [n.id, n]))
  for (const n of nodes) {
    for (const [k, ids] of [
      ['dependsOn', n.dependsOn],
      ['leaseWait', n.leaseWait ?? []],
    ] as const) {
      for (const d of ids) {
        if (!byId.has(d))
          throw new UsageError(`--dag: job ${n.id} ${k} unknown job ${JSON.stringify(d)}`)
        if (d === n.id) throw new UsageError(`--dag: job ${n.id} depends on itself`)
      }
    }
  }
  const color = new Map<string, number>()
  const stack: string[] = []
  const visit = (id: string) => {
    color.set(id, 1)
    stack.push(id)
    for (const d of orderingEdges(byId.get(id)!)) {
      if (color.get(d) === 1) {
        const cycle = [...stack.slice(stack.indexOf(d)), d].join(' -> ')
        throw new UsageError(`--dag: dependency cycle ${cycle}`)
      }
      if (!color.has(d)) visit(d)
    }
    stack.pop()
    color.set(id, 2)
  }
  for (const n of nodes) if (!color.has(n.id)) visit(n.id)
  return nodes
}

/** Parse + validate a `--dag` manifest (already JSON-decoded). `normalizeJob` validates job fields. */
export function parseDagManifest(
  list: unknown,
  { baseDir, normalizeJob, UsageError = Error }: ManifestDeps,
): DagNode[] {
  if (!Array.isArray(list) || list.length === 0)
    throw new UsageError('--dag must be a non-empty JSON array of jobs')
  const nodes = list.map((raw, i) =>
    parseDagEntry(raw, `--dag[${i}]`, { baseDir, normalizeJob, UsageError }),
  )
  const ids = new Set<string>()
  const streams = new Set<string>()
  for (const n of nodes) {
    if (ids.has(n.id)) throw new UsageError(`--dag: duplicate id ${JSON.stringify(n.id)}`)
    ids.add(n.id)
    if (n.job && streams.has(n.job.stream)) {
      throw new UsageError(`--dag: duplicate stream ${JSON.stringify(n.job.stream)}`)
    }
    if (n.job) streams.add(n.job.stream)
  }
  return orderConcurrentLeases(validateDag(nodes, UsageError), UsageError)
}

/** Topological waves (display only; the runner never waits on a wave barrier). */
export function dagWaves(nodes: readonly DagNode[]): string[][] {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const depth = new Map<string, number>()
  const level = (id: string): number => {
    if (!depth.has(id)) depth.set(id, 1 + Math.max(0, ...orderingEdges(byId.get(id)!).map(level)))
    return depth.get(id)!
  }
  const waves: string[][] = []
  for (const n of nodes) (waves[level(n.id) - 1] ??= []).push(n.id)
  return waves
}

function describeNode(n: DagNode, autoMerge: boolean): string {
  const [first, ...more] = n.kind === 'cmd' ? n.cmd.split('\n') : []
  if (n.kind === 'cmd')
    return `${n.id} [cmd] ${first}${more.length ? ` (+${more.length} lines)` : ''}${labelLogFields(n)}`
  const merge = (n.autoMerge ?? autoMerge) && n.job.mode === 'implement' ? ' auto-merge' : ''
  const lease = n.lease ? ` lease=${n.lease.join(',')}` : ''
  const noResume = n[AUTO_RESUME_TIMEOUT_KEY] === false ? ' no-auto-resume-timeout' : ''
  const promote = n.promoteMain ? ' promote-main' : ''
  const target = n.targetBranch ? ` target=${n.targetBranch}` : ''
  return `${n.id} [${n.job.mode}/${n.job.model}${merge}${noResume}${promote}]${target}${lease}${labelLogFields(n.job)}`
}

/** ` <- a, b (lease-wait)` upstream suffix: `dependsOn` ids, then `leaseWait` ids tagged `(lease-wait)`. */
export function formatUpstreams(n: DagEdges): string {
  const ups = [...n.dependsOn, ...(n.leaseWait ?? []).map(d => `${d} (lease-wait)`)]
  return ups.length ? ` <- ${ups.join(', ')}` : ''
}

/** `--dag --dry-run --json` edge table: every node's `dependsOn` (code prerequisite) and `leaseWait` (lease mutex). */
export const dagPlanEdges = (nodes: readonly DagNode[]) =>
  nodes.map(n => ({ id: n.id, kind: n.kind, dependsOn: n.dependsOn, leaseWait: n.leaseWait ?? [] }))

/** Human `--dag --dry-run` plan: one line per wave, then each job's dependencies. */
export function formatDagPlan(
  nodes: readonly DagNode[],
  { autoMerge = false, waveTitle = '' }: { autoMerge?: boolean; waveTitle?: string } = {},
): string {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const waves = dagWaves(nodes)
  const lines = [
    `[kovo-dispatch] DAG dry-run jobs=${nodes.length} waves=${waves.length} (eager launch; no wave barriers)` +
      waveTitleLogField(waveTitle),
  ]
  waves.forEach((ids, i) => {
    lines.push(`wave ${i + 1}: ${ids.join(', ')}`)
    for (const id of ids) {
      const n = byId.get(id)!
      lines.push(`  ${describeNode(n, autoMerge)}${formatUpstreams(n)}`)
    }
  })
  return `${lines.join('\n')}\n`
}
