/**
 * `AUTO_FN_HUNT` decision for `scripts/next-council-gate.mjs`: is a read-only recall false-negative hunt due, and over
 * which `src/server/<subdir>` shards? `$0` and read-only: git facts, the sign-off ledger and the next-council ledger.
 *
 *   post_council  every sign-off of a council is `ACCEPTED` (or a `completed` ledger entry carries `landedShas`), its
 *                 landed commits changed non-test recall LOC, and nothing landed on its touched subdirs for the quiet
 *                 tail. The newest council wins; a hunted council is due again only for commits its recorded hunt
 *                 sha does not contain (a later milestone from the same room).
 *   drift         >= `driftCommits` non-test recall-path commits, each subdir counted since its own last hunt.
 *
 * Fails closed (`yield`) while any earlier `fn-hunt-*` pack is undisposed or the live lease list is truncated. A quiet
 * tail still running carries `retryAt`, because a caller caching the answer on its inputs would never see it expire.
 */
import { createHash } from 'node:crypto'
import { loadAuditDeliveries, loadPendingSignoffs } from '../pending-signoffs.mts'
import type { PendingSignoff } from '../pending-signoffs.mts'

interface Leases {
  activeLeaseFiles: string[]
  activeLeaseFilesTruncated: boolean
}
const { activeLeases, PRODUCTION_PATHSPEC } = (await import(
  new URL('../bug-hunt-gate.mjs', import.meta.url).href
)) as {
  activeLeases(repo: string, env?: NodeJS.ProcessEnv): Leases
  PRODUCTION_PATHSPEC: readonly string[]
}
const { git, isReachable } = (await import(
  new URL('./fingerprint-ledger.mjs', import.meta.url).href
)) as {
  git(repo: string, args: string[]): string
  isReachable(repo: string, sha: string | null): boolean
}

/** `src/server/<subdir>` trees whose changes can move recall. */
const RECALL_SUBDIRS = [
  ...['discovery', 'boundary', 'engine', 'orchestration'],
  ...['verify', 'protocol', 'kernel', 'runtime'],
] as const
const RECALL_PATHS = RECALL_SUBDIRS.map(d => `src/server/${d}`)
const TEST_EXCLUDES = [
  ...PRODUCTION_PATHSPEC.filter(p => p.startsWith(':(exclude')),
  ':(exclude,glob)**/__tests__/**',
]
const RECALL_PATHSPEC = [...RECALL_PATHS, ...TEST_EXCLUDES]
export const QUIET_TAIL_MS = 30 * 60_000
/** Default drift trigger; matches the `AUTO_BL_AUDIT` staleness (`BL_AUDIT_THRESHOLDS.staleCommits`). */
const DRIFT_COMMITS = 50
/** Stream and milestone prefix of every hunt this pipeline (or the dual-model-recall-audit skill) delivers. */
export const FN_HUNT_PREFIX = 'fn-hunt-'

export interface FnHuntShard {
  subdir: string
  path: string
  nonTestRecallLoc: number
}
export interface FnHuntFire {
  kind: 'fire'
  trigger: 'post_council' | 'drift'
  slug: string
  sha: string
  shards: FnHuntShard[]
  activeLeaseFiles: string[]
}
export interface FnHuntYield {
  kind: 'yield'
  reason: string
  /** When a pure passage of time can change this answer (quiet tail), else null. */
  retryAt: string | null
  skipped: { slug: string; reason: string }[]
}
export type FnHuntDecision = FnHuntFire | FnHuntYield

interface CouncilLedger {
  proposals: Record<string, unknown>[]
  huntedCouncils: Record<string, unknown>
  /** Baseline of every subdir without its own entry in `fnHuntSubdirShas`. */
  lastFnHuntSha: string | null
  fnHuntSubdirShas: Record<string, string>
}
interface Landing {
  sha: string
  baseSha: string | null
}
interface Council {
  slug: string
  doneAt: string
  open: boolean
  landings: Landing[]
}

/** A council key as a stream-safe token; a long key keeps a digest so `fn-hunt-<slug>-<subdir>` fits 64 chars. */
export function fnHuntSlug(key: string): string {
  const safe = key.replace(/^@/, '').replace(/[^A-Za-z0-9_-]/g, '-')
  if (safe.length <= 40) return safe
  return `${safe.slice(0, 31)}-${createHash('sha256').update(key).digest('hex').slice(0, 8)}`
}

const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

/** One council per design-jam room, plus `completed` ledger entries that name their own `landedShas`. */
function councilsOf(signoffs: readonly PendingSignoff[], ledger: CouncilLedger): Council[] {
  const councils = new Map<string, Council>()
  const at = (key: string): Council => {
    const slug = fnHuntSlug(key)
    const c = councils.get(slug) ?? { slug, doneAt: '', open: false, landings: [] }
    councils.set(slug, c)
    return c
  }
  for (const r of signoffs) {
    if (r.milestoneId.startsWith(FN_HUNT_PREFIX)) continue // this pipeline's own packs are not councils
    const c = at(r.originRoom)
    if (r.status !== 'ACCEPTED') c.open = true
    else if (r.acceptedAt > c.doneAt) c.doneAt = r.acceptedAt
    c.landings.push(...r.landedShas.map(sha => ({ sha, baseSha: r.baseSha })))
  }
  for (const p of ledger.proposals) {
    if (p.status !== 'completed' || !Array.isArray(p.landedShas)) continue
    const names = [p.id, p.slug, p.planId].flatMap(v => text(v) ?? [])
    const key = names.find(n => councils.has(fnHuntSlug(n))) ?? names[0]
    if (key === undefined) continue
    const c = at(key)
    const doneAt = text(p.updatedAt) ?? ''
    if (doneAt > c.doneAt) c.doneAt = doneAt
    const baseSha = text(p.baseSha)
    c.landings.push(...p.landedShas.flatMap(s => text(s) ?? []).map(sha => ({ sha, baseSha })))
  }
  return [...councils.values()].sort((a, b) => (a.doneAt < b.doneAt ? 1 : -1))
}

const lines = (out: string) => out.split('\n').filter(Boolean)

/** The council's own commits behind one landed sha: a mainline merge's second side, else its branch commits. */
function landedCommits(repo: string, { sha, baseSha }: Landing): string[] {
  const [, ...parents] = git(repo, ['rev-list', '--parents', '-n', '1', sha]).trim().split(' ')
  // `<sha>^1..<sha>` is a merge train landing only when the merge itself sits on the mainline (not main -> branch).
  const mainline = () =>
    lines(git(repo, ['rev-list', '--first-parent', '--merges', 'HEAD'])).some(s =>
      s.startsWith(sha),
    )
  if (parents.length > 1 && mainline())
    return lines(git(repo, ['rev-list', '--no-merges', `${sha}^1..${sha}`]))
  if (baseSha === null) return [sha]
  return lines(git(repo, ['rev-list', '--no-merges', '--first-parent', `${baseSha}..${sha}`]))
}

/** Changed non-test recall LOC per subdir from `git --numstat` output; untouched subdirs are absent. */
function shardsOf(numstat: string): FnHuntShard[] {
  const loc = new Map<string, number>()
  for (const line of lines(numstat)) {
    const [added = '', deleted = '', file = ''] = line.split('\t')
    const subdir = file.split('/')[2]
    if (!subdir) continue
    const changed = [added, deleted].reduce((n, v) => n + (v === '-' ? 0 : Number(v)), 0)
    loc.set(subdir, (loc.get(subdir) ?? 0) + changed)
  }
  return RECALL_SUBDIRS.flatMap(subdir => {
    const nonTestRecallLoc = loc.get(subdir) ?? 0
    return nonTestRecallLoc > 0 ? [{ subdir, path: `src/server/${subdir}`, nonTestRecallLoc }] : []
  })
}

type Judged =
  | { kind: 'ready'; shards: FnHuntShard[] }
  | { kind: 'skip'; reason: string; retryAtMs: number | null }

/** The commit a council was last hunted at; `sha: null` when the ledger entry names none. Null: never hunted. */
function lastHuntOf(ledger: CouncilLedger, slug: string): { sha: string | null } | null {
  if (!Object.hasOwn(ledger.huntedCouncils, slug)) return null
  const entry = ledger.huntedCouncils[slug] as { sha?: unknown } | null
  return { sha: text(entry?.sha) }
}

/** `lastHunt` narrows the council to the commits that landed after it; an unusable hunt sha never re-fires. */
function judgeCouncil(
  repo: string,
  council: Council,
  lastHunt: { sha: string | null } | null,
  nowMs: number,
): Judged {
  const skip = (reason: string, retryAtMs: number | null = null): Judged => ({
    ...{ kind: 'skip', reason, retryAtMs },
  })
  if (council.open) return skip('open_signoff')
  if (council.landings.length === 0) return skip('no_landed_shas')
  const refs = council.landings.flatMap(l => (l.baseSha === null ? [l.sha] : [l.sha, l.baseSha]))
  if (!refs.every(sha => isReachable(repo, sha))) return skip('landed_sha_unreachable')
  let { landings } = council
  let isNew = (_sha: string) => true
  if (lastHunt !== null) {
    if (!isReachable(repo, lastHunt.sha)) return skip('hunted_sha_unreachable')
    const since = lines(git(repo, ['rev-list', `${lastHunt.sha}..HEAD`]))
    isNew = sha => since.some(s => s.startsWith(sha)) // a ledger sha may be abbreviated
    landings = landings.filter(l => isNew(l.sha))
    if (landings.length === 0) return skip('already_hunted')
  }
  const commits = [...new Set(landings.flatMap(l => landedCommits(repo, l)))].filter(isNew)
  if (commits.length === 0) return skip('no_recall_loc')
  const show = ['show', '--no-renames', '--format=', '--numstat', ...commits]
  const shards = shardsOf(git(repo, [...show, '--', ...RECALL_PATHSPEC]))
  if (shards.length === 0) return skip('no_recall_loc')
  // `--first-parent` dates a merge-train landing by its merge commit, not by the older commits it brought in.
  const last = [
    'log',
    '-1',
    '--first-parent',
    '--format=%ct',
    'HEAD',
    '--',
    ...shards.map(s => s.path),
  ]
  const quietAtMs = Number(git(repo, last).trim()) * 1000 + QUIET_TAIL_MS
  return nowMs < quietAtMs ? skip('quiet_tail', quietAtMs) : { kind: 'ready', shards }
}

/**
 * Shards of the unaudited drift, each subdir measured from its own last hunt; null below the threshold. Only commits
 * under a returned shard count: a subdir whose drift nets to zero is never audited, so its baseline could not move on.
 */
function driftShards(o: FnHuntInputs): FnHuntShard[] | null {
  const byBaseline = new Map<string, string[]>()
  for (const subdir of RECALL_SUBDIRS) {
    const since = o.ledger.fnHuntSubdirShas[subdir] ?? o.ledger.lastFnHuntSha
    if (since === null) continue
    byBaseline.set(since, [...(byBaseline.get(since) ?? []), `src/server/${subdir}`])
  }
  const shards: FnHuntShard[] = []
  const commits = new Set<string>()
  for (const [since, paths] of byBaseline) {
    if (!isReachable(o.repo, since)) {
      o.probeErrors.push('fn_hunt_sha_unreachable')
      continue
    }
    const range = `${since}..HEAD`
    const diff = ['diff', '--no-renames', '--numstat', range, '--', ...paths, ...TEST_EXCLUDES]
    const drifted = shardsOf(git(o.repo, diff))
    if (drifted.length === 0) continue
    shards.push(...drifted)
    const revs = ['rev-list', '--no-merges', range, '--', ...drifted.map(s => s.path)]
    for (const sha of lines(git(o.repo, [...revs, ...TEST_EXCLUDES]))) commits.add(sha)
  }
  return shards.length > 0 && commits.size >= (o.driftCommits ?? DRIFT_COMMITS) ? shards : null
}

export interface FnHuntInputs {
  repo: string
  ledger: CouncilLedger
  signoffsPath: string
  nowMs: number
  probeErrors: string[]
  driftCommits?: number | undefined
}

/** Decide whether a hunt is due. Headroom, red main and pool health stay the gate's (`admitFnHunt`). */
export function collectFnHunt(o: FnHuntInputs): FnHuntDecision {
  const skipped: FnHuntYield['skipped'] = []
  let retryAtMs: number | null = null
  const hold = (reason: string): FnHuntYield => {
    const retryAt = retryAtMs === null ? null : new Date(retryAtMs).toISOString()
    return { kind: 'yield', reason, retryAt, skipped }
  }
  const signoffs = loadPendingSignoffs(o.signoffsPath)
  const undisposed =
    loadAuditDeliveries(o.signoffsPath).some(
      a => a.status === 'AUDIT_DELIVERED' && a.stream.startsWith(FN_HUNT_PREFIX),
    ) || signoffs.some(r => r.status !== 'ACCEPTED' && r.milestoneId.startsWith(FN_HUNT_PREFIX))
  if (undisposed) return hold('undisposed_fn_hunt_pack')

  const fire = (
    trigger: FnHuntFire['trigger'],
    shards: FnHuntShard[],
    slugOf: (sha: string) => string,
  ): FnHuntDecision => {
    const leases = activeLeases(o.repo)
    if (leases.activeLeaseFilesTruncated) return hold('active_leases_truncated')
    const sha = git(o.repo, ['rev-parse', 'HEAD']).trim()
    const { activeLeaseFiles } = leases
    return { kind: 'fire', trigger, slug: slugOf(sha), sha, shards, activeLeaseFiles }
  }
  for (const council of councilsOf(signoffs, o.ledger)) {
    const { slug } = council
    const judged = judgeCouncil(o.repo, council, lastHuntOf(o.ledger, slug), o.nowMs)
    if (judged.kind === 'ready') return fire('post_council', judged.shards, () => slug)
    skipped.push({ slug, reason: judged.reason })
    if (judged.retryAtMs !== null)
      retryAtMs = Math.min(retryAtMs ?? judged.retryAtMs, judged.retryAtMs)
  }
  const drift = driftShards(o)
  if (drift) return fire('drift', drift, sha => `drift-${sha.slice(0, 12)}`)
  return hold(retryAtMs === null ? 'no_hunt_due' : 'quiet_tail')
}

/** A due hunt still needs known headless headroom of at least `minHeadroomPct`. */
export function admitFnHunt(
  decision: FnHuntDecision,
  headroomPct: number | null | undefined,
  minHeadroomPct: number,
): FnHuntDecision {
  if (decision.kind === 'yield' || (headroomPct ?? -1) >= minHeadroomPct) return decision
  return { kind: 'yield', reason: 'low_headroom', retryAt: null, skipped: [] }
}
