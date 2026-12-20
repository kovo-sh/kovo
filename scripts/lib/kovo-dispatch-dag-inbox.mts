/**
 * kovo-dispatch `--dag` live append inbox: `--append <run-id|latest>` drops one job (or a mini-DAG) into an
 * already-running `--dag` batch instead of spawning a second dispatcher (one process, one completion summary).
 *
 * Runner side (`openDagRun`, wired by the dispatcher CLI into `runDagDispatch` -> `runDag({ live })`):
 *   `${KOVO_STATE_DIR:-~/.config/kovo}/dag-runs/<run-id>/` (mode 0700) holds `meta.json` (pid, startTs, repo,
 *   baseRef, waveTitle, appendDeadlineTs, every node's id / stream / status / lease / dependsOn / leaseWait) + `inbox/` and
 *   `claimed/`. The runner polls `inbox/` while nodes run, CLAIMS each record by an atomic rename into `claimed/`,
 *   re-validates it against the live DAG (`planAppend`, the same rules the appender ran) and launches ready nodes.
 *   Right before its final drain exit it marks `meta.closed`, drains `inbox/` once more and re-opens when that
 *   last drain found work (the last-millisecond race). On exit the run is marked closed; dead-PID runs and runs
 *   closed longer than CLOSED_RUN_RETENTION_MS are pruned when the next `--dag` starts.
 *
 * Appender side (`runDagAppend`): every check runs synchronously before exit -- live run (PID alive, same repo,
 * inside the append window: DAG_APPEND_NOT_RUNNING / DAG_APPEND_CLOSED), duplicate id / stream, unknown
 * dependsOn / leaseWait, cycle, agent-docs Neon-only leases, lease auto-chaining onto overlapping (non-exempt) nodes
 * when either side is `exclusive` (OPTIMISTIC-GIT-CONCURRENCY: other overlaps are SOFT_LEASE_OVERLAP_HINT only)
 * as `leaseWait` edges (a pure file-lease mutex: the upstream's failure never cascade-skips the appended job) (or
 * DAG_APPEND_LEASE_OVERLAP under --no-auto-chain), the proactive-cyber batch gate, the Gemini ladder guardrail and
 * the worker-brief lint. The record lands atomically (temp + rename, 0600). When the run closed meanwhile the
 * appender withdraws its record by the same atomic rename; losing that rename means the runner already claimed it.
 */
import { randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { assertAgentDocsDispatchLeases } from './agent-docs-dispatch.mts'
import { gateAppendParallelism } from './dag-append-parallelism-gate.mts'
import { ALLOW_DEEP_DAG_FLAG } from './dag-parallelism-lint.mts'
import {
  GEMINI_OPT_IN_KEYS,
  geminiDispatchRefusal,
  isGeminiAgentDocsAuthor,
} from './dispatch-agy.mts'
import { isLocalCliModel } from './dispatch-agy.mts'
import { ALLOW_PROACTIVE_CYBER_FLAG, proactiveCyberRefusal } from './dispatch-proactive-cyber.mts'
import { recordDagAppendRejection, settleWrittenAppend } from './kovo-dispatch-dag-append-guard.mts'
import { leaseOverlapIsDagExempt } from './dispatch-lease-overrun.mts'
import { ANY_ROOM_FLAG, dagOwnerRoom, pickLatestLiveRun } from './kovo-dispatch-dag-room.mts'
import { rejectAppendSignoffOrigin } from './kovo-dispatch-signoff.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

type Env = Record<string, string | undefined>
type UsageErrorCtor = new (message: string) => Error
type RawEntry = Record<string, unknown>

interface DagJob {
  stream: string
  promptFile: string
  model: string
  mode: string
  [key: string]: unknown
}

interface DagNode {
  id: string
  kind: 'job' | 'cmd'
  dependsOn: string[]
  leaseWait?: string[]
  job?: DagJob
  lease?: string[]
  exclusive?: boolean // parseDagEntry emits it only when true (kovo-dispatch-optimistic-lease.mts)
  [key: string]: unknown
}

/** A DAG node as `meta.json` records it (and as append validation sees the live DAG). */
interface LiveNode {
  id: string
  stream: string | null
  status: string
  lease: string[] | null
  exclusive: boolean // the node's opt-in hard lease exclusion; absent in older descriptors: read as false
  mode: string | null // the job's `--mode`; null = cmd node or pre-mode descriptor (readers treat it as a writer)
  dependsOn: string[]
  leaseWait: string[] // absent in pre-leaseWait descriptors: readDagRunMeta reads it as []
  afterBranches: string[] // cross-DAG `agents/<stream>` waits; absent in older descriptors: read as []
}

interface DagRunMeta {
  version: 1
  runId: string
  pid: number
  startTs: number
  repo: string
  ownerRoom: string | null // the run's room (`--append latest` scope); null = pre-room-scoping descriptor
  baseRef: string
  waveTitle: string
  appendDeadlineTs: number | null
  closed: boolean
  closedTs: number | null
  nodes: LiveNode[]
}

interface InboxRecord {
  version: 1
  runId: string
  appendedTs: number
  baseDir: string
  autoChain: boolean
  /** The append's audited `--allow-deep-dag` / manifest `"allowDeepDagReason"` (null = none; re-judged at pickup). */
  allowDeepDagReason: string | null
  entries: RawEntry[]
}

type NormalizeJob = (raw: RawEntry, at: { baseDir: string; where: string }) => DagJob

type Edges = Pick<DagNode, 'dependsOn' | 'leaseWait'>
type DagView = Pick<DagNode, 'id' | 'dependsOn' | 'leaseWait' | 'lease' | 'job' | 'exclusive'>
/** Where pre-dispatch companion expansion reads the repo / active-worker registry and reports. */
interface CompanionCtx {
  repoRoot: string
  env: Env
  say: (line: string) => void
}
interface DagModule {
  parseDagEntry(
    raw: unknown,
    where: string,
    o: { baseDir: string; normalizeJob: NormalizeJob; UsageError: UsageErrorCtor },
  ): DagNode
  validateDag(nodes: readonly DagView[], E: UsageErrorCtor): unknown
  /** Chains exclusive lease overlaps (soft hint otherwise); returns the nodes with companion files admitted. */
  orderConcurrentLeases<N extends DagView>(
    nodes: readonly N[],
    E: UsageErrorCtor,
    ctx: CompanionCtx,
  ): N[]
  orderingEdges(n: Edges): string[]
  orderingAncestors(byId: ReadonlyMap<string, Edges>): (id: string) => Set<string>
  formatUpstreams(n: Edges): string
}

interface BriefLintResult {
  ok: boolean
  jobs: { stream: string; status: string; promptFile: string; findings: unknown[] }[]
}

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const dag = (await import(sibling('./kovo-dispatch-dag.mjs'))) as DagModule
const { leaseGlobsOverlap } = (await import(sibling('./kovo-dispatch-greening.mjs'))) as {
  leaseGlobsOverlap(a: string, b: string): boolean
}
const brief = (await import(sibling('../check-worker-brief.mjs'))) as {
  ALLOW_RAW_SECURITY_TERMS_FLAG: string
  lintDispatchJobs(
    jobs: readonly DagJob[],
    o: { allowAll: boolean; isClaudeJob: (j: DagJob) => boolean },
  ): BriefLintResult
  formatBriefLintFailure(job: BriefLintResult['jobs'][number]): string
}
const { readDispatchManifest } = (await import(sibling('./dispatch-title-why.mjs'))) as {
  readDispatchManifest(
    file: string,
    o: { cwd: string; readFile: (p: string) => string; UsageError: UsageErrorCtor },
  ): {
    path: string
    list: unknown
    allowDeepDagReason?: string
    signoffOrigin: { originRoom?: unknown; milestoneId?: unknown }
  }
}

export const APPEND_FLAG = '--append'
const DAG_APPEND_NOT_RUNNING = 'DAG_APPEND_NOT_RUNNING'
const DAG_APPEND_CLOSED = 'DAG_APPEND_CLOSED'
const DAG_APPEND_DUPLICATE = 'DAG_APPEND_DUPLICATE'
const DAG_APPEND_LEASE_OVERLAP = 'DAG_APPEND_LEASE_OVERLAP'
/** Seconds after `--dag` start during which `--append` is accepted (`--append-window-sec`; 0 disables appends). */
export const APPEND_WINDOW_SEC = 1800
/** Runner inbox poll period ($0: one readdir). */
const INBOX_POLL_MS = 1000
/** A closed run's descriptor stays readable this long (late appenders get DAG_APPEND_CLOSED, not NOT_RUNNING). */
const CLOSED_RUN_RETENTION_MS = 10 * 60_000
const DAG_RUNS_DIRNAME = 'dag-runs'
const PRE = '[kovo-dispatch]'
const BUSY = new Set(['pending', 'active'])

/** `${KOVO_STATE_DIR:-~/.config/kovo}/dag-runs` (the kovo-state-dir resolver; never a direct home join). */
export function dagRunsDir(env: Env): string {
  return join(resolveKovoStateDir(env), DAG_RUNS_DIRNAME)
}

function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM' // alive, owned by another user
  }
}

const errCode = (err: unknown) => (err as NodeJS.ErrnoException)?.code
const errText = (err: unknown) => String((err as Error)?.message ?? err)
const nonce = () => randomBytes(3).toString('hex')

function writeJsonAtomic(path: string, value: unknown): void {
  const tmp = join(dirname(path), `.${process.pid}-${nonce()}.tmp`)
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

type MetaRead = { ok: true; meta: DagRunMeta } | { ok: false; why: string }

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

function isLiveNode(v: unknown): v is LiveNode {
  const n = v as LiveNode
  return (
    Boolean(n) &&
    typeof n.id === 'string' &&
    typeof n.status === 'string' &&
    (n.stream === null || typeof n.stream === 'string') &&
    (n.lease === null || isStrings(n.lease)) &&
    (n.exclusive === undefined || typeof n.exclusive === 'boolean') &&
    (n.mode === undefined || n.mode === null || typeof n.mode === 'string') &&
    isStrings(n.dependsOn) &&
    (n.leaseWait === undefined || isStrings(n.leaseWait)) &&
    (n.afterBranches === undefined || isStrings(n.afterBranches))
  )
}

/** Read + shape-check one run's `meta.json` (a garbled descriptor is reported, never trusted). */
export function readDagRunMeta(dir: string): MetaRead {
  let parsed: DagRunMeta
  try {
    parsed = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8')) as DagRunMeta
  } catch (err) {
    return {
      ok: false,
      why: errCode(err) === 'ENOENT' ? 'no meta.json' : `unreadable meta.json: ${errText(err)}`,
    }
  }
  if (parsed?.version === 1 && parsed.ownerRoom === undefined) parsed.ownerRoom = null
  const ok =
    parsed?.version === 1 &&
    typeof parsed.runId === 'string' &&
    Number.isInteger(parsed.pid) &&
    typeof parsed.repo === 'string' &&
    (parsed.ownerRoom === null || typeof parsed.ownerRoom === 'string') &&
    typeof parsed.closed === 'boolean' &&
    (parsed.appendDeadlineTs === null || Number.isFinite(parsed.appendDeadlineTs)) &&
    Array.isArray(parsed.nodes) &&
    parsed.nodes.every(isLiveNode)
  if (!ok) return { ok: false, why: 'malformed meta.json' }
  for (const n of parsed.nodes) {
    n.leaseWait ??= []
    n.exclusive ??= false
    n.afterBranches ??= []
    n.mode ??= null
  }
  return { ok: true, meta: parsed }
}

/** Remove dead-PID runs and runs closed longer than CLOSED_RUN_RETENTION_MS (dot-prefixed dirs are mid-init). */
function pruneStaleDagRuns(
  root: string,
  { now, say }: { now: number; say: (l: string) => void },
): void {
  let names: string[]
  try {
    names = readdirSync(root)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return
    throw err
  }
  for (const name of names) {
    if (name.startsWith('.')) continue
    const read = readDagRunMeta(join(root, name))
    if (!read.ok) {
      say(`${PRE} DAG_RUN_PRUNE_SKIP run_id=${name} reason=${JSON.stringify(read.why)}`)
      continue
    }
    const { meta } = read
    const expired = meta.closed && now - (meta.closedTs ?? 0) > CLOSED_RUN_RETENTION_MS
    const reason = !pidAlive(meta.pid) ? 'dead-pid' : expired ? 'closed' : null
    if (!reason) continue
    rmSync(join(root, name), { recursive: true, force: true })
    say(`${PRE} DAG_RUN_PRUNED run_id=${name} reason=${reason}`)
  }
}

// ---------------------------------------------------------------------------------------------
// Shared append validation (appender pre-check + runner re-check at pickup)
// ---------------------------------------------------------------------------------------------

interface AppendPlan {
  nodes: DagNode[]
  /** New node id -> live node ids added to its leaseWait by lease auto-chaining (never to dependsOn). */
  autoLeaseWait: Record<string, string[]>
  /** The `DAG_PARALLELISM_OVERRIDE` audit line when the append rides an audited reason, else null. */
  parallelismOverride: string | null
}

/**
 * Parse appended raw DAG entries against the live DAG: duplicate id / stream, unknown dependsOn / leaseWait and cycles
 * fail; a leased node overlapping an active/pending live node (with no ordering path to it) is chained after it by a
 * `leaseWait` edge (`autoChain`) or rejected with DAG_APPEND_LEASE_OVERLAP. Agent-docs leases stay Neon-only.
 */
function planAppend(
  entries: unknown,
  o: {
    baseDir: string
    live: readonly LiveNode[]
    autoChain: boolean
    allowDeepDagReason: string | null
    normalizeJob: NormalizeJob
    UsageError: UsageErrorCtor
    companion: CompanionCtx
  },
): AppendPlan {
  const { baseDir, live, normalizeJob, UsageError } = o
  if (!Array.isArray(entries) || entries.length === 0)
    throw new UsageError(`${APPEND_FLAG}: need at least one job`)
  const nodes = entries.map((raw, i) =>
    dag.parseDagEntry(raw, `${APPEND_FLAG}[${i}]`, { baseDir, normalizeJob, UsageError }),
  )
  const ids = new Set(live.map(n => n.id))
  const streams = new Set(live.flatMap(n => (n.stream ? [n.stream] : [])))
  for (const n of nodes) {
    if (ids.has(n.id))
      throw new UsageError(
        `${DAG_APPEND_DUPLICATE}: id ${JSON.stringify(n.id)} is already in the DAG`,
      )
    ids.add(n.id)
    const stream = n.job?.stream
    if (stream && streams.has(stream))
      throw new UsageError(
        `${DAG_APPEND_DUPLICATE}: stream ${JSON.stringify(stream)} is already in the DAG`,
      )
    if (stream) streams.add(stream)
  }
  // Busy live leases ride on the stubs so companion expansion never hands out a file a pending/active node holds.
  const stubs: DagView[] = live.map(n => {
    const stub = { id: n.id, dependsOn: n.dependsOn, leaseWait: n.leaseWait }
    return n.lease && BUSY.has(n.status)
      ? { ...stub, lease: n.lease, exclusive: n.exclusive }
      : stub
  })
  dag.validateDag([...stubs, ...nodes], UsageError)
  assertAgentDocsDispatchLeases(nodes, leaseGlobsOverlap, UsageError, isGeminiAgentDocsAuthor)
  const ancestors = dag.orderingAncestors(new Map([...stubs, ...nodes].map(n => [n.id, n])))
  const busy = live.filter(n => n.lease && BUSY.has(n.status))
  const autoLeaseWait: Record<string, string[]> = {}
  for (const n of nodes) {
    const lease = n.lease
    if (!lease) continue
    const before = ancestors(n.id)
    // OPTIMISTIC-GIT-CONCURRENCY: only an exclusive side chains; a plain overlap is a soft hint (orderConcurrentLeases).
    const hits = busy.filter(
      b =>
        (n.exclusive === true || b.exclusive) &&
        !before.has(b.id) &&
        (b.lease ?? []).some(x =>
          lease.some(y => leaseGlobsOverlap(x, y) && !leaseOverlapIsDagExempt(x, y)),
        ),
    )
    if (!hits.length) continue
    const hitIds = hits.map(h => h.id)
    if (!o.autoChain) {
      throw new UsageError(
        `${DAG_APPEND_LEASE_OVERLAP}: ${n.id} lease ${lease.join(',')} overlaps live node(s) ${hitIds.join(',')} ` +
          '(drop --no-auto-chain to serialize after them, add --lease-wait, or narrow the globs)',
      )
    }
    n.leaseWait = [...(n.leaseWait ?? []), ...hitIds] // lease mutex, not a code prerequisite
    autoLeaseWait[n.id] = hitIds
  }
  const checked = dag.orderConcurrentLeases([...stubs, ...nodes], UsageError, o.companion)
  const byId = new Map(checked.map(n => [n.id, n]))
  const expanded = nodes.map(n => {
    const c = byId.get(n.id)
    const changed = c && (c.lease !== n.lease || c.leaseWait !== n.leaseWait)
    return changed ? { ...n, lease: c.lease, leaseWait: c.leaseWait } : n
  })
  const parallelismOverride = gateAppendParallelism(
    live,
    expanded,
    o.allowDeepDagReason,
    UsageError,
  )
  return { nodes: expanded, autoLeaseWait, parallelismOverride }
}

/** The `auto_depends_on=` log value (key kept for log parsers): the auto-chained `leaseWait` upstreams. */
function formatAutoChain(auto: Record<string, string[]>): string {
  const parts = Object.entries(auto).map(([id, deps]) => `${id}:${deps.join('+')}`)
  return parts.length ? parts.join(',') : '-'
}

// ---------------------------------------------------------------------------------------------
// Runner side
// ---------------------------------------------------------------------------------------------

interface RunState {
  nodes: DagNode[]
  started: ReadonlySet<string>
  results: ReadonlyMap<string, { status: string }>
  pump: () => void
  isAborted: () => boolean
}

interface LiveDagRun {
  readonly runId: string
  readonly dir: string
  /** runDag hands over its live state; starts the inbox poller while the append window is open. */
  start(state: RunState): void
  /** Persist node statuses to `meta.json` (runDag calls it after every pump). */
  sync(): void
  /** Final drain right before runDag would resolve: true when late appends were ingested (pump again). */
  settle(): boolean
  /** Mark the run closed (idempotent; runs in runDagDispatch's finally, SIGINT/SIGTERM included). */
  close(): void
}

interface OpenDagRunOptions {
  env: Env
  repo: string
  baseRef: string
  waveTitle: string
  appendWindowSec: number
  normalizeJob: NormalizeJob
  UsageError: UsageErrorCtor
  say: (line: string) => void
  now?: () => number
  pollMs?: number
}

function runIdFor(startTs: number): string {
  const stamp = new Date(startTs).toISOString().replace(/\.\d+Z$|[-:]/g, '')
  return `${stamp}-${process.pid}-${nonce()}`
}

function parseRecord(text: string, runId: string): InboxRecord {
  const r = JSON.parse(text) as InboxRecord
  const ok =
    r?.version === 1 &&
    r.runId === runId &&
    Number.isFinite(r.appendedTs) &&
    typeof r.baseDir === 'string' &&
    typeof r.autoChain === 'boolean' &&
    (r.allowDeepDagReason === null || typeof r.allowDeepDagReason === 'string') &&
    Array.isArray(r.entries)
  if (!ok) throw new Error('malformed append record')
  return r
}

/** Register the live run descriptor + inbox, print `run_id=<id>`, and return the runDag hook. */
export function openDagRun(o: OpenDagRunOptions): LiveDagRun {
  const now = o.now ?? Date.now
  const { say } = o
  const root = dagRunsDir(o.env)
  mkdirSync(root, { recursive: true, mode: 0o700 })
  const startTs = now()
  pruneStaleDagRuns(root, { now: startTs, say })
  const runId = runIdFor(startTs)
  const dir = join(root, runId)
  const init = join(root, `.${runId}.init`)
  const inbox = join(dir, 'inbox')
  const claimed = join(dir, 'claimed')
  mkdirSync(join(init, 'inbox'), { recursive: true, mode: 0o700 })
  mkdirSync(join(init, 'claimed'), { mode: 0o700 })
  const deadline = o.appendWindowSec > 0 ? startTs + o.appendWindowSec * 1000 : null
  const head = { version: 1 as const, runId, pid: process.pid, startTs, baseRef: o.baseRef }
  const tail = { repo: o.repo, waveTitle: o.waveTitle, appendDeadlineTs: deadline, closed: false }
  const room = { ownerRoom: dagOwnerRoom(o.env) } // `--append latest` resolves only same-room runs
  const meta: DagRunMeta = { ...head, ...tail, ...room, closedTs: null, nodes: [] }
  writeJsonAtomic(join(init, 'meta.json'), meta)
  renameSync(init, dir) // the descriptor appears complete or not at all
  const until = deadline === null ? 'off' : new Date(deadline).toISOString()
  say(`${PRE} DAG_RUN run_id=${runId} append_window=${o.appendWindowSec}s append_until=${until}`)
  let state: RunState | null = null
  let timer: ReturnType<typeof setInterval> | null = null
  let final = false
  let metaWarned = false
  const stopTimer = () => {
    if (timer) clearInterval(timer)
    timer = null
  }
  const statusOf = (id: string) => {
    const r = state?.results.get(id)
    return r ? r.status : state?.started.has(id) ? 'active' : 'pending'
  }
  const liveNodes = (): LiveNode[] =>
    (state?.nodes ?? []).map(n => ({
      id: n.id,
      stream: n.job?.stream ?? null,
      status: statusOf(n.id),
      lease: n.lease ?? null,
      exclusive: n.exclusive === true,
      mode: n.job?.mode ?? null,
      dependsOn: n.dependsOn,
      leaseWait: n.leaseWait ?? [],
      afterBranches: isStrings(n.afterBranches) ? n.afterBranches : [],
    }))
  const writeMeta = () => {
    meta.nodes = liveNodes()
    try {
      writeJsonAtomic(join(dir, 'meta.json'), meta)
    } catch (err) {
      if (!metaWarned) say(`${PRE} DAG_RUN_META_WRITE_FAILED run_id=${runId} ${errText(err)}`)
      metaWarned = true
    }
  }
  const reject = (file: string, reason: string, entries?: unknown) => {
    say(`${PRE} DAG_APPEND_REJECTED run_id=${runId} file=${file} reason=${JSON.stringify(reason)}`)
    recordDagAppendRejection({ runId, file, reason, entries }, { env: o.env, say, now })
  }
  const ingestOne = (file: string): number => {
    const at = join(claimed, file)
    try {
      renameSync(join(inbox, file), at) // claim: the appender's withdraw rename now loses
    } catch (err) {
      if (errCode(err) === 'ENOENT') return 0 // withdrawn by its appender
      throw err
    }
    if (!state || state.isAborted()) return (reject(file, 'aborted'), 0)
    let plan: AppendPlan
    let rec: InboxRecord | null = null
    try {
      rec = parseRecord(readFileSync(at, 'utf8'), runId)
      if (deadline === null || rec.appendedTs > deadline)
        return (reject(file, 'append window closed', rec.entries), 0)
      const { normalizeJob, UsageError } = o
      plan = planAppend(rec.entries, {
        baseDir: rec.baseDir,
        live: liveNodes(),
        autoChain: rec.autoChain,
        allowDeepDagReason: rec.allowDeepDagReason,
        normalizeJob,
        UsageError,
        companion: { repoRoot: o.repo, env: o.env, say },
      })
    } catch (err) {
      return (reject(file, errText(err), rec?.entries), 0)
    }
    if (plan.parallelismOverride) say(`${plan.parallelismOverride} run_id=${runId} file=${file}`)
    state.nodes.push(...plan.nodes)
    for (const n of plan.nodes) {
      const auto = plan.autoLeaseWait[n.id]
      const ups = dag.orderingEdges(n)
      const after = ups.length ? ` after=${ups.join(',')}` : ''
      say(
        `${PRE} DAG_APPEND run_id=${runId} id=${n.id} kind=${n.kind}${after}${auto ? ` auto_depends_on=${auto.join(',')}` : ''}`,
      )
    }
    return plan.nodes.length
  }
  const ingest = (): number => {
    let names: string[]
    try {
      names = readdirSync(inbox)
    } catch (err) {
      say(`${PRE} DAG_APPEND_INBOX_UNREADABLE run_id=${runId} ${errText(err)}`)
      return 0
    }
    let added = 0
    for (const file of names.filter(f => f.endsWith('.json')).sort()) added += ingestOne(file)
    if (added) writeMeta()
    return added
  }
  return {
    runId,
    dir,
    start(s) {
      state = s
      writeMeta()
      if (deadline === null) return
      timer = setInterval(() => {
        if (!state || state.isAborted()) return
        if (ingest()) state.pump()
        if (now() > deadline) stopTimer() // settle() still drains once before exit
      }, o.pollMs ?? INBOX_POLL_MS)
      timer.unref?.()
    },
    sync: writeMeta,
    settle() {
      if (final || deadline === null) return false
      meta.closed = true
      writeMeta()
      if (ingest()) {
        meta.closed = false
        writeMeta()
        return true
      }
      final = true
      stopTimer()
      return false
    },
    close() {
      stopTimer()
      final = true
      if (meta.closedTs !== null) return
      meta.closed = true
      meta.closedTs = now()
      writeMeta()
    },
  }
}

// ---------------------------------------------------------------------------------------------
// Appender side (dispatcher CLI `--append ...`)
// ---------------------------------------------------------------------------------------------

interface AppendArgs {
  target: string
  dagFile: string | null
  single: RawEntry
  autoChain: boolean
  anyRoom: boolean
  dryRun: boolean
  optIns: string[]
  allowRawSecurityTerms: boolean
  allowProactiveCyber: boolean
  allowDeepDagReason: string | null
}

const SINGLE_APPEND_FLAGS: Record<string, string> = {
  '--stream': 'stream',
  '--prompt-file': 'promptFile',
  '--title': 'title',
  '--why': 'why',
  '--model': 'model',
  '--effort': 'effort',
  '--mode': 'mode',
}
const LIST_FLAGS: Record<string, string> = {
  '--lease': 'lease',
  '--depends-on': 'dependsOn',
  '--lease-wait': 'leaseWait',
}

/** Parse `--append` argv (single job flags XOR `--dag <extra.json>`). */
function parseAppendArgs(argv: readonly string[], UsageError: UsageErrorCtor): AppendArgs {
  const out: AppendArgs = {
    target: '',
    dagFile: null,
    single: {},
    autoChain: true,
    anyRoom: false,
    dryRun: false,
    optIns: [],
    allowRawSecurityTerms: false,
    allowProactiveCyber: false,
    allowDeepDagReason: null,
  }
  const optInFlags: Record<string, string> = GEMINI_OPT_IN_KEYS
  for (let i = 0; i < argv.length; i++) {
    const eq = argv[i].startsWith('--') ? argv[i].indexOf('=') : -1
    const flag = eq > 0 ? argv[i].slice(0, eq) : argv[i]
    const take = () => {
      if (eq > 0) return argv[i].slice(eq + 1)
      if (i + 1 >= argv.length) throw new UsageError(`${flag} requires a value`)
      return argv[++i]
    }
    if (flag === APPEND_FLAG) out.target = take()
    else if (flag === '--dag') out.dagFile = take()
    else if (SINGLE_APPEND_FLAGS[flag]) out.single[SINGLE_APPEND_FLAGS[flag]] = take()
    else if (LIST_FLAGS[flag]) {
      const key = LIST_FLAGS[flag]
      const prev = (out.single[key] as string[] | undefined) ?? []
      out.single[key] = [
        ...prev,
        ...take()
          .split(',')
          .map(s => s.trim())
          .filter(Boolean),
      ]
    } else if (flag === '--no-auto-chain') out.autoChain = false
    else if (flag === ANY_ROOM_FLAG) out.anyRoom = true
    else if (flag === '--dry-run') out.dryRun = true
    else if (flag === brief.ALLOW_RAW_SECURITY_TERMS_FLAG) out.allowRawSecurityTerms = true
    else if (flag === ALLOW_PROACTIVE_CYBER_FLAG) out.allowProactiveCyber = true
    else if (flag === ALLOW_DEEP_DAG_FLAG) out.allowDeepDagReason = take()
    else if (Object.hasOwn(optInFlags, flag)) out.optIns.push(optInFlags[flag])
    else throw new UsageError(`${APPEND_FLAG}: unsupported option ${flag}`)
  }
  if (!out.target) throw new UsageError(`${APPEND_FLAG} needs <run-id|latest>`)
  if (out.target !== 'latest' && !/^[A-Za-z0-9][A-Za-z0-9.-]{0,95}$/.test(out.target))
    throw new UsageError(`${APPEND_FLAG}: invalid run id ${JSON.stringify(out.target)}`)
  const singles = Object.keys(out.single)
  if (out.dagFile && singles.length)
    throw new UsageError(
      `${APPEND_FLAG} --dag cannot be combined with ${singles.join(', ')} (put them in the manifest)`,
    )
  if (!out.dagFile && (!out.single.stream || !out.single.promptFile))
    throw new UsageError(
      `${APPEND_FLAG} needs --stream <slug> --prompt-file <f>, or --dag <extra.json>`,
    )
  return out
}

type RunPick =
  | { ok: true; meta: DagRunMeta; dir: string }
  | { ok: false; code: string; why: string }

/** Resolve `<run-id|latest>` to a live run of `repo` that still accepts appends (`latest`: caller's room only). */
function resolveLiveRun(
  { target, anyRoom }: AppendArgs,
  { env, repo, now }: { env: Env; repo: string; now: number },
): RunPick {
  const root = dagRunsDir(env)
  const notRunning = (why: string): RunPick => ({ ok: false, code: DAG_APPEND_NOT_RUNNING, why })
  let pick: { meta: DagRunMeta; dir: string } | null = null
  if (target === 'latest') {
    let names: string[] = []
    try {
      names = readdirSync(root).filter(n => !n.startsWith('.'))
    } catch (err) {
      if (errCode(err) !== 'ENOENT') throw err
    }
    const live = names.flatMap(name => {
      const read = readDagRunMeta(join(root, name))
      const ok = read.ok && !read.meta.closed && pidAlive(read.meta.pid)
      return ok ? [{ meta: read.meta, dir: join(root, name) }] : []
    })
    const latest = pickLatestLiveRun(live, { repo, room: dagOwnerRoom(env), anyRoom })
    if (!latest.ok) return notRunning(latest.why)
    pick = latest.pick
  } else {
    const read = readDagRunMeta(join(root, target))
    if (!read.ok) return notRunning(`run ${target}: ${read.why}`)
    pick = { meta: read.meta, dir: join(root, target) }
  }
  const { meta } = pick
  if (!pidAlive(meta.pid))
    return notRunning(`run ${meta.runId}: dispatcher pid ${meta.pid} is not alive`)
  if (meta.repo !== repo)
    return notRunning(`run ${meta.runId} belongs to ${meta.repo}, not ${repo}`)
  if (meta.closed)
    return { ok: false, code: DAG_APPEND_CLOSED, why: `run ${meta.runId} is draining / closed` }
  if (meta.appendDeadlineTs === null || now > meta.appendDeadlineTs) {
    const until =
      meta.appendDeadlineTs === null ? 'disabled' : new Date(meta.appendDeadlineTs).toISOString()
    return {
      ok: false,
      code: DAG_APPEND_CLOSED,
      why: `run ${meta.runId} append window closed (${until})`,
    }
  }
  return { ok: true, ...pick }
}

interface AppendRepoContext {
  repoRoot: string
  mainRepo: string
  worktreesDir: string
  worktreeByBranch: Map<string, string>
}

interface DagAppendHost {
  env: Env
  cwd: string
  stdout: { write(s: string): unknown }
  stderr: { write(s: string): unknown }
  normalizeJob: NormalizeJob
  resolveRepoContext(cwd: string): AppendRepoContext
  UsageError: UsageErrorCtor
  branchPrefix: string
  /** Every model a job may run as (kovo-dispatch `dispatchRunModels`: a codex job's Opus spill included). */
  runModels: (job: DagJob) => readonly string[]
  readFile?: (path: string) => string
  now?: () => number
}

/** Gemini ladder guardrail + proactive-cyber batch gate for appended jobs (the refusal text, or null). */
function admissionRefusal(
  plan: AppendPlan,
  args: AppendArgs,
  ctx: AppendRepoContext,
  branchPrefix: string,
): string | null {
  const jobs = plan.nodes.flatMap(n => (n.job ? [n.job] : []))
  const cyber = proactiveCyberRefusal(jobs, args.allowProactiveCyber)
  if (cyber) return cyber
  for (const n of plan.nodes) {
    if (!n.job) continue
    const branch = `${branchPrefix}${n.job.stream}`
    const wt =
      n.job.mode === 'implement'
        ? (ctx.worktreeByBranch.get(branch) ?? join(ctx.worktreesDir, n.job.stream))
        : ctx.repoRoot
    const refusal = geminiDispatchRefusal(n.job, wt, n.lease ?? null)
    if (refusal) return refusal
  }
  return null
}

/** Dispatcher CLI `--append ...`: validate synchronously, drop one atomic inbox record, exit. */
export function runDagAppend(argv: readonly string[], host: DagAppendHost): number {
  const { env, cwd, stdout, stderr, UsageError } = host
  const now = host.now ?? Date.now
  const fail = (msg: string) => (stderr.write(`${PRE} error: ${msg}\n`), 2)
  let args: AppendArgs
  let pick: RunPick
  let plan: AppendPlan
  let entries: RawEntry[]
  let baseDir = cwd
  let ctx: AppendRepoContext
  try {
    args = parseAppendArgs(argv, UsageError)
    ctx = host.resolveRepoContext(cwd)
    pick = resolveLiveRun(args, { env, repo: ctx.mainRepo, now: now() })
    if (!pick.ok) return fail(`${pick.code} ${pick.why}`)
    if (args.dagFile) {
      const readFile = host.readFile ?? ((p: string) => readFileSync(p, 'utf8'))
      const m = readDispatchManifest(args.dagFile, { cwd, readFile, UsageError })
      if (!Array.isArray(m.list))
        throw new UsageError(`${APPEND_FLAG} --dag must be a JSON array or {"jobs": [...]}`)
      entries = m.list as RawEntry[]
      rejectAppendSignoffOrigin(entries, m.signoffOrigin, UsageError) // the launching run owns the ledger row
      baseDir = dirname(m.path)
      args.allowDeepDagReason ??= m.allowDeepDagReason ?? null // the CLI flag wins over the manifest's
    } else entries = [args.single]
    for (const raw of entries)
      for (const key of raw?.cmd === undefined ? args.optIns : []) raw[key] = true
    plan = planAppend(entries, {
      baseDir,
      live: pick.meta.nodes,
      autoChain: args.autoChain,
      allowDeepDagReason: args.allowDeepDagReason,
      normalizeJob: host.normalizeJob,
      UsageError,
      companion: { repoRoot: ctx.repoRoot, env, say: line => stderr.write(`${line}\n`) },
    })
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    return fail(errText(err))
  }
  const refusal = admissionRefusal(plan, args, ctx, host.branchPrefix)
  if (refusal) return fail(refusal)
  const jobs = plan.nodes.flatMap(n => (n.job ? [n.job] : []))
  const lint = brief.lintDispatchJobs(jobs, {
    allowAll: args.allowRawSecurityTerms,
    isClaudeJob: j => host.runModels(j).some(m => !isLocalCliModel(m)),
  })
  if (!lint.ok) {
    for (const j of lint.jobs.filter(r => r.status === 'fail' || r.status === 'unreadable'))
      stderr.write(brief.formatBriefLintFailure(j))
    return fail(
      `brief lint failed for ${lint.jobs
        .filter(r => r.status !== 'ok')
        .map(r => r.stream)
        .join(',')}`,
    )
  }
  const { meta, dir } = pick
  const ids = plan.nodes.map(n => n.id).join(',')
  const auto = formatAutoChain(plan.autoLeaseWait)
  if (plan.parallelismOverride) stderr.write(`${plan.parallelismOverride}\n`)
  if (args.dryRun) {
    stdout.write(`${PRE} APPEND_DRY_RUN run_id=${meta.runId} jobs=${ids} auto_depends_on=${auto}\n`)
    for (const n of plan.nodes) stdout.write(`  ${n.id} [${n.kind}]${dag.formatUpstreams(n)}\n`)
    return 0
  }
  const appendedTs = now()
  const record: InboxRecord = {
    version: 1,
    runId: meta.runId,
    appendedTs,
    baseDir,
    autoChain: args.autoChain,
    allowDeepDagReason: args.allowDeepDagReason,
    entries,
  }
  const file = join(dir, 'inbox', `${appendedTs}-${process.pid}-${nonce()}.json`)
  writeJsonAtomic(file, record)
  const after = readDagRunMeta(dir)
  const closed = !after.ok || after.meta.closed
  const late = settleWrittenAppend({ file, meta, appendedTs, closed })
  if (late) return fail(`${DAG_APPEND_CLOSED} ${late}`)
  stdout.write(`${PRE} APPENDED run_id=${meta.runId} jobs=${ids} auto_depends_on=${auto}\n`)
  return 0
}
