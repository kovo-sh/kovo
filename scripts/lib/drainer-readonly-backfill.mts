/**
 * Coord-backlog drainer zero-work read-only backfill (FLEET-SAT-BC-DRAINER-DUAL-LANE-READONLY).
 *
 * The merge-train depth lanes (static kernel / non-kernel pause depths) are retired (C89 M1, `h2`): coding admission
 * is bounded by live pool headroom alone, and red main / a stalled train stay the drainer's only train signals.
 *
 * Read-only backfill: when no backlog item is eligible the drainer asks `next-council-gate.mjs --json` and, on
 * `AUTO_BL_AUDIT`, starts ONE `kovo-dispatch --mode research` Bitter-Lesson audit of the recommended
 * `src/server/<cluster>`: read-only, no worktree, no commits, no DAG run, no train ticket.
 * On `AUTO_FN_HUNT` it starts the recall-audit pipeline instead (`auto-fn-hunt-runner.mts`), under the same claim.
 * A pid-claim singleton (`<state>/drainer-readonly-backfill.pid`, transferred to the detached dispatcher) keeps it to
 * one at a time. The next check settles a finished run: an audit's `--out` report is recorded through the gate's own
 * `--record-bl-audit`, a hunt succeeded only when it advanced the council ledger itself; a run that did neither holds
 * its cluster / hunt until `HEAD` moves.
 */
import { type ChildProcess, execFile, spawn } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { pendingSignoffsPath } from '../pending-signoffs.mts'
import type { FnHuntFire, FnHuntShard } from './auto-fn-hunt-gate.mts'
import { type FnHuntTask, fnHuntPackPath } from './auto-fn-hunt-runner.mts'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { writeFileAtomic } from './coord-backlog.mts'
import type { ProbedNode } from './coord-backlog-drainer-capacity.mts'
import { acquirePidLock, readPidLockHolder, releasePidLock, transferPidLock } from './pid-claim.mts'
import type { LedgerLease } from './pool-leases.mjs'
import { writeGeneratedBrief } from './log-redact.mts'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  computeHeadroom(node: ProbedNode, inflight?: object): { effectiveFreeRatio: number }
  leaseInflight(leases: readonly LedgerLease[], now: number): Record<string, object>
}
const { loadLedger: loadCouncilLedger } = (await import(
  new URL('./next-council-ledger.mjs', import.meta.url).href
)) as { loadLedger(path: string): { huntedCouncils: Record<string, { sha?: unknown }> } }
const run = promisify(execFile)
const FN_HUNT_RUNNER = fileURLToPath(new URL('./auto-fn-hunt-runner.mts', import.meta.url))

/** Mirrors next-council-gate `minBlAuditHeadroomPct` (drift-locked by its test): below it the gate only yields. */
export const READONLY_BACKFILL_HEADROOM_RATIO = 0.3
const GATE_OUTPUT_BYTES = 64 << 20 // kovo-cap: physical:DRAINER_GATE_JSON_BYTES

/** Headless remote nodes (online, not local, not interactive) with their live `computeHeadroom`. */
function headlessRemoteHeadroom(
  nodes: readonly ProbedNode[],
  leases: readonly LedgerLease[],
  now: number,
): (ProbedNode & { headroom: { effectiveFreeRatio: number } })[] {
  const inflight = headroom.leaseInflight(leases, now)
  return nodes
    .filter(node => node.online && node.local !== true && node.interactive !== true)
    .map(node => ({ ...node, headroom: headroom.computeHeadroom(node, inflight[node.name]) }))
}

const bestRatio = (rows: readonly { headroom: { effectiveFreeRatio: number } }[]) =>
  rows.length ? Math.max(...rows.map(row => row.headroom.effectiveFreeRatio)) : null

// ---------------------------------------------------------------------------------------------------------------
// Read-only Bitter-Lesson backfill
// ---------------------------------------------------------------------------------------------------------------

type BackfillJob =
  | { kind: 'bl-audit'; cluster: string; stream: string }
  | { kind: 'fn-hunt'; slug: string }
type BackfillRecord = BackfillJob & BackfillRun
interface BackfillRun {
  pid: number | null
  /** bootIdentity(pid) at spawn; null = a pre-boot-id record (PID probe only). */
  owner: BootIdentity | null
  sha: string
  outPath: string
  logPath: string
  startedAt: string
  /** A settled run that delivered nothing: its cluster / hunt is held until HEAD moves. */
  failedAt: string | null
}
export type BackfillOutcome =
  | { outcome: 'no-council-inputs' }
  | { outcome: 'active'; pid: number }
  | { outcome: 'low-headroom'; headroomRatio: number | null }
  | { outcome: 'yield'; action: string; reason: string; cached: boolean }
  | { outcome: 'held-after-failure'; cluster: string; sha: string }
  | {
      outcome: 'spawned'
      pid: number
      cluster: string
      sha: string
      stream: string
      outPath: string
    }
  | { outcome: 'fn-hunt-held-after-failure'; slug: string; sha: string }
  | {
      outcome: 'fn-hunt-spawned'
      pid: number
      slug: string
      sha: string
      shards: string[]
      packPath: string
    }
export type BackfillSettlement = { sha: string; status: 'recorded' | 'no-report' } & (
  | { cluster: string }
  | { fnHunt: string }
)
export interface BackfillPaths {
  stateDir: string
  repoDir: string
  redLock: string
}

function stamp(path: string): string {
  const st = statSync(path, { throwIfNoEntry: false })
  return st ? `${st.size}:${st.mtimeMs}` : '-'
}

function readRecord(path: string): BackfillRecord | null {
  if (!existsSync(path)) return null
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  const kind = raw.kind ?? 'bl-audit' // records written before hunts existed carry no kind
  const target = kind === 'bl-audit' ? raw.cluster : kind === 'fn-hunt' ? raw.slug : undefined
  if (typeof target !== 'string' || typeof raw.sha !== 'string' || typeof raw.outPath !== 'string')
    throw new Error(`${path}: malformed read-only backfill record`)
  return { ...raw, kind, owner: parseBootIdentity(raw.owner) } as BackfillRecord
}

/** The neutral read-only research brief (the dispatcher lints it like every brief). */
function readonlyAuditBrief(gate: AutoBlAudit, sha: string): string {
  const top = gate.blAuditCandidates.find(c => c.subdir === gate.recommendedCluster)
  const facts = top
    ? `files ${top.files}, LOC ${top.loc}, regex-heuristic lines ${top.regexHits}, frozen wordlists ${top.wordlistSets}`
    : 'see `next-council-gate.mjs --json`'
  return [
    `# Read-only Bitter-Lesson audit: src/server/${gate.recommendedCluster}`,
    '',
    `Commit: ${sha}. Mode: research (read-only). Never edit, commit, or start coding work; an approved coding DAG`,
    'is an operator decision taken from your report.',
    '',
    `Debt signals (next-council-gate AUTO_BL_AUDIT): ${facts}.`,
    '',
    'Audit the cluster against the Bitter-lesson doctrine in AGENTS.md: framework-specific crawlers, regex extractors,',
    'wordlist or heuristic tables, payload shapers, and dual paths that a universal host primitive plus LLM reasoning',
    'should replace. Keep the confirmation kernel 0-FP contract and the Harness Design Laws in view.',
    '',
    'Report, ranked by deletion value: `file:line`, what the heuristic decides, the universal primitive that replaces',
    'it, the callers and tests that move with it, and the clean-twin evidence a replacement must keep.',
    '',
  ].join('\n')
}

interface BlCandidate {
  subdir: string
  files: number
  loc: number
  regexHits: number
  wordlistSets: number
}
interface AutoBlAudit {
  recommendedCluster: string
  blAuditCandidates: BlCandidate[]
}

/** The gate's `AUTO_BL_AUDIT` fields the audit needs; a malformed verdict fails closed (no spawn). */
function parseAutoBlAudit(verdict: Record<string, unknown>): AutoBlAudit {
  const { recommendedCluster, blAuditCandidates } = verdict
  if (typeof recommendedCluster !== 'string' || !/^[A-Za-z0-9._-]+$/.test(recommendedCluster))
    throw new Error(
      `next-council-gate AUTO_BL_AUDIT: bad recommendedCluster ${JSON.stringify(recommendedCluster)}`,
    )
  if (!Array.isArray(blAuditCandidates))
    throw new Error('next-council-gate AUTO_BL_AUDIT: blAuditCandidates must be an array')
  const count = (row: Record<string, unknown>, key: string) =>
    typeof row[key] === 'number' ? row[key] : Number.NaN
  const candidates = blAuditCandidates.flatMap((raw: unknown): BlCandidate[] => {
    if (typeof raw !== 'object' || raw === null) return []
    const row = raw as Record<string, unknown>
    if (typeof row.subdir !== 'string') return []
    const facts = { files: count(row, 'files'), loc: count(row, 'loc') }
    return [
      {
        subdir: row.subdir,
        ...facts,
        regexHits: count(row, 'regexHits'),
        wordlistSets: count(row, 'wordlistSets'),
      },
    ]
  })
  return { recommendedCluster, blAuditCandidates: candidates }
}

/** The gate's `fnHunt` object on `AUTO_FN_HUNT`; a malformed verdict fails closed (no spawn). */
function parseFnHunt(
  verdict: Record<string, unknown>,
): Pick<FnHuntFire, 'slug' | 'sha' | 'trigger' | 'shards'> {
  const hunt = (verdict.fnHunt ?? {}) as Partial<FnHuntFire>
  const { slug, sha, trigger, shards } = hunt
  const token = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9_-]+$/.test(v)
  const shardOk = (s: FnHuntShard) => token(s?.subdir) && s.path === `src/server/${s.subdir}`
  if (!token(slug) || !token(sha) || !trigger || !shards?.length || !shards.every(shardOk))
    throw new Error(`next-council-gate AUTO_FN_HUNT: malformed fnHunt ${JSON.stringify(hunt)}`)
  return { slug, sha, trigger, shards }
}

/** When a yield can change with time alone (`fnHunt.retryAt`: a council's quiet tail ends), else null. */
function retryAtMs(verdict: Record<string, unknown>): number | null {
  const at = (verdict.fnHunt as { retryAt?: unknown } | undefined)?.retryAt
  return typeof at === 'string' ? Date.parse(at) : null
}

/**
 * One drainer's backfill: `check` runs when no backlog item is eligible. Its last gate yield is remembered against the
 * gate inputs (HEAD, council ledger, priorities, BL audit ledger, sign-offs) so an unchanged fleet never re-scans the
 * tree; a yield with a retry time is asked again once that time passes.
 */
export function createReadonlyBackfill(paths: BackfillPaths, env: NodeJS.ProcessEnv) {
  const { stateDir, repoDir } = paths
  const dir = join(stateDir, 'drainer-readonly-backfill')
  const lock = { stateDir, pidFile: join(stateDir, 'drainer-readonly-backfill.pid') }
  const recordPath = join(dir, 'record.json')
  const inputs = {
    ledger: join(stateDir, 'next-council-ledger.json'),
    priorities: join(stateDir, 'priorities.md'),
    blLedger: join(stateDir, 'bl-audit-ledger.json'),
    signoffs: pendingSignoffsPath(env),
  }
  const gateScript = join(repoDir, 'scripts/next-council-gate.mjs')
  const node = process.execPath
  /** The last non-spawning gate answer and the gate inputs it was computed from. */
  let memo: { key: string; outcome: BackfillOutcome; retryAtMs: number | null } | null = null

  /** The last run this process started, tracked from the moment it has a pid. */
  let child: ChildProcess | null = null
  /** That run's pid while it lives. The claim alone cannot tell: a failed hand-over leaves it naming this process. */
  const runningPid = (): number | null =>
    child !== null && child.exitCode === null && child.signalCode === null
      ? (child.pid ?? null)
      : null

  const gate = async (args: string[]) => {
    const { stdout } = await run(node, [gateScript, ...args], {
      cwd: repoDir,
      env,
      maxBuffer: GATE_OUTPUT_BYTES,
    })
    return JSON.parse(stdout) as Record<string, unknown>
  }
  const head = async () =>
    (await run('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' })).stdout.trim()

  /** Settle a dead dispatcher's run (caller holds the claim). */
  const settle = async (): Promise<BackfillSettlement | null> => {
    const record = readRecord(recordPath)
    if (record === null || record.failedAt !== null || record.pid === null) return null
    if (ownerAlive(record.pid, record.owner))
      throw new Error(`read-only backfill pid ${record.pid} outlived its claim`)
    let delivered: boolean
    if (record.kind === 'fn-hunt') {
      // The runner advances the council ledger as its last step, so that entry is the whole pipeline's success.
      const hunted = loadCouncilLedger(inputs.ledger).huntedCouncils
      delivered = Object.hasOwn(hunted, record.slug) && hunted[record.slug]?.sha === record.sha
    } else {
      delivered = existsSync(record.outPath) && readFileSync(record.outPath, 'utf8').trim() !== ''
      if (delivered)
        await gate([
          ...['--record-bl-audit', record.cluster, '--sha', record.sha],
          ...['--bl-audit-ledger', inputs.blLedger],
        ])
    }
    const failedAt = delivered ? null : new Date().toISOString()
    writeFileAtomic(recordPath, `${JSON.stringify({ ...record, pid: null, failedAt })}\n`)
    const settled = { sha: record.sha, status: delivered ? 'recorded' : 'no-report' } as const
    return record.kind === 'fn-hunt'
      ? { ...settled, fnHunt: record.slug }
      : { ...settled, cluster: record.cluster }
  }

  /** Start one detached read-only run and hand it the singleton claim (caller holds it). */
  const launch = async (
    args: string[],
    job: BackfillJob,
    at: { sha: string; outPath: string; logPath: string; now: number },
  ): Promise<number> => {
    const { sha, outPath, logPath } = at
    const log = openSync(logPath, 'a', 0o600)
    let started: ChildProcess
    try {
      started = spawn(node, args, {
        cwd: repoDir,
        env,
        detached: true,
        stdio: ['ignore', log, log],
      })
    } finally {
      closeSync(log)
    }
    const pid = started.pid
    if (pid === undefined) {
      const why = await new Promise<string>(resolve =>
        started.once('error', err => resolve(err.message)),
      )
      throw new Error(`read-only backfill dispatch failed to start: ${why}`)
    }
    child = started
    started.unref()
    let handed = false
    try {
      const record: BackfillRecord = {
        ...job,
        ...{ pid, owner: bootIdentity(pid), sha, outPath, logPath },
        ...{ startedAt: new Date(at.now).toISOString(), failedAt: null },
      }
      writeFileAtomic(recordPath, `${JSON.stringify(record)}\n`)
    } finally {
      // Even an unrecorded run gets the claim, so it stays the only one after this process exits.
      handed = transferPidLock(lock, { from: process.pid, to: pid })
    }
    if (!handed)
      throw new Error(
        `${lock.pidFile}: read-only backfill claim lost before handing it to pid ${pid}`,
      )
    return pid
  }

  const evaluate = async (o: {
    nodes: () => Promise<readonly ProbedNode[]>
    leases: readonly LedgerLease[]
    now: number
  }): Promise<BackfillOutcome> => {
    // No council ledger, priorities or sign-offs: the gate sees no council at all, so it can only yield.
    if (![inputs.ledger, inputs.priorities, inputs.signoffs].some(p => existsSync(p)))
      return { outcome: 'no-council-inputs' }
    const rows = headlessRemoteHeadroom(await o.nodes(), o.leases, o.now)
    const headroomRatio = bestRatio(rows)
    if (headroomRatio === null || headroomRatio < READONLY_BACKFILL_HEADROOM_RATIO)
      return { outcome: 'low-headroom', headroomRatio }
    const sha = await head()
    const key = [sha, ...Object.values(inputs).map(stamp)].join('|')
    if (memo?.key === key && (memo.retryAtMs === null || o.now < memo.retryAtMs))
      return memo.outcome.outcome === 'yield' ? { ...memo.outcome, cached: true } : memo.outcome
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const poolJson = join(dir, 'pool.json')
    writeFileAtomic(poolJson, `${JSON.stringify({ nodes: rows })}\n`)
    const verdict = await gate([
      ...['--json', '--skip-telemetry-probe', '--pool-json', poolJson, '--red-lock', paths.redLock],
      ...[
        '--ledger',
        inputs.ledger,
        '--priorities',
        inputs.priorities,
        '--bl-audit-ledger',
        inputs.blLedger,
        '--signoffs',
        inputs.signoffs,
      ],
    ])
    const remember = (outcome: BackfillOutcome) => {
      memo = { key, outcome, retryAtMs: retryAtMs(verdict) }
      return outcome
    }
    const prior = readRecord(recordPath)
    const failedHere = prior !== null && prior.failedAt !== null && prior.sha === sha
    if (verdict.action === 'AUTO_FN_HUNT') {
      const { slug, trigger, shards, sha: huntSha } = parseFnHunt(verdict)
      if (failedHere && prior.kind === 'fn-hunt' && prior.slug === slug)
        return remember({ outcome: 'fn-hunt-held-after-failure', slug, sha })
      memo = null
      const huntDir = join(dir, `fn-hunt-${slug}-${huntSha.slice(0, 12)}`)
      mkdirSync(huntDir, { recursive: true, mode: 0o700 })
      const packPath = fnHuntPackPath(huntDir)
      const at = { sha: huntSha, outPath: packPath, logPath: join(huntDir, 'pipeline.log') }
      const task: FnHuntTask = {
        ...{ slug, trigger, sha: huntSha, shards },
        ...{ dir: huntDir, repoDir, councilLedger: inputs.ledger },
      }
      const taskFile = join(huntDir, 'task.json')
      writeFileAtomic(taskFile, `${JSON.stringify(task, null, 2)}\n`)
      const args = [FN_HUNT_RUNNER, '--task', taskFile]
      const pid = await launch(args, { kind: 'fn-hunt', slug }, { ...at, now: o.now })
      const paths = shards.map(s => s.path)
      return { outcome: 'fn-hunt-spawned', pid, slug, sha: huntSha, shards: paths, packPath }
    }
    if (verdict.action !== 'AUTO_BL_AUDIT') {
      const action = String(verdict.action)
      return remember({ outcome: 'yield', action, reason: String(verdict.reason), cached: false })
    }
    memo = null
    const audit = parseAutoBlAudit(verdict)
    const cluster = audit.recommendedCluster
    if (failedHere && prior.kind === 'bl-audit' && prior.cluster === cluster)
      return remember({ outcome: 'held-after-failure', cluster, sha })

    const stream = `bl-audit-${cluster}-${sha.slice(0, 12)}`
    const promptFile = join(dir, `${stream}.md`)
    const outPath = join(dir, `${stream}.report.md`)
    const logPath = join(dir, `${stream}.log`)
    writeGeneratedBrief(promptFile, readonlyAuditBrief(audit, sha))
    const args = [
      join(repoDir, 'scripts/kovo-dispatch.mjs'),
      ...['--stream', stream, '--prompt-file', promptFile, '--mode', 'research', '--model', 'opus'],
      ...[
        '--job-kind',
        'code-audit',
        '--out',
        outPath,
        '--title',
        `Bitter-Lesson audit ${cluster}`,
      ],
      ...['--why', 'Read-only debt audit backfilling idle headroom while coding admission pauses'],
    ]
    const job = { kind: 'bl-audit', cluster, stream } as const
    const pid = await launch(args, job, { sha, outPath, logPath, now: o.now })
    return { outcome: 'spawned', pid, cluster, sha, stream, outPath }
  }

  return {
    /** Never starts coding work: the only spawn is a read-only audit or hunt, at most one at a time. */
    async check(
      o: Parameters<typeof evaluate>[0],
    ): Promise<BackfillOutcome & { settled: BackfillSettlement | null }> {
      const running = runningPid()
      if (running !== null) return { outcome: 'active', pid: running, settled: null }
      if (!acquirePidLock(lock))
        return { outcome: 'active', pid: readPidLockHolder(lock.pidFile), settled: null }
      try {
        const settled = await settle()
        return { ...(await evaluate(o)), settled }
      } finally {
        // Judged by the child, not the outcome: covers audits, hunts and a throw after the spawn alike.
        if (runningPid() === null) releasePidLock(lock)
      }
    },
  }
}
