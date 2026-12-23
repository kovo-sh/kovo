/**
 * Coord-backlog drainer zero-work read-only backfill (FLEET-SAT-BC-DRAINER-DUAL-LANE-READONLY).
 *
 * The merge-train depth lanes (static kernel / non-kernel pause depths) are retired (C89 M1, `h2`): coding admission
 * is bounded by live pool headroom alone, and red main / a stalled train stay the drainer's only train signals.
 *
 * Read-only backfill: when no backlog item is eligible the drainer asks `next-council-gate.mjs --json` and, on
 * `AUTO_BL_AUDIT`, starts ONE `kovo-dispatch --mode research` Bitter-Lesson audit of the recommended
 * `src/server/<cluster>`: read-only, no worktree, no commits, no DAG run, no train ticket.
 * A pid-claim singleton (`<state>/drainer-readonly-backfill.pid`, transferred to the detached dispatcher) keeps it to
 * one at a time. The next check settles a finished run: its `--out` report is the success evidence, recorded through
 * the gate's own `--record-bl-audit`; a run that left no report holds that cluster until `HEAD` moves.
 */
import { execFile, spawn } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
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
const run = promisify(execFile)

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

interface BackfillRecord {
  pid: number | null
  /** bootIdentity(pid) at spawn; null = a pre-boot-id record (PID probe only). */
  owner: BootIdentity | null
  cluster: string
  sha: string
  stream: string
  outPath: string
  logPath: string
  startedAt: string
  /** A settled run that left no report: the cluster is held until HEAD moves. */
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
export interface BackfillSettlement {
  cluster: string
  sha: string
  status: 'recorded' | 'no-report'
}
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
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<BackfillRecord>
  if (
    typeof raw.cluster !== 'string' ||
    typeof raw.sha !== 'string' ||
    typeof raw.outPath !== 'string'
  )
    throw new Error(`${path}: malformed read-only backfill record`)
  return { ...raw, owner: parseBootIdentity(raw.owner) } as BackfillRecord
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

/**
 * One drainer's backfill: `check` runs when no backlog item is eligible. Its last gate yield is remembered against the
 * gate inputs (HEAD, council ledger, priorities, BL audit ledger) so an unchanged fleet never re-scans the tree.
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
  }
  const gateScript = join(repoDir, 'scripts/next-council-gate.mjs')
  const node = process.execPath
  /** The last non-spawning gate answer and the gate inputs it was computed from. */
  let memo: { key: string; outcome: BackfillOutcome } | null = null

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
    const reported =
      existsSync(record.outPath) && readFileSync(record.outPath, 'utf8').trim() !== ''
    if (reported) {
      await gate([
        '--record-bl-audit',
        record.cluster,
        '--sha',
        record.sha,
        '--bl-audit-ledger',
        inputs.blLedger,
      ])
      writeFileAtomic(recordPath, `${JSON.stringify({ ...record, pid: null })}\n`)
    } else {
      const failed = { ...record, pid: null, failedAt: new Date().toISOString() }
      writeFileAtomic(recordPath, `${JSON.stringify(failed)}\n`)
    }
    const status = reported ? 'recorded' : 'no-report'
    return { cluster: record.cluster, sha: record.sha, status }
  }

  const evaluate = async (o: {
    nodes: () => Promise<readonly ProbedNode[]>
    leases: readonly LedgerLease[]
    now: number
  }): Promise<BackfillOutcome> => {
    // No council ledger and no priorities: the gate counts zero councils, so it can only yield.
    if (!existsSync(inputs.ledger) && !existsSync(inputs.priorities))
      return { outcome: 'no-council-inputs' }
    const rows = headlessRemoteHeadroom(await o.nodes(), o.leases, o.now)
    const headroomRatio = bestRatio(rows)
    if (headroomRatio === null || headroomRatio < READONLY_BACKFILL_HEADROOM_RATIO)
      return { outcome: 'low-headroom', headroomRatio }
    const sha = await head()
    const key = [sha, stamp(inputs.ledger), stamp(inputs.priorities), stamp(inputs.blLedger)].join(
      '|',
    )
    if (memo?.key === key)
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
      ],
    ])
    const remember = (outcome: BackfillOutcome) => {
      memo = { key, outcome }
      return outcome
    }
    if (verdict.action !== 'AUTO_BL_AUDIT') {
      const action = String(verdict.action)
      return remember({ outcome: 'yield', action, reason: String(verdict.reason), cached: false })
    }
    memo = null
    const audit = parseAutoBlAudit(verdict)
    const cluster = audit.recommendedCluster
    const prior = readRecord(recordPath)
    if (prior?.failedAt && prior.cluster === cluster && prior.sha === sha)
      return remember({ outcome: 'held-after-failure', cluster, sha })

    const stream = `bl-audit-${cluster}-${sha.slice(0, 12)}`
    const promptFile = join(dir, `${stream}.md`)
    const outPath = join(dir, `${stream}.report.md`)
    const logPath = join(dir, `${stream}.log`)
    writeGeneratedBrief(promptFile, readonlyAuditBrief(audit, sha))
    const log = openSync(logPath, 'a', 0o600)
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
    let child
    try {
      child = spawn(node, args, { cwd: repoDir, env, detached: true, stdio: ['ignore', log, log] })
    } finally {
      closeSync(log)
    }
    const pid = child.pid
    if (pid === undefined) {
      const why = await new Promise<string>(resolve =>
        child.once('error', err => resolve(err.message)),
      )
      throw new Error(`read-only backfill dispatch failed to start: ${why}`)
    }
    child.unref()
    const record: BackfillRecord = {
      ...{ pid, owner: bootIdentity(pid), cluster, sha, stream, outPath, logPath },
      ...{ startedAt: new Date(o.now).toISOString(), failedAt: null },
    }
    writeFileAtomic(recordPath, `${JSON.stringify(record)}\n`)
    if (!transferPidLock(lock, { from: process.pid, to: pid }))
      throw new Error(
        `${lock.pidFile}: read-only backfill claim lost before handing it to pid ${pid}`,
      )
    return { outcome: 'spawned', pid, cluster, sha, stream, outPath }
  }

  return {
    /** Never starts coding work: the only spawn is a read-only research dispatch, at most one at a time. */
    async check(
      o: Parameters<typeof evaluate>[0],
    ): Promise<BackfillOutcome & { settled: BackfillSettlement | null }> {
      if (!acquirePidLock(lock))
        return { outcome: 'active', pid: readPidLockHolder(lock.pidFile), settled: null }
      let spawned = false
      try {
        const settled = await settle()
        const outcome = await evaluate(o)
        spawned = outcome.outcome === 'spawned'
        return { ...outcome, settled }
      } finally {
        if (!spawned) releasePidLock(lock)
      }
    },
  }
}
