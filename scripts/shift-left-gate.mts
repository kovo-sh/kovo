#!/usr/bin/env node
/**
 * Shift-left factory `$0` diff-gate. Decides, with zero LLM calls, whether the recurring 12–16 lens
 * read-only shift-left verification audit (`.agents/skills/room-manager/rules/audit-fanout.md`) runs a sweep now
 * (`RUN_SWEEP`) or yields (`YIELD` + `reason`), and keeps the cross-run finding-fingerprint ledger.
 *
 * Shared primitives only (one authoritative path, no copies):
 *   - `scripts/lib/fingerprint-ledger.mjs`: atomic ledger load/save (corrupt JSON -> exit 2, never overwritten).
 *   - `scripts/bug-hunt-gate.mjs`: non-test diff delta, dirty files in other worktrees, fingerprint buckets.
 *   - `scripts/single-read-diet-gate.mjs`: pool status / quota / headroom signals, running-worker registry.
 *
 * Yield order (first match wins):
 *   main_red_lock               `${KOVO_GATE_STATE_DIR:-~/.config/kovo}/main-red.lock` (`--red-lock`) exists
 *   below_threshold             lastAuditedSha reachable AND nonTestCommits < min-commits AND nonTestChangedLoc < min-loc
 *   worker_registry_unreadable  `${KOVO_STATE_DIR}/worker-registry.json` exists but is not JSON (fail closed)
 *   active_p0_wave              a running non-research worker in that registry
 *   pool_status_unavailable     `--pool-json` / live `pool-scheduler.mjs status --json` failed (fail closed)
 *   claude_quota_guard          weekly Claude quota consumed >= 60% (non-CLI `agy-usage-non-cli` readings never count)
 *   low_cluster_headroom        best online headless node effectiveFreeRatio < 25%
 * The threshold check runs before the cluster checks so an idle diff never pays the live pool probe.
 * `--no-pool-check` skips the registry + pool checks (hermetic tests / manual runs only).
 *
 * Usage: node scripts/shift-left-gate.mts [--json] [--repo p] [--ledger p] [--red-lock p] [--min-commits 5]
 *          [--min-loc 400] [--pool-json p] [--no-pool-check]
 *        | --record-finding '<json>' | --mark-audited <sha> [--summary '<json>']
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / git failure.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

type Json = Record<string, unknown>
type Finding = Json & { id: string; status: string; history: Json[] }
interface Ledger {
  lastAuditedSha: string | null
  rotationCursor: number
  runs: Json[]
  findings: Record<string, Finding | undefined>
}
interface Delta {
  range: string | null
  nonTestCommits: number | null
  nonTestChangedLoc: number | null
}
interface PoolSignals {
  weeklyConsumedPct: number | null
  poolHeadroomPct: number | null
  headroomScope: string | null
}
interface LedgerLib {
  OPEN_STATUSES: readonly string[]
  CLOSED_STATUSES: readonly string[]
  fail: (message: string, exitCode?: number) => Error & { exitCode: number }
  isObj: (v: unknown) => v is Json
  loadLedger: (path: string) => Ledger
  saveLedger: (path: string, ledger: Ledger) => void
  fingerprintOf: (f: Json, flag?: string) => string
  detectClassFlushAlerts: (ledger: Ledger, opts: { nowMs: number }) => Json[]
}
interface BugHuntLib {
  computeDelta: (repo: string, baseSha: string) => Delta
  activeLeases: (repo: string) => Json & { activeLeaseFiles: string[] }
  fingerprintsByStatus: (ledger: Ledger) => {
    knownOpenFingerprints: string[]
    knownFixedFingerprints: string[]
  }
}
interface DietLib {
  activeP0Workers: (registryPath: string) => { workers: Json[]; unreadable: boolean }
  readPoolStatus: (poolJsonPath: string | null) => Json | null
  poolSignals: (pool: Json) => PoolSignals
}

// Computed specifiers: the untyped `.mjs` siblings are loaded at runtime and typed by the interfaces above.
const sibling = (rel: string): string => new URL(rel, import.meta.url).href
const lib = (await import(sibling('./lib/fingerprint-ledger.mjs'))) as LedgerLib
const bugHunt = (await import(sibling('./bug-hunt-gate.mjs'))) as BugHuntLib
const { fail, isObj } = lib

const QUOTA_CONSUMED_YIELD_PCT = 60
const HEADROOM_YIELD_PCT = 25
const RUN_RETENTION = 50
const STATUSES = [...lib.OPEN_STATUSES, ...lib.CLOSED_STATUSES]
const CONFIG_DIR = join(homedir(), '.config', 'kovo')
// Same state dirs as merge-stream.sh / bug-hunt-gate.mjs, so the gate sees the real red lock + registry.
const STATE_DIR = process.env.KOVO_STATE_DIR || CONFIG_DIR
const GATE_DIR = process.env.KOVO_GATE_STATE_DIR || CONFIG_DIR

/** The 12 canonical shift-left lenses: one per real subsystem / failure-surface boundary. */
const SHIFT_LEFT_LENSES = Object.freeze([
  {
    id: 'kernel-oracles',
    scopeGlobs: ['src/server/kernel/**', 'src/server/proof-kernel/**', 'src/server/oracle-*.ts'],
    focus:
      'Verdict soundness: 0-FP clean-twin vetoes, oracle invariants, receipt custody, fail-closed slots.',
  },
  {
    id: 'protocol-codecs',
    scopeGlobs: ['src/server/protocol/**'],
    focus:
      'Wire codec fidelity across REST / GraphQL / tRPC / next-action; operation keys and IR drift.',
  },
  {
    id: 'verify-prove-host',
    scopeGlobs: ['src/server/verify/**', 'src/server/proof-receipt.ts', 'src/server/finding*.ts'],
    focus:
      'prove-host choreography, finding sink, replay and adjudication: evidence loss or FP admission.',
  },
  {
    id: 'engine-coordination',
    scopeGlobs: ['src/server/engine/**'],
    focus:
      'Engine topology and seam bridges: concurrency sizing, budget burn, lost or duplicated leads.',
  },
  {
    id: 'runtime-agent-tools',
    scopeGlobs: ['src/server/runtime/**'],
    focus:
      'Agent turn loop, tool dispatch, LLM adapters, sandbox: KV-prefix drift, error erasure, `{}` args.',
  },
  {
    id: 'discovery-coverage',
    scopeGlobs: [
      'src/server/discovery/**',
      'src/server/core/coverage/**',
      'src/server/core/discovery/**',
    ],
    focus:
      'Surface capture and coverage accounting: dropped operations, wrong protocol, unbound params.',
  },
  {
    id: 'auth-boundary',
    scopeGlobs: ['src/server/core/auth/**', 'src/server/boundary/**', 'src/server/*session*.ts'],
    focus: 'Auth custody, persona/session isolation, cookie seams, cross-layer boundary leaks.',
  },
  {
    id: 'orchestration-storage',
    scopeGlobs: ['src/server/orchestration/**', 'src/server/storage/**', 'src/server/run-*.ts'],
    focus:
      'Run lifecycle and persistence: disposal of per-run state, transactions, telemetry privacy.',
  },
  {
    id: 'core-safety-primitives',
    scopeGlobs: ['src/server/core/**', 'src/server/redact.ts', 'src/server/safe-regex.ts'],
    focus:
      'Shared budgets, redaction, URL/scope/http primitives: unregistered caps, silent truncation.',
  },
  {
    id: 'app-ui-actions',
    scopeGlobs: [
      'src/components/**',
      'src/routes/**',
      'src/actions*.ts',
      'src/actions/**',
      'src/shared/**',
    ],
    focus: 'Server actions and UI: serialization, authz on actions, stale or misleading run state.',
  },
  {
    id: 'worker-cli',
    scopeGlobs: ['worker/**', 'packages/**'],
    focus: 'Execution worker + CLI: RPC contract drift, Docker packaging, shell/sandbox escapes.',
  },
  {
    id: 'scripts-merge-infra',
    scopeGlobs: ['scripts/**'],
    focus:
      'Gates, dispatch and merge train: fail-open checks, lock races, ratchets that never fire.',
  },
])

function git(repo: string, args: string[], soft = false): string | null {
  try {
    return execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (err) {
    if (soft) return null
    const e = err as { stderr?: unknown; message?: string }
    const why = String(e.stderr || e.message)
      .split('\n')
      .find(Boolean)
    throw fail(`git ${args[0]} failed in ${repo}: ${why}`, 2)
  }
}

function isReachable(repo: string, sha: string | null): boolean {
  if (!sha || !/^[0-9a-f]{4,64}$/i.test(sha)) return false
  if (git(repo, ['cat-file', '-e', `${sha}^{commit}`], true) === null) return false
  return git(repo, ['merge-base', '--is-ancestor', sha, 'HEAD'], true) !== null
}

/** Registry + pool checks; returns the first yield reason, or null with the observed signals. */
async function clusterYield(poolJson: string | null): Promise<Json> {
  const diet = (await import(sibling('./single-read-diet-gate.mjs'))) as DietLib
  const registry = join(STATE_DIR, 'worker-registry.json')
  const { workers, unreadable } = diet.activeP0Workers(registry)
  if (unreadable) return { reason: 'worker_registry_unreadable', registry }
  if (workers.length) return { reason: 'active_p0_wave', activeWorkers: workers }
  const pool = diet.readPoolStatus(poolJson)
  if (!pool) return { reason: 'pool_status_unavailable' }
  const signals = diet.poolSignals(pool)
  const quota = signals.weeklyConsumedPct
  if (quota != null && quota >= QUOTA_CONSUMED_YIELD_PCT) {
    return { reason: 'claude_quota_guard', ...signals }
  }
  if ((signals.poolHeadroomPct ?? 0) < HEADROOM_YIELD_PCT) {
    return { reason: 'low_cluster_headroom', ...signals }
  }
  return { reason: null, ...signals }
}

interface GateOpts {
  repo: string
  ledgerPath: string
  redLockPath: string
  minCommits: number
  minLoc: number
  poolJson: string | null
  poolCheck: boolean
}

async function evaluateGate(o: GateOpts): Promise<Json> {
  const thresholds = {
    minCommits: o.minCommits,
    minLoc: o.minLoc,
    quotaConsumedYieldPct: QUOTA_CONSUMED_YIELD_PCT,
    headroomYieldPct: HEADROOM_YIELD_PCT,
  }
  if (existsSync(o.redLockPath)) {
    // kovo-cap: render:lock-headline
    const why = readFileSync(o.redLockPath, 'utf8').split('\n')[0].trim().slice(0, 200) || null
    // Red main yields before the ledger is read, so the class-flush scan is explicitly skipped.
    const flush = { classFlushAlerts: [], classFlushAlertsSkipped: 'main_red_lock' }
    return {
      action: 'YIELD',
      reason: 'main_red_lock',
      redLock: o.redLockPath,
      redLockReason: why,
      ...flush,
    }
  }
  const ledger = lib.loadLedger(o.ledgerPath)
  // `$0` class-flush trigger: every verdict past the red-lock check carries the shared alerts.
  const classFlushAlerts = lib.detectClassFlushAlerts(ledger, { nowMs: Date.now() })
  const headSha = (git(o.repo, ['rev-parse', 'HEAD']) ?? '').trim()
  const lastAuditedSha = ledger.lastAuditedSha
  const reachable = isReachable(o.repo, lastAuditedSha)
  const delta: Delta = reachable
    ? bugHunt.computeDelta(o.repo, lastAuditedSha as string)
    : { range: null, nonTestCommits: null, nonTestChangedLoc: null }
  const base = {
    headSha,
    lastAuditedSha,
    initialRun: lastAuditedSha === null,
    lastAuditedReachable: reachable,
  }
  const gateFacts = { ...base, ...delta, thresholds }
  const below =
    reachable &&
    (delta.nonTestCommits ?? 0) < o.minCommits &&
    (delta.nonTestChangedLoc ?? 0) < o.minLoc
  if (below) return { action: 'YIELD', reason: 'below_threshold', ...gateFacts, classFlushAlerts }
  let signals: Json = {}
  if (o.poolCheck) {
    const { reason, ...rest } = await clusterYield(o.poolJson)
    if (reason) return { action: 'YIELD', reason, ...gateFacts, ...rest, classFlushAlerts }
    signals = rest
  }
  return {
    action: 'RUN_SWEEP',
    ...gateFacts,
    ...signals,
    ...bugHunt.activeLeases(o.repo),
    recommendedLenses: SHIFT_LEFT_LENSES,
    ...bugHunt.fingerprintsByStatus(ledger),
    classFlushAlerts,
    ledger: o.ledgerPath,
  }
}

const FINDING_FIELDS = [
  'file',
  'symbol',
  'class',
  'line',
  'severity',
  'lens',
  'summary',
  'fixBranch',
]

/** Upsert one finding by fingerprint; status / fixBranch transitions append to its `history`. */
function recordFinding(ledgerPath: string, input: Json): Json {
  const explicit = typeof input.fingerprint === 'string' ? input.fingerprint : undefined
  const fingerprint = lib.fingerprintOf(explicit ? { ...input, id: explicit } : input)
  const status = input.status ?? 'open'
  if (typeof status !== 'string' || !STATUSES.includes(status)) {
    throw fail(`--record-finding: status must be ${STATUSES.join('|')}`)
  }
  const ledger = lib.loadLedger(ledgerPath)
  const prev = ledger.findings[fingerprint]
  const at = new Date().toISOString()
  const entry: Finding = {
    id: fingerprint,
    status,
    history: Array.isArray(prev?.history) ? [...prev.history] : [],
  }
  for (const k of FINDING_FIELDS) entry[k] = input[k] ?? prev?.[k] ?? null
  entry.firstSeenAt = prev?.firstSeenAt ?? at
  entry.updatedAt = at
  const transitioned =
    !prev || prev.status !== status || (prev.fixBranch ?? null) !== entry.fixBranch
  if (transitioned) entry.history.push({ at, status, fixBranch: entry.fixBranch })
  ledger.findings[fingerprint] = entry
  lib.saveLedger(ledgerPath, ledger)
  return { action: 'RECORDED_FINDING', fingerprint, created: !prev, transitioned, finding: entry }
}

function markAudited(repo: string, ledgerPath: string, sha: string, summary: Json | null): Json {
  const resolved = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`], true)?.trim()
  if (!resolved) throw fail(`--mark-audited: cannot resolve commit ${sha}`)
  const ledger = lib.loadLedger(ledgerPath)
  const run: Json = {
    sha: resolved,
    previousSha: ledger.lastAuditedSha,
    at: new Date().toISOString(),
  }
  if (summary) run.summary = summary
  ledger.runs = [...ledger.runs, run].slice(-RUN_RETENTION)
  ledger.lastAuditedSha = resolved
  lib.saveLedger(ledgerPath, ledger)
  return { action: 'MARKED_AUDITED', lastAuditedSha: resolved, runs: ledger.runs.length }
}

function jsonObject(raw: string, flag: string): Json {
  let v: unknown
  try {
    v = JSON.parse(raw)
  } catch (err) {
    throw fail(`${flag}: invalid JSON (${(err as Error).message})`)
  }
  if (!isObj(v)) throw fail(`${flag}: expected a JSON object`)
  return v
}

function intFlag(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1) throw fail(`${flag} must be an integer >= 1`)
  return n
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  repo: { type: 'string', default: '.' },
  ledger: { type: 'string', default: join(STATE_DIR, 'shift-left-ledger.json') },
  'red-lock': { type: 'string', default: join(GATE_DIR, 'main-red.lock') },
  'min-commits': { type: 'string', default: '5' },
  'min-loc': { type: 'string', default: '400' },
  'pool-json': { type: 'string' },
  'no-pool-check': { type: 'boolean', default: false },
  'record-finding': { type: 'string' },
  'mark-audited': { type: 'string' },
  summary: { type: 'string' },
} as const

async function main(argv: string[]): Promise<number> {
  try {
    const { values } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    const repo = resolve(values.repo)
    const ledgerPath = resolve(values.ledger)
    const mark = values['mark-audited']
    const finding = values['record-finding']
    let result: Json
    if (mark !== undefined && finding !== undefined) {
      throw fail('--mark-audited and --record-finding are mutually exclusive')
    } else if (mark !== undefined) {
      const summary = values.summary === undefined ? null : jsonObject(values.summary, '--summary')
      result = markAudited(repo, ledgerPath, mark, summary)
    } else if (finding !== undefined) {
      result = recordFinding(ledgerPath, jsonObject(finding, '--record-finding'))
    } else {
      result = await evaluateGate({
        repo,
        ledgerPath,
        redLockPath: resolve(values['red-lock']),
        minCommits: intFlag(values['min-commits'], '--min-commits'),
        minLoc: intFlag(values['min-loc'], '--min-loc'),
        poolJson: values['pool-json'] ? resolve(values['pool-json']) : null,
        poolCheck: !values['no-pool-check'],
      })
    }
    process.stdout.write(`${JSON.stringify(result, null, values.json ? 0 : 2)}\n`)
    return 0
  } catch (err) {
    const e = err as { message?: string; exitCode?: number; code?: unknown }
    process.stderr.write(`shift-left-gate: ${e.message}\n`)
    return e.exitCode ?? (String(e.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

process.exitCode = await main(process.argv.slice(2))
