#!/usr/bin/env node
/**
 * Shift-left factory `$0` diff-gate. Decides, with zero LLM calls, whether the recurring 12–16 lens
 * read-only shift-left verification audit (`.agents/room-skills/room-manager/rules/audit-fanout.md`) runs a sweep now
 * (`RUN_SWEEP`) or yields (`YIELD` + `reason`), and keeps the cross-run finding-fingerprint ledger.
 *
 * Shared primitives only (one authoritative path, no copies):
 *   - `scripts/lib/fingerprint-ledger.mjs`: atomic ledger load/save (corrupt JSON -> exit 2, never overwritten),
 *     history-keeping `recordFinding`, `markAudited`, `isReachable`, and the git / JSON / int flag parsers.
 *   - `scripts/bug-hunt-gate.mjs`: non-test diff delta, dirty files in other worktrees, fingerprint buckets.
 *   - `scripts/single-read-diet-gate.mjs`: pool status / quota / headroom signals, running-worker registry.
 *
 * Yield order (first match wins):
 *   main_red_lock               `<gate state dir>/main-red.lock` exists (`resolveKovoStatePath('gate')`)
 *   below_threshold             lastAuditedSha reachable AND nonTestCommits < 5 AND nonTestChangedLoc < min-loc
 *   worker_registry_unreadable  `${KOVO_STATE_DIR}/worker-registry.json` exists but is not JSON (fail closed)
 *   active_p0_wave              a running non-research worker in that registry
 *   pool_status_unavailable     `--pool-json` / live `pool-scheduler.mjs status --json` failed (fail closed)
 *   claude_quota_guard          weekly Claude quota consumed >= 90% (non-CLI `agy-usage-non-cli` readings never count)
 *   low_cluster_headroom        best online headless node effectiveFreeRatio < 25%
 * The threshold check runs before the cluster checks so an idle diff never pays the live pool probe.
 * `--no-pool-check` skips the registry + pool checks (hermetic tests / manual runs only).
 *
 * Usage: node scripts/shift-left-gate.mts [--json] [--repo p] [--ledger p] [--min-loc 400] [--pool-json p]
 *          [--no-pool-check]
 *        | --record-finding '<json>' | --mark-audited <sha> [--summary '<json>']
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / git failure.
 */
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { kernelMembership } from './check-plain-object-wire-keys.mts'
import { readRedLock } from './lib/main-red-lock-ownership.mts'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import './lib/script-beacon.mts' // [stale-watch]

type Json = Record<string, unknown>
interface Ledger {
  lastAuditedSha: string | null
  rotationCursor: number
  runs: Json[]
  findings: Record<string, Json | undefined>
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
  fail: (message: string, exitCode?: number) => Error & { exitCode: number }
  loadLedger: (path: string) => Ledger
  detectClassFlushAlerts: (ledger: Ledger, opts: { nowMs: number }) => Json[]
  recordFinding: (o: { ledgerPath: string; finding: Json }) => Json
  markAudited: (o: {
    repo: string
    ledgerPath: string
    sha: string
    summary: Json | null
    retention: number
  }) => Json
  git: (repo: string, args: string[], soft?: boolean) => string | null
  isReachable: (repo: string, sha: string | null) => boolean
  jsonObject: (raw: string, flag: string) => Json
  intFlag: (raw: string, flag: string, min: number) => number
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
const { fail, jsonObject } = lib

const QUOTA_CONSUMED_YIELD_PCT = 90
const HEADROOM_YIELD_PCT = 25
const RUN_RETENTION = 50
// The one state resolver: the red lock lives where merge-stream.sh writes it (`gate` never follows KOVO_STATE_DIR).
const STATE_DIR = resolveKovoStateDir()
const GATE_DIR = resolveKovoStatePath('gate')

interface ShiftLeftLens {
  id: string
  scopeGlobs: readonly string[]
  /** `recommendedLenses` narrows `scopeGlobs` to the tracked files under them that are no kernel files. */
  nonKernelOnly?: true
  focus: string
}

/** The 11 canonical shift-left lenses: one per real subsystem / failure-surface boundary. */
const SHIFT_LEFT_LENSES: readonly ShiftLeftLens[] = Object.freeze([
  {
    id: 'protocol-codecs',
    scopeGlobs: ['src/server/protocol/**'],
    nonKernelOnly: true,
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
      'tools/run-viewer/ui/**',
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

/** The lenses as emitted: a `nonKernelOnly` scope follows the kernel manifest; one left with no file is dropped. */
function recommendedLenses(repo: string): ShiftLeftLens[] {
  const isKernel = kernelMembership(repo)
  return SHIFT_LEFT_LENSES.flatMap(lens => {
    if (!lens.nonKernelOnly) return [lens]
    const specs = lens.scopeGlobs.map(glob => `:(glob)${glob}`)
    const tracked = (lib.git(repo, ['ls-files', '-z', '--', ...specs]) as string).split('\0')
    const scopeGlobs = tracked.filter(file => file && !isKernel(file))
    return scopeGlobs.length ? [{ ...lens, scopeGlobs }] : []
  })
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
  const lockText = readRedLock(o.redLockPath)?.text ?? null
  if (lockText !== null) {
    // kovo-cap: render:lock-headline
    const why = lockText.split('\n')[0].trim().slice(0, 200) || null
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
  const headSha = (lib.git(o.repo, ['rev-parse', 'HEAD']) as string).trim()
  const lastAuditedSha = ledger.lastAuditedSha
  const reachable = lib.isReachable(o.repo, lastAuditedSha)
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
    recommendedLenses: recommendedLenses(o.repo),
    ...bugHunt.fingerprintsByStatus(ledger),
    classFlushAlerts,
    ledger: o.ledgerPath,
  }
}

/** Non-test commits since the last audit that trigger a sweep regardless of changed LOC. */
const AUDIT_TRIGGER_NON_TEST_COMMITS = 5

const OPTIONS = {
  json: { type: 'boolean', default: false },
  repo: { type: 'string', default: '.' },
  ledger: { type: 'string', default: join(STATE_DIR, 'shift-left-ledger.json') },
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
      result = lib.markAudited({ repo, ledgerPath, sha: mark, summary, retention: RUN_RETENTION })
    } else if (finding !== undefined) {
      result = lib.recordFinding({ ledgerPath, finding: jsonObject(finding, '--record-finding') })
    } else {
      result = await evaluateGate({
        repo,
        ledgerPath,
        redLockPath: join(GATE_DIR, 'main-red.lock'),
        minCommits: AUDIT_TRIGGER_NON_TEST_COMMITS,
        minLoc: lib.intFlag(values['min-loc'], '--min-loc', 1),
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
