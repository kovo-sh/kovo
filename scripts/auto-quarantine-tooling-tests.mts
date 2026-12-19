#!/usr/bin/env node
/**
 * AUTO-QUARANTINE: b — quarantine flaky PURE-TOOLING tests from the flaky-test ledger (operator-approved policy).
 *
 * Reads every `flaky_test` row of the ledger (default `<gate state>/flaky-tests.jsonl`, i.e. ~/.config/kovo), turns
 * each test with a failure in the last 24h into one cross-branch candidate, and runs them all through the shared
 * planner (scripts/lib/flaky-auto-quarantine.mts `planAutoQuarantine`): pure tooling only (zero product / kernel
 * reach), >= 2 failures within 24h on >= 2 distinct base SHAs, <= 48h lifetime, <= maxQuarantinedCases total. Expired
 * auto entries are pruned. Every newly quarantined test gets a de-flake fix intent in the same ledger: a
 * `flaky_deferred` row, which merge-batch's rule-b dispatcher (flaky-test-dispatch.mts `handleFlakyRows`) retries
 * until a fix worker starts, unless the test already has a dispatched owner (then the daemon's quarantine sweep
 * tracks it). Quarantined cases still run on every sweep (run-fast-tests.sh reports them as `quarantinedFail`).
 *
 *   node scripts/auto-quarantine-tooling-tests.mts [--ledger <path>] [--quarantine <path>] [--root <dir>]
 *                                                   [--now <iso>] [--dry-run]
 *
 * stdout: one JSON summary { ok, dryRun, quarantined, rejected, expiredPruned, dispatchQueued }. Exit 0 = planned
 * (and written unless --dry-run); 1 = unreadable ledger / manifest (fail closed, nothing written); 2 = usage.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type CrossBranchFlakyHit,
  FLAKY_EVIDENCE_WINDOW_MS,
  planAutoQuarantine,
  type QuarantineDoc,
  QUARANTINE_REL,
} from './lib/flaky-auto-quarantine.mts'
import {
  appendFlakyRows,
  FLAKY_LEDGER_FILE,
  type FlakyRow,
  type FlakyTestRow,
  flakyStream,
  foldFlakyLedger,
  readFlakyRows,
} from './lib/flaky-test-ledger.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { importGraphSession } from './lib/test-impact.ts'
import { isPureToolingTest } from './lib/test-execution-tiers.mts'
import { isKernelOrCriticalTestFile, readTestFileTags } from './test-tiers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFLAKE_REASON =
  'auto-quarantined pure-tooling flake: awaiting its de-flake fix worker (AUTO-QUARANTINE: b)'

interface Args {
  readonly root: string
  readonly ledger: string
  readonly quarantine: string
  readonly nowMs: number
  readonly dryRun: boolean
}

type DispatchStatus = 'queued' | 'would-queue' | 'already-queued' | 'owned'

function parseArgs(argv: readonly string[]): Args | string {
  const flags = new Map<string, string>()
  let dryRun = false
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--dry-run') dryRun = true
    else if (
      ['--ledger', '--quarantine', '--root', '--now'].includes(a) &&
      argv[i + 1] !== undefined
    )
      flags.set(a, argv[++i])
    else return `unknown or incomplete argument: ${a}`
  }
  const root = resolve(flags.get('--root') ?? REPO_ROOT)
  const ledger = resolve(
    flags.get('--ledger') ?? join(resolveKovoStatePath('gate'), FLAKY_LEDGER_FILE),
  )
  if (basename(ledger) !== FLAKY_LEDGER_FILE)
    return `--ledger must name a ${FLAKY_LEDGER_FILE} file: ${ledger}`
  const nowMs = flags.has('--now') ? Date.parse(flags.get('--now')!) : Date.now()
  if (!Number.isFinite(nowMs)) return `--now must be an ISO timestamp: ${flags.get('--now')}`
  const quarantine = resolve(root, flags.get('--quarantine') ?? QUARANTINE_REL)
  return { root, ledger, quarantine, nowMs, dryRun }
}

/** One cross-branch candidate per test with a ledgered failure inside the evidence window. */
function candidatesFrom(rows: readonly FlakyRow[], nowMs: number): CrossBranchFlakyHit[] {
  const byTest = new Map<string, FlakyTestRow[]>()
  for (const r of rows)
    if (r.kind === 'flaky_test') byTest.set(r.test, [...(byTest.get(r.test) ?? []), r])
  const recent = (r: FlakyTestRow) => {
    const at = Date.parse(r.ts)
    return at <= nowMs && nowMs - at <= FLAKY_EVIDENCE_WINDOW_MS
  }
  const out: CrossBranchFlakyHit[] = []
  for (const [test, testRows] of [...byTest].sort(([a], [b]) => a.localeCompare(b))) {
    const live = testRows.filter(recent)
    if (!live.length) continue
    out.push({
      kind: 'cross-branch',
      test,
      cases: [...new Set(live.flatMap(r => r.cases))].sort(),
      ownerStream: flakyStream(test),
      ledgerRef: `${FLAKY_LEDGER_FILE}#${live[live.length - 1].id}`,
      failures: testRows.map(r => ({ baseSha: r.baseSha, at: r.ts })),
    })
  }
  return out
}

function main(argv: readonly string[]): number {
  const args = parseArgs(argv)
  if (typeof args === 'string') {
    process.stderr.write(`auto-quarantine-tooling-tests: ${args}\n`)
    return 2
  }
  const stateDir = dirname(args.ledger)
  let rows: FlakyRow[]
  let doc: QuarantineDoc
  try {
    rows = readFlakyRows(stateDir)
    doc = JSON.parse(readFileSync(args.quarantine, 'utf8')) as QuarantineDoc
    if (!Array.isArray(doc.entries) || !Number.isInteger(doc.maxQuarantinedCases))
      throw new Error(`${args.quarantine}: not a v2 quarantine manifest`)
  } catch (err) {
    process.stderr.write(
      `auto-quarantine-tooling-tests: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    return 1
  }
  const graphs = importGraphSession()
  const plan = planAutoQuarantine(doc, candidatesFrom(rows, args.nowMs), {
    nowMs: args.nowMs,
    isKernelTest: f => isKernelOrCriticalTestFile(f) || readTestFileTags(f, args.root).kernel,
    isPureToolingTest: f => isPureToolingTest(f, { root: args.root, graphs }),
  })
  if (!args.dryRun && (plan.added.length || plan.pruned.length))
    writeFileSync(args.quarantine, `${JSON.stringify(plan.doc, null, 2)}\n`)

  const fold = foldFlakyLedger(rows)
  const ts = new Date(args.nowMs).toISOString()
  const intents: FlakyRow[] = []
  const dispatchQueued: { test: string; stream: string; status: DispatchStatus }[] = []
  for (const test of [...new Set(plan.added.map(e => e.file))]) {
    const state = fold.get(test)
    const stream = flakyStream(test)
    let status: DispatchStatus = args.dryRun ? 'would-queue' : 'queued'
    if (state?.owner) status = 'owned'
    else if (state?.deferred?.reason === DEFLAKE_REASON) status = 'already-queued'
    else if (!args.dryRun)
      intents.push({ kind: 'flaky_deferred', test, stream, reason: DEFLAKE_REASON, ts })
    dispatchQueued.push({ test, stream, status })
  }
  appendFlakyRows(stateDir, intents)

  const brief = (e: {
    file: string
    testName: string
    autoQuarantine?: { expiresAt: string }
  }) => ({
    file: e.file,
    testName: e.testName,
    expiresAt: e.autoQuarantine?.expiresAt ?? '',
  })
  const summary = {
    ok: true,
    dryRun: args.dryRun,
    quarantined: plan.added.map(brief),
    rejected: plan.skipped,
    expiredPruned: plan.pruned.map(brief),
    dispatchQueued,
  }
  process.stdout.write(`${JSON.stringify(summary)}\n`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
