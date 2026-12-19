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
 * tracks it). Quarantined cases still run on every sweep (run-fast-tests.sh reports them as `quarantinedFail`), and
 * each quarantine is ledgered `flaky_quarantined`.
 *
 * SYSTEMATIC-HATCHET: c (operator-approved): a case that qualifies again after a prior `flaky_quarantined` row (its
 * second strike, on failures dated after that quarantine) is cut, not re-quarantined and not re-dispatched: one
 * `node scripts/test-hatchet.mts delete --file <f> --case <c>...` per file (a deletion-only tree change for the merge
 * train's test-deletion lane), then a `flaky_hatcheted` row. test-hatchet re-checks its own refusals; a refused cut
 * writes no row (the case is retried next run) and exits 1.
 *
 *   node scripts/auto-quarantine-tooling-tests.mts [--ledger <path>] [--quarantine <path>] [--root <dir>]
 *                                                   [--now <iso>] [--dry-run]
 *
 * stdout: one JSON summary { ok, dryRun, quarantined, hatcheted, rejected, expiredPruned, dispatchQueued }. Exit 0 =
 * planned (and written unless --dry-run); 1 = unreadable ledger / manifest (fail closed, nothing written) or a
 * refused hatchet cut (`hatcheted[].status`); 2 = usage.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  flakyCandidates,
  type HatchetDeleteAction,
  planAutoQuarantine,
  type QuarantineDoc,
  QUARANTINE_REL,
} from './lib/flaky-auto-quarantine.mts'
import {
  appendFlakyRows,
  FLAKY_LEDGER_FILE,
  type FlakyRow,
  flakyStream,
  foldFlakyLedger,
  readFlakyRows,
  SYSTEMATIC_HATCHET_POLICY,
} from './lib/flaky-test-ledger.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { importGraphSession } from './lib/test-impact.ts'
import { isPureToolingTest } from './lib/test-execution-tiers.mts'
import { isKernelOrCriticalTestFile, readTestFileTags } from './test-tiers.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HATCHET_CLI = join(REPO_ROOT, 'scripts', 'test-hatchet.mts')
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
type HatchetStatus =
  | { readonly kind: 'cut'; readonly deleted: readonly string[] }
  | { readonly kind: 'would-cut' }
  | { readonly kind: 'refused'; readonly reason: string }

/** One `test-hatchet.mts delete` real process (argv array, no shell) for `a` over `root`. */
function runHatchet(root: string, a: HatchetDeleteAction): HatchetStatus {
  const argv = [HATCHET_CLI, 'delete', '--root', root, '--file', a.file]
  for (const c of a.cases) argv.push('--case', c)
  const r = spawnSync(process.execPath, argv, { encoding: 'utf8', maxBuffer: 16 << 20 })
  if (r.status !== 0)
    return {
      kind: 'refused',
      reason: (r.stderr || r.error?.message || `exit ${r.status ?? r.signal}`).trim(),
    }
  return { kind: 'cut', deleted: (JSON.parse(r.stdout) as { deleted: string[] }).deleted }
}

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
  const candidates = flakyCandidates(rows, {
    nowMs: args.nowMs,
    ownerStream: flakyStream,
    ledgerRef: r => `${FLAKY_LEDGER_FILE}#${r.id}`,
  })
  const plan = planAutoQuarantine(doc, candidates, {
    nowMs: args.nowMs,
    isKernelTest: f => isKernelOrCriticalTestFile(f) || readTestFileTags(f, args.root).kernel,
    isPureToolingTest: f => isPureToolingTest(f, { root: args.root, graphs }),
  })
  if (!args.dryRun && (plan.added.length || plan.pruned.length))
    writeFileSync(args.quarantine, `${JSON.stringify(plan.doc, null, 2)}\n`)

  const fold = foldFlakyLedger(rows)
  const ts = new Date(args.nowMs).toISOString()
  const intents: FlakyRow[] = []
  const hatcheted = plan.hatchet.map(a => {
    const status: HatchetStatus = args.dryRun ? { kind: 'would-cut' } : runHatchet(args.root, a)
    if (status.kind === 'cut')
      intents.push({
        kind: 'flaky_hatcheted',
        test: a.file,
        cases: a.cases,
        policy: SYSTEMATIC_HATCHET_POLICY,
        ts,
      })
    return { file: a.file, cases: a.cases, ledgerRefs: a.ledgerRefs, status }
  })
  if (!args.dryRun)
    for (const [test, added] of Map.groupBy(plan.added, e => e.file))
      intents.push({
        kind: 'flaky_quarantined',
        test,
        cases: added.map(e => e.testName),
        expiresAt: added[0].autoQuarantine.expiresAt,
        ts,
      })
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
  const refused = hatcheted.some(h => h.status.kind === 'refused')
  const summary = {
    ok: !refused,
    dryRun: args.dryRun,
    quarantined: plan.added.map(brief),
    hatcheted,
    rejected: plan.skipped,
    expiredPruned: plan.pruned.map(brief),
    dispatchQueued,
  }
  process.stdout.write(`${JSON.stringify(summary)}\n`)
  return refused ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2))
