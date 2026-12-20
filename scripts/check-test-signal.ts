#!/usr/bin/env node
/**
 * Bug Museum / fault-injection canary (Test-Suite v2 Move 4).
 *
 * Proves the Finding Ledger (`tests/scenarios/`) actually CATCHES the bug classes that escaped v9's green suite:
 * every museum exhibit re-introduces one historical regression into a single engine module IN MEMORY (a
 * `module.registerHooks` source rewrite in a child process — the working tree is never mutated), re-runs the ledger,
 * and requires at least one of the exhibit's expected rows to fail. A fault the ledger does not notice is an ESCAPE.
 *
 * Fail-closed: the un-faulted baseline must be fully green; an exhibit whose anchor no longer matches exactly once
 * (or whose module never loaded) is reported `not_applied` and fails the canary, so stale exhibits cannot pass.
 *
 * Usage:
 *   node scripts/check-test-signal.ts                 # structured JSON summary; exit 0 only when caught == total
 *   node scripts/check-test-signal.ts --skip-unchanged-since <ref>
 *       # exit 0 without running when nothing in TEST_SIGNAL_INPUT_SCOPE changed since the merge-base of <ref>
 *       # (main's gated verdict stands); any doubt runs it (scripts/lib/changed-file-static-scope.mts)
 *
 * $0 LLM, loopback-only, `<15s`. Output is structured metrics only (exhibit ids, row ids, counts) — never raw bodies.
 */
import { spawn } from 'node:child_process'
import { availableParallelism } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export interface BugMuseumFault {
  readonly id: string
  /** Escaped-bug class this exhibit re-introduces. */
  readonly bugClass: string
  /** Repo-relative module rewritten in memory. */
  readonly file: string
  /** Exact source anchor (must match exactly once) and its faulty replacement. */
  readonly find: string
  readonly replace: string
  /** Ledger rows of which at least one must fail for the fault to count as caught. */
  readonly expectedRows: readonly string[]
}

export interface LedgerChildRow { readonly id: string; readonly ok: boolean; readonly missing: readonly string[]; readonly unexpected: readonly string[] }
interface LedgerChildOutput {
  readonly ok: boolean; readonly elapsedMs: number; readonly rows: readonly LedgerChildRow[]; readonly fixtureErrors: Readonly<Record<string, string>>
  readonly fault: { readonly id: string | null; readonly applied: boolean; readonly anchorMatches: number; readonly loaded: boolean }
}

export type FaultVerdict = 'caught' | 'escaped' | 'not_applied' | 'runner_error'
export interface FaultResult {
  readonly id: string; readonly bugClass: string; readonly file: string; readonly verdict: FaultVerdict
  readonly failedRows: readonly string[]; readonly expectedRows: readonly string[]; readonly anchorMatches: number; readonly durationMs: number
  readonly error?: string
}
export interface TestSignalSummary {
  readonly ok: boolean; readonly caught: number; readonly total: number; readonly killRate: string
  readonly baseline: { readonly ok: boolean; readonly failedRows: readonly string[]; readonly error?: string }
  readonly faults: readonly FaultResult[]; readonly elapsedMs: number
}

const REPO_ROOT = resolve(join(dirname(fileURLToPath(import.meta.url)), '..'))
const RUNNER = join(REPO_ROOT, 'tests/scenarios/run-ledger.ts')
const HOOK = join(REPO_ROOT, 'tests/scenarios/fault-injection-hook.ts')
const CHILD_TIMEOUT_MS = 30_000
const FAULT_ENV = 'KOVO_LEDGER_FAULT'

const GQL_ROWS = ['graphql-idor-vulnerable', 'graphql-idor-clean'] as const
const RPC_ROWS = ['trpc-next-vulnerable', 'trpc-next-clean'] as const

/** The museum: one exhibit per historical regression (each ledger bug class keeps >= 1 exhibit). */
export const BUG_MUSEUM_FAULTS: readonly BugMuseumFault[] = [
  {
    id: 'graphql-opkey-collapse', bugClass: 'graphql-200-errors-typed-denial',
    file: 'src/server/protocol/operation-ir.ts',
    find: [
      'return serializeOperationKey(',
      '    key.method,',
      '    key.pathTemplate,',
      '    operationKeySuffixOf(key.transport, key.opId),',
      "    key.transport === 'socketio',",
      '  )',
    ].join('\n'),
    replace: "return serializeOperationKey(key.method, key.pathTemplate, '', false)",
    expectedRows: [...GQL_ROWS, ...RPC_ROWS],
  },
  {
    id: 'graphql-typed-denial-read-as-success', bugClass: 'graphql-200-errors-typed-denial',
    file: 'src/server/protocol/codecs/graphql.ts',
    find: 'const errors = Array.isArray(result.errors) ? result.errors : []',
    replace: 'const errors: unknown[] = []',
    expectedRows: GQL_ROWS,
  },
  {
    id: 'trpc-procedure-key-collapse', bugClass: 'multiplexed-nk-isolation',
    file: 'src/server/protocol/codecs/trpc.ts',
    find: "const pathTemplate = `/${[...segs.slice(0, idx + 1), procs.join(',')].join('/')}`",
    replace: "const pathTemplate = `/${segs.slice(0, idx + 1).join('/')}`",
    expectedRows: RPC_ROWS,
  },
  {
    id: 'monorepo-packages-traversal-false-reject', bugClass: 'monorepo-packages-traversal-false-reject',
    file: 'src/server/engine/source-tools.ts',
    find: "  const segments = normalized.split('/')",
    replace: "  const segments = normalized.split('/'); if (segments[0] === 'packages') return { ok: false, errorCode: 'PATH_TRAVERSAL', message: 'bug-museum fault', hint: '' }",
    expectedRows: ['monorepo-closure-reads'],
  },
]

/**
 * Every input of the canary's verdict: this module, both ledger-child entry points and each exhibit's target (walked
 * to their import closure), plus `tests/scenarios/` for the fixtures and ledger data the closure reads without
 * importing. Structurally a `DeclaredInputScope` (no type import: the planner stays out of this module's closure).
 */
export const TEST_SIGNAL_INPUT_SCOPE: { readonly roots: readonly string[]; readonly prefixes: readonly string[] } = {
  roots: [
    relative(REPO_ROOT, fileURLToPath(import.meta.url)),
    relative(REPO_ROOT, RUNNER),
    relative(REPO_ROOT, HOOK),
    ...new Set(BUG_MUSEUM_FAULTS.map(f => f.file)),
  ],
  prefixes: ['tests/scenarios/'],
}

/** Run the ledger in a fresh child process (optionally with one in-memory fault) and parse its JSON line. */
function runLedgerChild(fault: BugMuseumFault | null): Promise<LedgerChildOutput> {
  return new Promise((resolveRun, rejectRun) => {
    const env: NodeJS.ProcessEnv = { ...process.env }
    delete env[FAULT_ENV]
    if (fault) env[FAULT_ENV] = JSON.stringify({ id: fault.id, file: fault.file, find: fault.find, replace: fault.replace })
    const child = spawn(process.execPath, ['--import', pathToFileURL(HOOK).href, RUNNER], { cwd: REPO_ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = '', err = ''
    const timer = setTimeout(() => { child.kill('SIGKILL'); rejectRun(new Error(`ledger child timed out after ${CHILD_TIMEOUT_MS}ms`)) }, CHILD_TIMEOUT_MS)
    child.stdout.on('data', (d: Buffer) => { out += d.toString('utf8') })
    child.stderr.on('data', (d: Buffer) => { err += d.toString('utf8') })
    child.on('error', e => { clearTimeout(timer); rejectRun(e) })
    child.on('close', code => {
      clearTimeout(timer)
      const line = out.trim().split('\n').filter(Boolean).at(-1) ?? ''
      try {
        resolveRun(JSON.parse(line) as LedgerChildOutput)
      } catch {
        // Only the last stderr line (an error class / message), never raw bodies.
        const tail = err.trim().split('\n').filter(Boolean).at(-1) ?? ''
        rejectRun(new Error(`ledger child exited ${code} without a JSON summary${tail ? `: ${tail.slice(0, 200)}` : ''}`))
      }
    })
  })
}

async function mapBounded<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length)
  let next = 0
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i]!)
    }
  })
  await Promise.all(workers)
  return out
}

/** Classify one exhibit's ledger run (pure). */
export function classifyFaultRun(fault: BugMuseumFault, run: LedgerChildOutput): Omit<FaultResult, 'durationMs'> {
  const failedRows = run.rows.filter(r => !r.ok).map(r => r.id)
  const base = { id: fault.id, bugClass: fault.bugClass, file: fault.file, failedRows, expectedRows: fault.expectedRows, anchorMatches: run.fault.anchorMatches }
  if (run.fault.id !== fault.id || !run.fault.applied) return { ...base, verdict: 'not_applied' }
  return { ...base, verdict: failedRows.some(id => fault.expectedRows.includes(id)) ? 'caught' : 'escaped' }
}

export async function runTestSignalCanary(opts: { readonly faults?: readonly BugMuseumFault[] } = {}): Promise<TestSignalSummary> {
  const started = Date.now()
  const faults = opts.faults ?? BUG_MUSEUM_FAULTS
  const concurrency = Math.min(8, Math.max(2, availableParallelism()))
  const jobs: Array<BugMuseumFault | null> = [null, ...faults]
  const results = await mapBounded(jobs, concurrency, async job => {
    const t0 = Date.now()
    try { return { job, run: await runLedgerChild(job), error: undefined, durationMs: Date.now() - t0 } } catch (e) {
      return { job, run: null, error: (e instanceof Error ? e.message : String(e)).slice(0, 240), durationMs: Date.now() - t0 }
    }
  })
  const [baseRes, ...faultRes] = results
  const baseline = baseRes!.run
    ? { ok: baseRes!.run.ok && baseRes!.run.fault.id === null, failedRows: baseRes!.run.rows.filter(r => !r.ok).map(r => r.id) }
    : { ok: false, failedRows: [], error: baseRes!.error }
  const faultResults: FaultResult[] = faultRes.map(r => {
    const fault = r.job!
    if (!r.run) {
      return { id: fault.id, bugClass: fault.bugClass, file: fault.file, verdict: 'runner_error', failedRows: [], expectedRows: fault.expectedRows, anchorMatches: 0, durationMs: r.durationMs, ...(r.error ? { error: r.error } : {}) }
    }
    return { ...classifyFaultRun(fault, r.run), durationMs: r.durationMs }
  })
  const caught = faultResults.filter(f => f.verdict === 'caught').length
  const total = faultResults.length
  return {
    ok: baseline.ok && total > 0 && caught === total,
    caught, total, killRate: `${caught}/${total}`, baseline, faults: faultResults, elapsedMs: Date.now() - started,
  }
}

const SKIP_FLAG = '--skip-unchanged-since'

function parseArgs(argv: readonly string[]): { skipUnchangedSince: string | null } {
  let skipUnchangedSince: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') continue
    if (arg !== SKIP_FLAG) throw new Error(`check-test-signal: unknown argument '${arg}'`)
    const ref = argv[i + 1]?.trim()
    if (!ref) throw new Error(`check-test-signal: ${SKIP_FLAG} requires a base ref`)
    skipUnchangedSince = ref
    i += 1
  }
  return { skipUnchangedSince }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const { skipUnchangedSince } = parseArgs(argv)
  if (skipUnchangedSince !== null) {
    const { scopedSkipVerdict } = await import('./lib/changed-file-static-scope.mts')
    const v = scopedSkipVerdict(REPO_ROOT, skipUnchangedSince, TEST_SIGNAL_INPUT_SCOPE)
    if (v.kind === 'skip') {
      console.log(
        `check-test-signal: SKIP — none of ${v.changed} changed path(s) since the merge-base of ${skipUnchangedSince} ` +
          `touch its ${v.closure}-module closure or ${TEST_SIGNAL_INPUT_SCOPE.prefixes.join(', ')} (main's gated verdict stands)`,
      )
      return 0
    }
    console.error(`check-test-signal: RUN — ${v.reason}`)
  }
  const summary = await runTestSignalCanary()
  console.log(JSON.stringify(summary, null, 2))
  if (!summary.ok) {
    if (!summary.baseline.ok) console.error(`check-test-signal: FAIL — un-faulted ledger baseline is not green (${summary.baseline.failedRows.join(', ') || summary.baseline.error || 'unknown'})`)
    for (const f of summary.faults.filter(x => x.verdict !== 'caught')) console.error(`check-test-signal: FAIL [${f.verdict}] ${f.id} (${f.file}; anchorMatches=${f.anchorMatches})${f.error ? ` — ${f.error}` : ''}`)
  }
  return summary.ok ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(code => { process.exitCode = code }, err => {
    console.error(`check-test-signal: FAIL — ${(err as Error).message}`)
    process.exitCode = 1
  })
}
