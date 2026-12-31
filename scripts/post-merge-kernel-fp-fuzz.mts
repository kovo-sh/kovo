/**
 * Post-merge kernel FP fuzz (Perpetual Fleet Engine Pillar C1): a `$0` main-landing subscriber that re-runs the kernel
 * false-positive property fuzzer and the kernel parity pins at a landed commit, on an idle pool node, never here.
 *
 * Placement: `pool-scheduler.mjs pick --job worker-gate --exclude-node local` (a lease-recording pick, held for the
 * whole run's budget through pool-lease-hold `holdLeaseForWork`, never just the kind's 5-min TTL), then
 * `pool-scheduler.mjs remote-exec --base-ref <sha>` runs, in a clean worktree of that commit on the node,
 *   `node --test --test-reporter=tap tests/kernel-property-fn-fp-fuzzer.test.ts tests/kernel-parity-pin.test.ts`
 * and then the clean-twin fuzzer's soak (`KERNEL_FP_FUZZ_SOAK`: both polarities, every stored mutant and noise capsule),
 * each under a wall-clock budget. The node prints ONE nonce-framed result line per run (exit status + base64 output), the
 * ci-heal-local-verify convention, so ssh / scheduler noise never reaches the parser. This host never runs the
 * suites: no admissible node (`wait`) or an unreachable one (no counterexample read) is `{ action: 'deferred' }`, exit 0, nothing written.
 *
 * Verdict (`classifyFuzzRun`, a pure parser of the node:test TAP summary): `pass` (exit 0, >= 1 passing test, no
 * failures, >= 1 swept fuzzer seed case), `fail` (the runner reports failed / cancelled tests: a counterexample), or
 * `inconclusive` (no summary, a killed run, nothing ran). The soak (`classifySoak`) fails on a confirmed clean twin or a
 * lost true positive, each named by its report line; a run is the worse of the two. A run whose result line never arrived
 * is inconclusive on its own, so it never hides the other run's counterexample (even when the node was lost). Only `pass` is `ok: true`. Every run writes an atomic
 * receipt (`--receipt`, default `$HOME/runs/kernel-fp-fuzz-latest.json`, schema `kovo.kernel-fp-fuzz/v1`). A `fail`
 * (not `--dry-run`) files ONE `p0` / `recall` / `interrupt` row `kernel-fp-fuzz-<shortSha>` into
 * `<state>/coord-backlog.jsonl` (idempotent: an existing row with that id is left alone) and publishes
 * `<state>/drainer-wake.stamp`. The row's generated brief is linted with the dispatcher's own `lintDispatchJobs`;
 * when a failing test name trips a wording rule, the summary withholds the names (they stay in the receipt) and the
 * findings are logged, so the alarm is never lost to wording. An `inconclusive` run files nothing (an infra fault is
 * not a counterexample) and exits 75 (INFRA_FAULT_EXIT). `--dry-run` runs the suites remotely but writes no receipt,
 * no backlog row, and no wake stamp.
 *
 * Subscriber rule for `<state>/main-landing-hooks.json` (the bus passes the landed commit as `KOVO_LANDING_SHA`):
 *   { "id": "kernel-fp-fuzz", "enabled": true, "match": { "touchesKernel": true },
 *     "command": ["node", "scripts/post-merge-kernel-fp-fuzz.mts", "--json"], "cwd": "<repo checkout>" }
 *
 *   node scripts/post-merge-kernel-fp-fuzz.mts [--sha <commit>] [--receipt <path>] [--repo-dir <dir>]
 *       [--state-dir <dir>] [--dry-run] [--json]
 * Exit: 0 pass / deferred, 1 fail (counterexample), 75 inconclusive, 2 usage error.
 */
import { randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  BACKLOG_FILENAME,
  type BacklogInput,
  type BacklogItem,
  addItem,
  generatedBrief,
  mutateBacklog,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import { signalDrainerWake } from './lib/drainer-wake.mts'
import { KERNEL_FP_FUZZ_SOURCE } from './lib/post-merge-review-backlog-p0.mts'
import { holdLeaseForWork, type PoolLeaseHold } from './lib/pool-lease-hold.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import {
  type ChildExit,
  INFRA_FAULT_EXIT,
  childVerdict,
  foldInfraVerdict,
  shellExit,
} from './lib/merge-infra-verdict.mts'
import {
  type RunResult,
  type SchedulerSpawn,
  spawnPoolScheduler,
} from './lib/post-job-remote-offload.mts'

type Env = Record<string, string | undefined>
type LintFinding = { readonly id: string; readonly line: number }
const { lintDispatchJobs } = (await import(
  new URL('./check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs: (
    jobs: readonly { stream: string; promptFile: string }[],
    opts: { isClaudeJob: () => boolean; readFile: (p: string) => string },
  ) => { jobs: { status: string; findings?: LintFinding[] }[] }
}

export const KERNEL_FP_FUZZ_SCHEMA = 'kovo.kernel-fp-fuzz/v1'
export const KERNEL_FP_FUZZ_SUITES = [
  'tests/kernel-property-fn-fp-fuzzer.test.ts',
  'tests/kernel-parity-pin.test.ts',
] as const
/** The clean-twin fuzzer's deep lane: no seam pool, so any node runs it. */
export const KERNEL_FP_FUZZ_SOAK = [
  'scripts/kernel-clean-twin-fuzzer.mts',
  '--fast',
  '--soak',
  '--polarity',
  'both',
] as const
const JOB_KIND = 'worker-gate'
const RESULT_MARKER = 'KOVO_KERNEL_FP_FUZZ_RESULT'
/** Wall-clock budget of the two suites, and again of the soak, on the node (coreutils `timeout`; 124 = expired -> inconclusive). */
const FUZZ_BUDGET_MS = 30 * 60_000
/** Bundle ship + ssh round trip on top of the suites' own budget (also bounds pick / release). */
const TRANSPORT_MS = 10 * 60_000
/** Both runs' budgets plus the transport: the remote-exec timeout and the lease hold. */
const RUN_BUDGET_MS = 2 * FUZZ_BUDGET_MS + TRANSPORT_MS
const SHA_RE = /^[0-9a-f]{40}$/

// ---------------------------------------------------------------------------------------------
// Pure TAP classification
// ---------------------------------------------------------------------------------------------

export type FuzzVerdict = 'pass' | 'fail' | 'inconclusive'
export interface FuzzRunClass {
  readonly verdict: FuzzVerdict
  readonly passedTests: number
  readonly failedTests: number
  /** Failing leaf tests (suites excluded; `# TODO` / `# SKIP` directives are not failures), in report order. */
  readonly failedNames: readonly string[]
  /** Fuzzer cases swept (`<cases> ... x <reps> seeds` test names: sum of cases x reps), 0 when none reported. */
  readonly seedCases: number
  /** The runner's own `# duration_ms` summary, null when absent. */
  readonly durationMs: number | null
  readonly detail: string
}

// @syntactic-regex: node:test TAP summary line (`# pass 12`)
const SUMMARY_RE = /^# (tests|pass|fail|cancelled|duration_ms) (\d+(?:\.\d+)?)$/
// @syntactic-regex: TAP test point (`[indent]ok|not ok <n> - <name>[ # DIRECTIVE]`)
const POINT_RE = /^( *)(ok|not ok) \d+ - (.*)$/
// @syntactic-regex: TAP directive suffix (an unescaped ` # TODO|SKIP` after the name)
const DIRECTIVE_RE = /(?<!\\) # (?:TODO|SKIP)\b.*$/i
// @syntactic-regex: fuzzer test-name grammar (`<oracle>: <cases> <what> x <reps> seeds`)
const SEED_NAME_RE = /: (\d+) [^:]* x (\d+) seeds$/

const unescapeName = (s: string): string => s.replace(/\\#/g, '#').replace(/\\\\/g, '\\')

/** The YAML diagnostic block under a test point declares `type: 'suite'` (a describe, not a leaf test). */
function isSuitePoint(lines: readonly string[], at: number, indent: string): boolean {
  for (let j = at + 1; j < lines.length; j++) {
    const l = lines[j]!
    if (l === `${indent}  ...`) return false
    if (l === `${indent}  type: 'suite'`) return true
    if (!l.startsWith(`${indent}  `)) return false
  }
  return false
}

/** No TAP was read (the suites' result frame never arrived): the counts of an inconclusive run. */
const NO_TAP = {
  verdict: 'inconclusive',
  passedTests: 0,
  failedTests: 0,
  failedNames: [],
  seedCases: 0,
  durationMs: null,
} as const

/**
 * Classify one `node --test --test-reporter=tap` run from how it ended and its output (stderr is detail only). The exit
 * goes through merge-infra-verdict: a timeout / kill / spawn failure is `inconclusive` whatever the TAP says, and an
 * exit is conclusive only when the TAP summary names a verdict (a failing test, or a green with a swept seed).
 */
export function classifyFuzzRun(exit: ChildExit, stdout: string, stderr: string): FuzzRunClass {
  const lines = stdout.split(/\r?\n/)
  const summary = new Map<string, number>()
  const failedNames: string[] = []
  let seedCases = 0
  lines.forEach((line, i) => {
    const s = SUMMARY_RE.exec(line)
    if (s) summary.set(s[1]!, Number(s[2]))
    const p = POINT_RE.exec(line)
    if (!p || DIRECTIVE_RE.test(p[3]!)) return
    const name = unescapeName(p[3]!)
    const seeds = SEED_NAME_RE.exec(name)
    if (seeds) seedCases += Number(seeds[1]) * Number(seeds[2])
    if (p[2] === 'not ok' && !isSuitePoint(lines, i, p[1]!)) failedNames.push(name)
  })
  const passedTests = summary.get('pass') ?? 0
  const failedTests = (summary.get('fail') ?? 0) + (summary.get('cancelled') ?? 0)
  const base = {
    passedTests,
    failedTests,
    failedNames: [...new Set(failedNames)],
    seedCases,
    durationMs: summary.get('duration_ms') ?? null,
  }
  const tail = stderr.trim().split('\n').at(-1) ?? ''
  const suffix = tail ? `: ${tail}` : ''
  /** Why an exited run named no verdict (more precise than childVerdict's generic no_verdict detail). */
  let gap = ''
  const noVerdict = (why: string): null => {
    gap = why
    return null
  }
  const read = childVerdict(exit, 'kernel fp fuzz', code => {
    if (!summary.has('pass') || !summary.has('fail'))
      return noVerdict(`no node:test summary (exit ${code})${suffix}`)
    if (failedTests > 0)
      return { verdict: 'fail' as const, detail: `${failedTests} failing test(s)` }
    if (code !== 0) return noVerdict(`runner exit ${code} with 0 failing tests${suffix}`)
    if (passedTests === 0) return noVerdict('no test ran')
    // node:test counts an empty or fully filtered file as a passing test: a green needs a swept fuzzer seed.
    if (seedCases === 0) return noVerdict('no fuzzer seed swept')
    return { verdict: 'pass' as const, detail: `${passedTests} passing test(s)` }
  })
  return foldInfraVerdict<{ verdict: 'pass' | 'fail'; detail: string }, FuzzRunClass>(read, {
    conclusive: v => ({ ...base, ...v }),
    inconclusive: (_fault, detail) => ({ verdict: 'inconclusive', ...base, detail: gap || detail }),
  })
}

// @syntactic-regex: the clean-twin fuzzer's own breach lines (`<KIND> {json}`, `settleFuzzerRun`)
const BREACH_RE =
  /^(?:CLEAN_TWIN_FP|PERSISTED_DRIFT|NOISE_RECALL_REGRESSION|BMC_RECALL_REGRESSION|TIERB_RECALL_FLIP) \{.*\}$/

export type SoakClass = Pick<FuzzRunClass, 'verdict' | 'failedNames' | 'detail'>

/**
 * Classify the soak from its exit and stderr: exit 0 passes; exit 1 / 2 fails when it names a breach. An exit 2 without one
 * (a vacuous or unusable run), a pool fault (75) and a killed run name no verdict.
 */
export function classifySoak(exit: ChildExit, stderr: string): SoakClass {
  const breaches = stderr.split(/\r?\n/).filter(l => BREACH_RE.test(l))
  const read = childVerdict(exit, 'clean-twin soak', code => {
    if (code === 0) return { verdict: 'pass' as const, detail: 'soak clean' }
    if ((code === 1 || code === 2) && breaches.length > 0)
      return { verdict: 'fail' as const, detail: `${breaches.length} soak breach(es)` }
    return null
  })
  return foldInfraVerdict<{ verdict: 'pass' | 'fail'; detail: string }, SoakClass>(read, {
    conclusive: v => ({ ...v, failedNames: v.verdict === 'fail' ? breaches : [] }),
    inconclusive: (_fault, detail) => ({
      verdict: 'inconclusive',
      failedNames: [],
      detail: `${detail}: ${stderr.trim().split('\n').at(-1) ?? ''}`,
    }),
  })
}

/** The suites' class with the soak folded in: a failure of either wins, then an inconclusive one. */
export function foldSoak(suites: FuzzRunClass, soak: SoakClass): FuzzRunClass {
  const verdict = (['fail', 'inconclusive', 'pass'] as const).find(
    v => suites.verdict === v || soak.verdict === v,
  )!
  return {
    ...suites,
    verdict,
    failedTests: suites.failedTests + soak.failedNames.length,
    failedNames: [...suites.failedNames, ...soak.failedNames],
    detail: `${suites.detail}; ${soak.detail}`,
  }
}

// ---------------------------------------------------------------------------------------------
// Remote run
// ---------------------------------------------------------------------------------------------

export interface FuzzReceipt {
  readonly schema: typeof KERNEL_FP_FUZZ_SCHEMA
  readonly sha: string
  readonly node: string
  readonly ok: boolean
  readonly verdict: FuzzVerdict
  readonly durationMs: number
  readonly passedTests: number
  readonly failedTests: number
  readonly failedNames: readonly string[]
  readonly seedCases: number
  readonly detail: string
  readonly generatedAt: string
}

export type BacklogFiling =
  | { readonly kind: 'not_needed' }
  | { readonly kind: 'dry_run'; readonly id: string }
  | {
      readonly kind: 'filed'
      readonly id: string
      readonly action: 'added' | 'deduped' | 'escalated' | 'exists'
      readonly namesWithheld: readonly LintFinding[]
    }

export type FuzzOutcome =
  | {
      readonly action: 'deferred'
      readonly reason: 'no_admissible_node' | 'remote_unreachable'
      readonly sha: string
      readonly detail: string
    }
  | {
      readonly action: 'ran'
      readonly receipt: FuzzReceipt
      readonly receiptPath: string | null
      readonly backlog: BacklogFiling
    }

export interface FuzzOptions {
  readonly sha: string
  readonly repoDir: string
  readonly stateDir: string
  readonly receiptPath: string
  readonly dryRun: boolean
  readonly env: Env
  readonly scheduler: SchedulerSpawn
  readonly now: () => Date
  readonly say: (line: string) => void
}

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

type RunName = 'suites' | 'soak'

/** Node-side command: each run under `timeout`, then its `<marker> <nonce>.<run> rc=<n> out=<base64>` line; exit 0. */
function remoteFuzzCommand(nonce: string): string {
  const sec = Math.ceil(FUZZ_BUDGET_MS / 1000)
  const framed = (run: RunName, argv: readonly string[], redirect: string): string[] => [
    `timeout -k 10 ${sec} ${argv.map(shellQuote).join(' ')} </dev/null ${redirect}`,
    'rc=$?',
    `printf '%s %s rc=%s out=' ${RESULT_MARKER} ${nonce}.${run} "$rc"`,
    'base64 -w0 "$o"',
    "printf '\\n'",
  ]
  const suites = ['node', '--test', '--test-reporter=tap', ...KERNEL_FP_FUZZ_SUITES]
  return [
    'o="$(mktemp)" || exit 0',
    ...framed('suites', suites, '>"$o"'),
    // The soak reports its breaches on stderr; its stdout is one summary line.
    ...framed('soak', ['node', ...KERNEL_FP_FUZZ_SOAK], '>/dev/null 2>"$o"'),
    'rm -f "$o"',
    'exit 0',
  ].join('; ')
}

function lastJson(stdout: string): Record<string, unknown> | null {
  const last = stdout.trim().split('\n').at(-1) ?? ''
  if (!last.startsWith('{')) return null
  try {
    const v: unknown = JSON.parse(last)
    return v !== null && typeof v === 'object' && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : null
  } catch {
    return null // an unparsed scheduler answer is no placement / no result: the caller reports it
  }
}

type Picked = { readonly node: string; readonly host: string; readonly leaseId: string | null }

function pickNode(o: FuzzOptions): Picked | { readonly wait: string } {
  const args = ['pick', '--job', JOB_KIND, '--exclude-node', 'local']
  args.push('--lease-pid', String(process.pid), '--json')
  const r = o.scheduler(args, { cwd: o.repoDir, env: o.env, timeoutMs: TRANSPORT_MS })
  const d = lastJson(r.stdout)
  if (d?.action !== 'place' || typeof d.node !== 'string' || d.node === 'local') {
    return { wait: typeof d?.reason === 'string' ? d.reason : `no decision (exit ${r.status})` }
  }
  const host = typeof d.host === 'string' ? d.host : d.node
  return { node: d.node, host, leaseId: typeof d.leaseId === 'string' ? d.leaseId : null }
}

interface RunFrame {
  /** The node shell's `$?` for the run (124 = coreutils timeout, > 128 = killed). */
  readonly exit: ChildExit
  readonly output: string
}
type RemoteRun =
  | { readonly kind: 'ran'; readonly cls: FuzzRunClass }
  | { readonly kind: 'unreachable'; readonly detail: string }

function runOnNode(o: FuzzOptions, p: Picked): RemoteRun {
  const nonce = randomBytes(8).toString('hex')
  const args = ['remote-exec', '--host', p.host, '--node-name', p.node, '--repo', o.repoDir]
  args.push('--base-ref', o.sha, '--job-name', `kernel-fp-fuzz-${o.sha.slice(0, 12)}`)
  args.push('--job-kind', JOB_KIND, '--cmd', remoteFuzzCommand(nonce), '--json')
  const timeoutMs = RUN_BUDGET_MS // = the lease hold's budget (runKernelFpFuzz)
  const r: RunResult = o.scheduler(args, { cwd: o.repoDir, env: o.env, timeoutMs })
  const lines = r.stderr.split('\n')
  const frameOf = (run: RunName): RunFrame | null => {
    const prefix = `${RESULT_MARKER} ${nonce}.${run} `
    const line = lines.findLast(l => l.startsWith(prefix))
    if (line === undefined) return null
    // @syntactic-regex: result frame grammar written by remoteFuzzCommand
    const m = /^rc=(\d+) out=([A-Za-z0-9+/=]*)$/.exec(line.slice(prefix.length))
    if (m === null) return null
    return { exit: shellExit(Number(m[1])), output: Buffer.from(m[2]!, 'base64').toString('utf8') }
  }
  const [suites, soak] = [frameOf('suites'), frameOf('soak')]
  const res = lastJson(r.stdout)
  const why = String(res?.reason ?? res?.error ?? `scheduler exit ${r.status ?? 'signal'}`)
  const lost = (run: RunName): string =>
    `remote-exec @${p.host} returned no ${run} result line (${why})`
  // Each run is classified on its own frame: a lost one is inconclusive and never discards the other's counterexample.
  const cls = foldSoak(
    suites === null
      ? { ...NO_TAP, detail: lost('suites') }
      : classifyFuzzRun(suites.exit, suites.output, r.stderr),
    soak === null
      ? { verdict: 'inconclusive', failedNames: [], detail: lost('soak') }
      : classifySoak(soak.exit, soak.output),
  )
  const complete = suites !== null && soak !== null
  if (!complete && cls.verdict !== 'fail' && res?.fallbackLocal === true)
    return { kind: 'unreachable', detail: `${p.host}: ${why}` }
  return { kind: 'ran', cls }
}

/** The pick's lease held across the whole blocking fuzz run (pool-lease-hold), released through the scheduler. */
function fuzzLeaseHold(o: FuzzOptions, p: Picked): PoolLeaseHold {
  return {
    leaseId: p.leaseId,
    jobKind: JOB_KIND,
    env: o.env,
    now: () => o.now().getTime(),
    tag: 'KERNEL_FP_FUZZ',
    say: o.say,
    release: id => {
      const args = ['release', '--lease-id', id, '--json']
      const r = o.scheduler(args, { cwd: o.repoDir, env: o.env, timeoutMs: TRANSPORT_MS })
      return lastJson(r.stdout)?.released === true
    },
  }
}

// ---------------------------------------------------------------------------------------------
// P0 filing
// ---------------------------------------------------------------------------------------------

export const backlogIdFor = (sha: string): string => `kernel-fp-fuzz-${sha.slice(0, 12)}`

function lintFindings(input: BacklogInput & { id: string }, now: string): LintFinding[] {
  const item: BacklogItem = { ...input, status: 'open', createdAt: now, updatedAt: now }
  const [verdict] = lintDispatchJobs([{ stream: item.id, promptFile: `<${item.id}.md>` }], {
    isClaudeJob: () => true,
    readFile: () => generatedBrief(item),
  }).jobs
  return verdict?.status === 'pass' ? [] : (verdict?.findings ?? [{ id: 'unlinted', line: 0 }])
}

/** The p0 row for a failing run: names the failing tests unless a name trips the brief lint (then the receipt does). */
export function kernelFpFuzzBacklogInput(
  receipt: FuzzReceipt,
  receiptPath: string,
  now: string,
): {
  readonly input: BacklogInput & { id: string }
  readonly namesWithheld: readonly LintFinding[]
} {
  const short = receipt.sha.slice(0, 12)
  const head =
    `Kernel FP fuzz regression at ${short}: ${receipt.failedTests} failing test(s) in the post-merge kernel ` +
    `property fuzzer + parity pin run on ${receipt.node}`
  const close =
    'Reproduce on that commit with node --test on both suites, or with the clean-twin fuzzer soak, then restore the 0 FP clean-twin result ' +
    `(full receipt: ${receiptPath}, schema ${KERNEL_FP_FUZZ_SCHEMA}).`
  const names =
    receipt.failedNames.length > 0 ? receipt.failedNames : ['(runner reported no test name)']
  const row = (summary: string): BacklogInput & { id: string } => ({
    id: backlogIdFor(receipt.sha),
    source: KERNEL_FP_FUZZ_SOURCE,
    track: 'recall',
    priority: 'p0',
    urgency: 'interrupt',
    files: [...KERNEL_FP_FUZZ_SUITES, KERNEL_FP_FUZZ_SOAK[0]],
    summary,
    ref: `kernel-fp-fuzz:${receipt.sha}`,
  })
  const named = row(`${head}: ${names.map(n => JSON.stringify(n)).join(', ')}. ${close}`)
  const findings = lintFindings(named, now)
  if (findings.length === 0) return { input: named, namesWithheld: [] }
  return {
    input: row(`${head} (test names withheld from this brief, see receipt). ${close}`),
    namesWithheld: findings,
  }
}

function fileP0(o: FuzzOptions, receipt: FuzzReceipt): BacklogFiling {
  const now = o.now().toISOString()
  const { input, namesWithheld } = kernelFpFuzzBacklogInput(receipt, o.receiptPath, now)
  if (namesWithheld.length > 0) {
    const ids = namesWithheld.map(f => `${f.id}@L${f.line}`).join(',')
    o.say(`KERNEL_FP_FUZZ_BRIEF_LINT id=${input.id} names_withheld findings=${ids}`)
  }
  const action = mutateBacklog(join(o.stateDir, BACKLOG_FILENAME), items => {
    if (items.some(i => i.id === input.id)) return { items: null, result: 'exists' as const }
    const added = addItem(items, input, now)
    return { items: added.items, result: added.action }
  })
  signalDrainerWake({ stateDir: o.stateDir, reason: `kernel-fp-fuzz ${input.id}` })
  return { kind: 'filed', id: input.id, action, namesWithheld }
}

/** One post-merge fuzz pass (see the module doc). Never runs a suite on this host. */
export function runKernelFpFuzz(o: FuzzOptions): FuzzOutcome {
  const picked = pickNode(o)
  if ('wait' in picked) {
    o.say(
      `KERNEL_FP_FUZZ_DEFERRED sha=${o.sha.slice(0, 12)} reason=no_admissible_node (${picked.wait})`,
    )
    return { action: 'deferred', reason: 'no_admissible_node', sha: o.sha, detail: picked.wait }
  }
  const started = Date.now()
  const run = holdLeaseForWork(fuzzLeaseHold(o, picked), {
    kind: 'blocking',
    budgetMs: RUN_BUDGET_MS,
    run: () => runOnNode(o, picked),
  })
  const wallMs = Date.now() - started
  if (run.kind === 'unreachable') {
    o.say(
      `KERNEL_FP_FUZZ_DEFERRED sha=${o.sha.slice(0, 12)} reason=remote_unreachable (${run.detail})`,
    )
    return { action: 'deferred', reason: 'remote_unreachable', sha: o.sha, detail: run.detail }
  }
  const { cls } = run
  const receipt: FuzzReceipt = {
    schema: KERNEL_FP_FUZZ_SCHEMA,
    sha: o.sha,
    node: picked.node,
    ok: cls.verdict === 'pass',
    verdict: cls.verdict,
    durationMs: cls.durationMs ?? wallMs,
    passedTests: cls.passedTests,
    failedTests: cls.failedTests,
    failedNames: cls.failedNames,
    seedCases: cls.seedCases,
    detail: cls.detail,
    generatedAt: o.now().toISOString(),
  }
  if (o.dryRun) {
    const backlog: BacklogFiling =
      cls.verdict === 'fail' ? { kind: 'dry_run', id: backlogIdFor(o.sha) } : { kind: 'not_needed' }
    return { action: 'ran', receipt, receiptPath: null, backlog }
  }
  writeFileAtomic(o.receiptPath, `${JSON.stringify(receipt, null, 2)}\n`)
  const backlog = cls.verdict === 'fail' ? fileP0(o, receipt) : ({ kind: 'not_needed' } as const)
  return { action: 'ran', receipt, receiptPath: o.receiptPath, backlog }
}

export function exitCodeOf(outcome: FuzzOutcome): number {
  if (outcome.action === 'deferred') return 0
  switch (outcome.receipt.verdict) {
    case 'pass':
      return 0
    case 'fail':
      return 1
    case 'inconclusive':
      return INFRA_FAULT_EXIT
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

class UsageError extends Error {}

function resolveSha(repoDir: string, ref: string, env: Env): string {
  const r = spawnSync(
    'git',
    ['-C', repoDir, 'rev-parse', '--verify', '--quiet', `${ref}^{commit}`],
    {
      encoding: 'utf8',
      env,
    },
  )
  const sha = String(r.stdout ?? '').trim()
  if (r.status !== 0 || !SHA_RE.test(sha))
    throw new UsageError(`cannot resolve commit ${JSON.stringify(ref)} in ${repoDir}`)
  return sha
}

function main(argv: readonly string[], env: Env): number {
  let opts: FuzzOptions
  let json: boolean
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        sha: { type: 'string' },
        receipt: { type: 'string' },
        'repo-dir': { type: 'string' },
        'state-dir': { type: 'string' },
        'dry-run': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
      },
      strict: true,
      allowPositionals: false,
    })
    const repoDir = resolve(values['repo-dir'] ?? process.cwd())
    json = values.json
    opts = {
      sha: resolveSha(repoDir, values.sha ?? env.KOVO_LANDING_SHA ?? 'HEAD', env),
      repoDir,
      stateDir: resolve(values['state-dir'] ?? resolveKovoStateDir(env)),
      receiptPath: resolve(values.receipt ?? join(homedir(), 'runs', 'kernel-fp-fuzz-latest.json')),
      dryRun: values['dry-run'],
      env,
      scheduler: spawnPoolScheduler,
      now: () => new Date(),
      say: line => process.stderr.write(`[kernel-fp-fuzz] ${line}\n`),
    }
  } catch (err) {
    process.stderr.write(`[kernel-fp-fuzz] usage: ${(err as Error).message}\n`)
    return 2
  }
  const outcome = runKernelFpFuzz(opts)
  if (json) process.stdout.write(`${JSON.stringify(outcome)}\n`)
  else if (outcome.action === 'ran' && outcome.receipt.verdict !== 'pass') {
    const r = outcome.receipt
    process.stderr.write(
      `[kernel-fp-fuzz] ${r.verdict.toUpperCase()} sha=${r.sha.slice(0, 12)} node=${r.node} ` +
        `failed=${r.failedTests} (${r.detail})${outcome.backlog.kind === 'filed' ? ` backlog=${outcome.backlog.id}` : ''}\n`,
    )
  }
  return exitCodeOf(outcome)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), process.env)
}
