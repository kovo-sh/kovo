/**
 * Merge-infra verdicts: the ONE place where a child-process / probe observation becomes something the merge
 * infrastructure may act on (scripts/merge-batch.mjs, merge-batch-*, merge-train-*, kovo-dispatch-repair-claim).
 *
 * A crash, spawn failure, timeout, kill or a run that named no verdict says nothing about the code under test, so
 * it is `inconclusive` (retry / GATE_UNAVAILABLE / keep waiting), never a terminal status (blame, MAIN_RED,
 * BLOCKED_KERNEL_REVIEW, "0 failures", "owner done"). Only a parsed, complete verdict is `conclusive`.
 *
 * Guarded by tests/merge-infra-verdict-guard.test.ts: a merge-infra or pool / gate transport module that observes a
 * child exit (`close` / `exit` handlers, `.signal`, `.exitCode`, `ETIMEDOUT`, a spawnSync `.status` / `.error`, a
 * fault exit code such as 75 / 124 / 137) or sets a blame status outside a function using this module fails the gate.
 */
import { constants as osConstants } from 'node:os'
import { resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'

/**
 * EX_TEMPFAIL: a gate (worker-gate.sh `INFRA_FAULT`) or its transport (pool-scheduler `remote-gate`: node
 * unreachable, bundle / ssh fault, a killed remote run) ended without a verdict -> run it elsewhere, never blame.
 */
export const INFRA_FAULT_EXIT = 75

/**
 * A remote job RAN and produced commits, but their hand-back (out.bundle step / pull-back) failed, so they are
 * stranded on the node (pool-scheduler REMOTE_JOB_KEPT / REMOTE_BUNDLE_KEPT). No verdict: never a FAIL, blame or
 * rejection on the branch, and never retried elsewhere (INFRA_FAULT_EXIT would re-run a completed job).
 */
export const RESULT_STRANDED_EXIT = 76

/**
 * How a remote job ended, as its exit (pool-scheduler remote-exec / remote-gate). The ONE producer vocabulary that
 * gateVerdict classifies: `not_run` (launch / node lost: retry elsewhere), `stranded` (ran, commits kept on the node),
 * `status` (the job's own read-back status, which may be 0).
 */
export type RemoteJobEnd =
  | { readonly kind: 'not_run' }
  | { readonly kind: 'stranded' }
  | { readonly kind: 'status'; readonly code: number }

export function remoteJobEndExit(end: RemoteJobEnd): number {
  switch (end.kind) {
    case 'not_run':
      return INFRA_FAULT_EXIT
    case 'stranded':
      return RESULT_STRANDED_EXIT
    case 'status': // a job's own 75 / 76 reads back as a fault: fails closed to no verdict, never to a FAIL
      return end.code
    default:
      return assertNever(end)
  }
}

/**
 * Why an observation produced no usable verdict (`remote`: origin refused / could not be reached for a landing push;
 * `stranded`: the job ran but its result never came back, RESULT_STRANDED_EXIT).
 */
export type InfraFault =
  | 'setup'
  | 'spawn'
  | 'timeout'
  | 'crash'
  | 'no_verdict'
  | 'remote'
  | 'stranded'

export type InfraVerdict<T> =
  | { readonly kind: 'conclusive'; readonly value: T }
  | { readonly kind: 'inconclusive'; readonly fault: InfraFault; readonly detail: string }

export const conclusive = <T,>(value: T): InfraVerdict<T> => ({ kind: 'conclusive', value })
export const inconclusive = (fault: InfraFault, detail: string): InfraVerdict<never> => ({
  kind: 'inconclusive',
  fault,
  detail,
})

export function assertNever(x: never): never {
  throw new Error(`merge-infra-verdict: unhandled variant ${JSON.stringify(x)}`)
}

/** Exhaustive fold: every caller handles the inconclusive case explicitly. */
export function foldInfraVerdict<T, R>(
  v: InfraVerdict<T>,
  on: {
    readonly conclusive: (value: T) => R
    readonly inconclusive: (fault: InfraFault, detail: string) => R
  },
): R {
  switch (v.kind) {
    case 'conclusive':
      return on.conclusive(v.value)
    case 'inconclusive':
      return on.inconclusive(v.fault, v.detail)
    default:
      return assertNever(v)
  }
}

/** How a child process ended, as observed (local spawn, spawnSync, or a remote shell's `$?`). */
export type ChildExit =
  | { readonly kind: 'spawn_error'; readonly message: string }
  | { readonly kind: 'timed_out'; readonly detail: string }
  | { readonly kind: 'signaled'; readonly signal: string }
  | { readonly kind: 'exited'; readonly code: number }

/** `child_process` close(code, signal) -> ChildExit (`timedOut`: the caller's own wall clock fired the kill). */
export function closeExit(code: number | null, signal: string | null, timedOut: string): ChildExit {
  if (timedOut) return { kind: 'timed_out', detail: timedOut }
  if (signal !== null) return { kind: 'signaled', signal }
  return code === null ? { kind: 'signaled', signal: 'unknown' } : { kind: 'exited', code }
}

/**
 * A `spawnSync` result -> ChildExit: ETIMEDOUT is the caller's own `timeout` firing, any other `error` (ENOENT,
 * ENOBUFS: the child was killed for overflowing maxBuffer) is a spawn fault, else the observed close.
 */
export function spawnSyncExit(r: {
  readonly error?: Error
  readonly status: number | null
  readonly signal: string | null
}): ChildExit {
  if (r.error && (r.error as NodeJS.ErrnoException).code === 'ETIMEDOUT')
    return { kind: 'timed_out', detail: r.error.message }
  if (r.error) return { kind: 'spawn_error', message: r.error.message }
  return closeExit(r.status, r.signal, '')
}

/** A shell `$?`: 124 = coreutils `timeout` expiry, > 128 = killed by signal `rc - 128`. */
export function shellExit(rc: number): ChildExit {
  if (rc === 124) return { kind: 'timed_out', detail: 'rc=124' }
  if (rc > 128) return { kind: 'signaled', signal: `SIG#${rc - 128}` }
  return { kind: 'exited', code: rc }
}

/** Shell-convention status of a ChildExit (the inverse of shellExit): signal -> 128 + n, timeout 124, spawn 127. */
export function exitStatus(exit: ChildExit): number {
  switch (exit.kind) {
    case 'exited':
      return exit.code
    case 'timed_out':
      return 124
    case 'spawn_error':
      return 127
    case 'signaled':
      return (
        128 + (osConstants.signals[exit.signal as NodeJS.Signals] ?? osConstants.signals.SIGKILL)
      )
    default:
      return assertNever(exit)
  }
}

/**
 * Child exit -> verdict. Only an exit whose output `parse` turns into a complete verdict is conclusive; `parse`
 * returns null when the run named no verdict (e.g. non-zero exit without per-file results).
 */
export function childVerdict<T>(
  exit: ChildExit,
  label: string,
  parse: (code: number) => T | null,
): InfraVerdict<T> {
  switch (exit.kind) {
    case 'spawn_error':
      return inconclusive('spawn', `${label}: spawn failed: ${exit.message}`)
    case 'timed_out':
      return inconclusive('timeout', `${label}: timed out (${exit.detail})`)
    case 'signaled':
      return inconclusive('crash', `${label}: killed by ${exit.signal}`)
    case 'exited': {
      const value = parse(exit.code)
      return value === null
        ? inconclusive('no_verdict', `${label}: exited ${exit.code} without a verdict`)
        : conclusive(value)
    }
    default:
      return assertNever(exit)
  }
}

/**
 * The exits a gate itself names as verdicts, read from that gate script's own exit contract: every other exit (a
 * runtime throw's top-level catch, OOM, an unexpected status) is `inconclusive('no_verdict')` (retried, never cached,
 * never a branch verdict). Built only by `verdictExits` / `verdictExitsReading`, so a free `code => code` catch-all
 * cannot reach gateVerdict (guarded by scripts/static-invariants/gate-exit-verdict-allowlist.mts).
 */
export class VerdictExits<T> {
  readonly codes: readonly number[]
  /** The verdict of a listed exit (null: the run named no verdict, e.g. its result line is missing). */
  readonly read: (code: number) => T | null
  /** Exits the gate itself names as faults (usage, host fault, git read): no verdict, never a branch FAIL. */
  readonly faults: ReadonlyMap<number, string>

  /** Only the module's factories construct one (nominal: a bare `{ codes, read }` or function is never accepted). */
  private constructor(
    codes: readonly number[],
    read: (code: number) => T | null,
    faults: ReadonlyMap<number, string>,
  ) {
    this.codes = codes
    this.read = read
    this.faults = faults
    for (const c of codes)
      if (!Number.isInteger(c) || c < 0 || exitFault(c, 'verdict exit') !== null)
        throw new Error(`verdictExits: exit ${c} is an infra fault, never a verdict`)
    for (const [c, name] of faults)
      if (!Number.isInteger(c) || c < 0 || codes.includes(c))
        throw new Error(`gateExits: fault exit ${c} (${name}) is also a verdict exit`)
    Object.freeze(this)
  }

  /** @internal the factories below; a fault exit (gateVerdict's fixed table) throws at construction. */
  static of<T>(
    codes: readonly number[],
    read: (code: number) => T | null,
    faults: ReadonlyMap<number, string> = new Map(),
  ): VerdictExits<T> {
    return new VerdictExits(Object.freeze([...codes]), read, faults)
  }

  /**
   * The same declared vocabulary (verdict and fault exits) whose verdict also reads the run's output: `read` sees
   * the declared verdict of a listed exit and may return null (the run printed no verdict).
   */
  reading<U>(read: (code: number, verdict: T) => U | null): VerdictExits<U> {
    return VerdictExits.of(
      this.codes,
      code => {
        const v = this.read(code)
        return v === null ? null : read(code, v)
      },
      this.faults,
    )
  }
}

/**
 * A gate script's own exit vocabulary, declared (exported) next to its main(): `verdicts` maps each verdict exit to
 * its verdict, `faults` names each exit the gate uses for "no verdict" (usage, host fault, git read). Callers import
 * the declaration and pass it to gateVerdict / syncGateVerdict; never a local guess (guarded by
 * scripts/static-invariants/gate-exit-verdict-allowlist.mts).
 */
export function gateExits<
  const M extends Readonly<Record<number, NonNullable<unknown>>>,
  const F extends Readonly<Record<string, number>>,
>(decl: { readonly verdicts: M; readonly faults: F }): VerdictExits<M[keyof M]> {
  const verdicts = new Map<number, M[keyof M]>()
  for (const key of Object.keys(decl.verdicts))
    verdicts.set(Number(key), decl.verdicts[key as keyof M])
  const faults = new Map<number, string>()
  for (const [name, code] of Object.entries(decl.faults)) faults.set(code, name)
  return VerdictExits.of([...verdicts.keys()], code => verdicts.get(code) ?? null, faults)
}

/** `verdictExits({ 0: 'pass', 1: 'fail' })`: each listed exit IS the verdict; any other exit names none. */
export function verdictExits<const M extends Readonly<Record<number, NonNullable<unknown>>>>(
  table: M,
): VerdictExits<M[keyof M]> {
  const verdicts = new Map<number, M[keyof M]>()
  for (const key of Object.keys(table)) verdicts.set(Number(key), table[key as keyof M])
  return VerdictExits.of([...verdicts.keys()], code => verdicts.get(code) ?? null)
}

/**
 * Listed exits whose verdict also reads the run's output (`read` may still return null: no verdict printed). An
 * exit outside `codes` never reaches `read`.
 */
export function verdictExitsReading<T>(
  codes: readonly number[],
  read: (code: number) => T | null,
): VerdictExits<T> {
  return VerdictExits.of(codes, read)
}

/**
 * The fixed fault table of a shell status: 75 (INFRA_FAULT_EXIT) is `setup` and 126 / 127 (not executable / not
 * found) are `spawn`: the gate never named a verdict, so the caller retries elsewhere; 76 (RESULT_STRANDED_EXIT) is
 * `stranded`: no verdict, but the job ran, so recover its kept commits; 124 / > 128 are timeout / crash (shellExit).
 * null: an ordinary exit, which is a verdict only when the caller's VerdictExits lists it.
 */
export function exitFault(rc: number, label: string): InfraVerdict<never> | null {
  if (rc === INFRA_FAULT_EXIT)
    return inconclusive('setup', `${label}: exit ${rc} (infra fault, no verdict; retry elsewhere)`)
  if (rc === RESULT_STRANDED_EXIT)
    return inconclusive(
      'stranded',
      `${label}: exit ${rc} (ran, result stranded on the node; recover, never retry)`,
    )
  if (rc === 126 || rc === 127)
    return inconclusive('spawn', `${label}: exit ${rc} (the gate command did not run)`)
  const exit = shellExit(rc)
  return exit.kind === 'exited' ? null : childVerdict<never>(exit, label, () => null)
}

/**
 * A gate's shell status (local `worker-gate.sh`, `pool-scheduler remote-gate`, one shard) -> verdict: a fault exit
 * (exitFault) is inconclusive, a listed exit is `exits.read`'s verdict, and every other exit is
 * `inconclusive('no_verdict')`: an exit the gate does not name as a verdict says nothing about the code under test.
 */
export function gateVerdict<T>(rc: number, label: string, exits: VerdictExits<T>): InfraVerdict<T> {
  // Runtime brand too: an untyped `.mjs` caller cannot hand gateVerdict a bare function or table either.
  if (!(exits instanceof VerdictExits))
    throw new TypeError(
      `${label}: gateVerdict needs verdictExits(...) / verdictExitsReading(...), not a free parse`,
    )
  const fault = exitFault(rc, label)
  if (fault) return fault
  const declared = exits.faults.get(rc)
  if (declared !== undefined)
    return inconclusive(
      'no_verdict',
      `${label}: exit ${rc} (declared ${declared} fault, no verdict)`,
    )
  if (!exits.codes.includes(rc))
    return inconclusive(
      'no_verdict',
      `${label}: exited ${rc}, not a verdict exit (${exits.codes.join('/')})`,
    )
  return childVerdict({ kind: 'exited', code: rc }, label, exits.read)
}

/**
 * scripts/worker-gate.sh's exit contract (and every gate that relays it: pool-scheduler remote-gate, a shard, a
 * preflight): 0 PASS, 1 FAIL (the verdict is the rc itself). 75 is INFRA_FAULT (exitFault); 2 is a usage / setup
 * error: no verdict on the tree.
 */
export const WORKER_GATE_EXITS = verdictExits({ 0: 0, 1: 1 })

/**
 * A static check's exit contract (scripts/check-*, scripts/run-static-checks.ts per check): 0 ok, 1 violations. 2 is
 * a usage / setup error (a missing baseline, an unreadable input, a top-level catch): no verdict on the tree.
 */
export const STATIC_CHECK_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })

/** `node --test`'s documented exit contract: 0 every test passed, 1 a test failed; anything else names no verdict. */
export const NODE_TEST_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })

/**
 * `npm run build` (merge-stream.sh prepare_build: `vite build` under npm): 0 built, 1 the build failed on the tree.
 * Every other exit (npm's own crash, a kill) names no verdict.
 */
export const NPM_BUILD_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })

/**
 * scripts/verify-flip-gates.sh's exit contract (merge-early-layer1.sh, `--layer1` and `--rescore`): 0 every leg
 * passed, 1 a leg failed; 2 (usage_error) and 3 (a missing prerequisite: node, a Layer-2 runner) name no verdict.
 */
export const FLIP_GATES_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2, prerequisite: 3 },
})

/** A failure that names nobody to blame is the check faulting, not a verdict on any member. */
export function blameVerdict<B>(blamed: readonly B[], detail: string): InfraVerdict<readonly B[]> {
  return blamed.length ? conclusive(blamed) : inconclusive('no_verdict', detail)
}

/**
 * The ONE outcome of every merge-batch gate, R3-05 review (preflight + landing tip) and landing push result. `violation`:
 * the check ran and named a verdict against the change (the row status decides retry vs terminal). `infra_fault`: it
 * never named one (crash, timeout, spawn failure, unreadable verdict, an origin that refused or was unreachable): the
 * ticket is retried / re-gated without spending a re-queue attempt, never settled failed, never lands, and is logged
 * once as a distinct MERGE_INFRA_FAULT line (infraFaultLine). Guarded by tests/merge-infra-verdict-guard.test.ts.
 */
export type MergeOutcome =
  | { readonly kind: 'pass' }
  | { readonly kind: 'violation'; readonly note: string }
  | { readonly kind: 'infra_fault'; readonly fault: InfraFault; readonly detail: string }

/**
 * `deps.kernelReview` contract: the train's typed TrainKernelReview, or an injected reviewer's bare verdict
 * `{ ok, note }` (hermetic tests). A bare verdict always ran, so it is pass / violation and never a fault.
 */
export type KernelReviewResult =
  | TrainKernelReview
  | { readonly ok: boolean; readonly note?: string }

/** A preflight or landing-tip R3-05 review -> outcome (a review that never ran is `infra_fault`, never a violation). */
export function reviewOutcome(r: KernelReviewResult): MergeOutcome {
  if (!('kind' in r)) return r.ok ? { kind: 'pass' } : { kind: 'violation', note: r.note ?? '' }
  switch (r.kind) {
    case 'pass':
      return { kind: 'pass' }
    case 'violation':
      return { kind: 'violation', note: r.note }
    case 'infra_fault':
      return faultOutcome('no_verdict', r.note)
    default:
      return assertNever(r)
  }
}

/**
 * A gate's wire result (`deps.gate` / makeDefaultGate / the speculative wrapper: `{ ok, unavailable?, fault? }`) ->
 * outcome. `unavailable` (exit 75, a kill, an unreachable host: gateOutcome) is an infra fault whatever `ok` says.
 */
export function gateResultOutcome(g: Readonly<Record<string, unknown>>): MergeOutcome {
  if (g.unavailable === true)
    return faultOutcome('setup', typeof g.fault === 'string' ? g.fault : '')
  return g.ok === true ? { kind: 'pass' } : { kind: 'violation', note: '' }
}

/**
 * Every fault kind a merge-outcome consumer can see: the InfraFault kinds plus `push_protection` (origin's pre-receive /
 * secret-scanning / ruleset refusal of a landing push: a verdict on the landing's content, re-pushing is refused again).
 */
export type FaultKind = InfraFault | 'push_protection'

/**
 * What a fault means to every consumer (queue verdictPatch, recall sweeper patchFor, landing publisher, kernel-review
 * CLI). `content`: a rejection of the change itself -> violation (spends attempts, never re-queued for free).
 * `head`: retriable infra fault observed on the ticket's own head run -> re-queued free but charged to the head's
 * RETRY_BUDGET. `environment`: retriable fault of the shared environment (origin outage) -> re-queued, never charged
 * to one head (landings halt on the ledgered incident until origin recovers).
 */
export type FaultClass = 'content' | 'head' | 'environment'

/** THE fault-kind table: the one exhaustive map every merge-outcome consumer routes through. */
export function faultClass(kind: FaultKind): FaultClass {
  switch (kind) {
    case 'push_protection':
      return 'content'
    case 'remote':
      return 'environment'
    case 'setup':
    case 'spawn':
    case 'timeout':
    case 'crash':
    case 'no_verdict':
    case 'stranded':
      return 'head'
    default:
      return assertNever(kind)
  }
}

const FAULT_KINDS: ReadonlySet<string> = new Set<FaultKind>([
  'setup',
  'spawn',
  'timeout',
  'crash',
  'no_verdict',
  'stranded',
  'remote',
  'push_protection',
])
const isFaultKind = (v: unknown): v is FaultKind => typeof v === 'string' && FAULT_KINDS.has(v)

/**
 * The ONE bounded retry budget of the merge train: re-queues a ticket may spend on RETRY_STATUSES (merge-status.mts;
 * merge-train-queue MAX_ATTEMPTS) and, separately counted, `head`-class infra faults one head may be re-queued for
 * free (`infraFaults`). A persistent head fault (a gate the branch hangs, a review that never names a verdict) ends
 * terminal after RETRY_BUDGET claims instead of re-queueing forever.
 */
export const RETRY_BUDGET = 3

/** A non-pass MergeOutcome: what a fault becomes. */
export type FaultOutcome = Exclude<MergeOutcome, { readonly kind: 'pass' }>

/** A fault -> outcome through the table: `content` faults are violations, every other kind an infra_fault. */
export function faultOutcome(fault: FaultKind, detail: string): FaultOutcome {
  if (fault === 'push_protection' || faultClass(fault) === 'content')
    return { kind: 'violation', note: detail }
  return { kind: 'infra_fault', fault, detail }
}

/**
 * Process exit code of an outcome (CLIs whose callers only read `$?`): pass 0, violation / content fault 1, a
 * retriable infra fault INFRA_FAULT_EXIT (75: no verdict, run it again) — never the same code as a violation.
 */
export function outcomeExitCode(o: MergeOutcome): number {
  switch (o.kind) {
    case 'pass':
      return 0
    case 'violation':
      return 1
    case 'infra_fault':
      return faultClass(o.fault) === 'content' ? 1 : INFRA_FAULT_EXIT
    default:
      return assertNever(o)
  }
}

/** How one consumer settles a merge-batch result row against the head's infra budget (`infraFaults` so far). */
export type RowSettlement =
  /** pass / violation (or a content fault): the row status decides (landed / RETRY_STATUSES budget / failed). */
  | { readonly kind: 'verdict' }
  /** Retriable infra fault: re-queue without spending an attempt; persist `infraFaults` (charged or not). */
  | { readonly kind: 'infra_retry'; readonly infraFaults: number }
  /** A `head` fault that spent the whole RETRY_BUDGET: terminal (failed / merge_blocked), never re-queued again. */
  | { readonly kind: 'infra_exhausted'; readonly infraFaults: number }

/**
 * A merge-batch result row (wire `outcome` + `fault` + `sha`) -> settlement. A row that names no head (`sha` empty:
 * merge lock never acquired, nothing gated) is contention, never charged; an infra_fault row with no / unknown
 * `fault` on a head is charged (`no_verdict`, fail closed).
 */
export function settleRow(
  row: { readonly outcome?: unknown; readonly fault?: unknown; readonly sha?: unknown },
  infraFaults: number,
): RowSettlement {
  if (row.outcome !== 'infra_fault') return { kind: 'verdict' }
  if (!row.sha) return { kind: 'infra_retry', infraFaults }
  const fault = isFaultKind(row.fault) ? row.fault : 'no_verdict'
  const cls = faultClass(fault)
  switch (cls) {
    case 'content':
      return { kind: 'verdict' }
    case 'environment':
      return { kind: 'infra_retry', infraFaults }
    case 'head': {
      const n = infraFaults + 1
      return n >= RETRY_BUDGET
        ? { kind: 'infra_exhausted', infraFaults: n }
        : { kind: 'infra_retry', infraFaults: n }
    }
    default:
      return assertNever(cls)
  }
}

/**
 * The settleRow row of one batched head when a WHOLE merge-batch run named no verdict (no per-head rows). A run that
 * never started (`spawn`: the merge-batch command itself could not be spawned) or that its caller's own shutdown
 * killed (`crash` while `callerStopping`) gated no head: an environment fault, so the row names no head and is never
 * charged. Any other run fault ran on every batched head: one head fault each, bounded by RETRY_BUDGET.
 */
export function runFaultRow(
  fault: unknown,
  sha: string,
  callerStopping: boolean,
): { readonly outcome: 'infra_fault'; readonly fault: FaultKind; readonly sha: string } {
  const kind = isFaultKind(fault) ? fault : 'no_verdict'
  const environment = kind === 'spawn' || (kind === 'crash' && callerStopping)
  return { outcome: 'infra_fault', fault: kind, sha: environment ? '' : sha }
}

export const MERGE_INFRA_FAULT_TAG = 'MERGE_INFRA_FAULT'
/** The distinct, greppable line for every infra fault a merge-batch site settles (its tickets re-queue, never blamed). */
export function infraFaultLine(o: {
  readonly site:
    | 'gate'
    | 'compose'
    | 'preflight_merge'
    | 'preflight_review'
    | 'landing_review'
    | 'landing_push'
    | 'landing_check'
    | 'claim_reread'
  readonly branches: readonly string[]
  readonly fault: InfraFault
  readonly detail: string
}): string {
  const detail = JSON.stringify(o.detail)
  return `${MERGE_INFRA_FAULT_TAG} site=${o.site} fault=${o.fault} branches=${o.branches.join(',')} detail=${detail}`
}

/**
 * Shell entry for merge tooling that only sees `$?` (merge-rc-verdict.sh `rc_verdict`): one child exit -> gateVerdict
 * against the calling gate's OWN declared exits, named as `<repo-relative module>#<EXPORT>` (e.g.
 * `scripts/lib/merge-infra-verdict.mts#WORKER_GATE_EXITS`) and imported from the trusted tree beside this file, never
 * a shell literal list. Every exit outside the declared verdict set (a setup / usage exit 2, a declared fault) is
 * inconclusive. Prints `conclusive` or `inconclusive <fault>: <detail>`. A missing / non-integer rc (no rc observed) is
 * `inconclusive no_verdict`: the check named no verdict, so the caller retries it and never blames the branch.
 */
async function rcVerdictLine(rcText: string, label: string, exitsRef: string): Promise<string> {
  const exits = await importVerdictExits(exitsRef)
  const rc = /^\d+$/.test(rcText) ? Number(rcText) : Number.NaN
  const v: InfraVerdict<unknown> = Number.isInteger(rc)
    ? gateVerdict(rc, label, exits)
    : inconclusive('no_verdict', `${label}: no exit status observed (${JSON.stringify(rcText)})`)
  return foldInfraVerdict(v, {
    conclusive: () => 'conclusive',
    inconclusive: (fault, detail) => `inconclusive ${fault}: ${detail}`,
  })
}

/** The repo root of the trusted tree this module lives in (scripts/lib/ -> ../..). */
const TRUSTED_ROOT = resolvePath(fileURLToPath(new URL('../..', import.meta.url)))

/**
 * A gate's exit declaration `<repo-relative module>#<EXPORT>` from the trusted tree: the module must sit under
 * `scripts/` and export a VerdictExits under that name, else this throws (the shell caller fails closed).
 */
async function importVerdictExits(ref: string): Promise<VerdictExits<unknown>> {
  const hash = ref.lastIndexOf('#')
  const rel = hash > 0 ? ref.slice(0, hash) : ''
  const name = hash > 0 ? ref.slice(hash + 1) : ''
  const path = resolvePath(TRUSTED_ROOT, rel)
  if (!rel || !name || !path.startsWith(`${resolvePath(TRUSTED_ROOT, 'scripts')}/`))
    throw new Error(
      `rc-verdict: exits must be scripts/<module>#<EXPORT>, got ${JSON.stringify(ref)}`,
    )
  const mod = (await import(pathToFileURL(path).href)) as Record<string, unknown>
  const exits = mod[name]
  if (!(exits instanceof VerdictExits))
    throw new Error(`rc-verdict: ${ref} is not an exported gate exit declaration (VerdictExits)`)
  return exits
}

if (process.argv[1] && resolvePath(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, rcText = '', label = 'child', exitsRef = ''] = process.argv.slice(2)
  if (mode !== 'rc-verdict' || !exitsRef) {
    process.stderr.write(
      'usage: merge-infra-verdict.mts rc-verdict <rc> <label> <scripts/module#EXPORT>\n',
    )
    process.exit(2)
  }
  rcVerdictLine(rcText, label, exitsRef).then(
    line => process.stdout.write(`${line}\n`),
    (err: unknown) => {
      process.stderr.write(`merge-infra-verdict: ${(err as Error)?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
