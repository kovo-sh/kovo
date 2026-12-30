/**
 * Flake attribution (AUTO-QUARANTINE a / FORCE-LAND a): is a failing gate test the branch's fault?
 *
 * A failing test is attributed away from the gated members (`flaky_unreachable`) only when ALL hold:
 *   - it has an open FLAKY record in the flaky ledger (`<state>/flaky-tests.jsonl`, merge-batch-main-red.mts
 *     `openFlakyTests`: a flaky observation with no landed fix since, inside the `flakyRedWaiverMaxMs` age bound);
 *   - it is not a kernel / critical suite (merge-batch's `isKernelTest`: those are never FLAKY);
 *   - no member reaches it: no member's merge-base..head diff touches the file, no member's import-graph closure
 *     (`reach`: test-impact `computeImpactedTests`, the closure merge-batch's blame ejection already uses) contains
 *     it, and no member has an unknown (`full`) reach, an unreadable diff or a kernel-lane diff
 *     (`src/server/kernel/**`, the kernel manifest or a manifest-listed file).
 * Anything else keeps today's behaviour (blame / split). The import graph is the only reachability source.
 *
 *   - attributeTests(): the per-test verdict above (force-land reads it beside its base re-run facts).
 *   - attributeGateFailure(): a whole failed gate log: `attributed` only when the log names >= 1 failing test file,
 *     every failed gate phase is the fast-test phase itself (`FAILED_PHASES=`, merge-gate-phases.mts), no failure
 *     line names no test file (`unnamedGateFailures`: a STALE quarantine entry, a runner-level `FAIL:`, a fast run whose
 *     summary counts more failed files than that run names) and EVERY failing test is `flaky_unreachable`; merge-batch then
 *     lands the batch (`FLAKY_UNREACHABLE` line per test).
 *     The log must also prove the selected test set was fully covered (`gateCoverageGap`): a FAIL verdict over a
 *     cancelled shard, a truncated run, a fast run that died without its summary, undispatched tail batches or a
 *     planned file without a verdict (`GATE_FILE_PLAN` / `GATE_FILE_VERDICT`) never
 *     lands (fail closed: those files never reached a verdict).
 *     `unanswered` when only a missing reach answer keeps it from landing: an infrastructure fault, nobody's blame.
 *   - mayLandRedGate(): can that verdict still be `attributed`, read from the log and the ledger alone (no member is
 *     looked at)? While it can, merge-batch keeps the checks started beside the red gate running.
 *   - testReachIn(): the reach both merge-batch's blame ejection and this module read.
 *   - defaultFlakeAttributionIo(): git diffs against the gate base + the host checkout's kernel manifest.
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { closureReach, type ReachAnswer, type TestReach } from './merge-batch-blame.mts'
import {
  failingCasesFromGateLog,
  failingTestFilesFromGateLog,
  openFlakyTests,
} from './merge-batch-main-red.mts'
import { git } from './merge-batch-git.mts'
import { GATE_SUMMARY_RE, gateFailFile } from './merge-train-red-lock.mts'
import { readGateFileManifest } from './gate-file-manifest.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'
import type { ReachFacts } from './test-reach-op.mts'

const require = createRequire(import.meta.url)

const isReachFacts = (v: unknown): v is ReachFacts => {
  const r = (v ?? {}) as Partial<Record<keyof ReachFacts, unknown>>
  return (
    (r.mode === 'scoped' || r.mode === 'full') &&
    typeof r.reason === 'string' &&
    Array.isArray(r.closureTests) &&
    r.closureTests.every(t => typeof t === 'string')
  )
}

/**
 * The sound import-graph test reach of each member's changed files in the `repo` checkout (test-reach-op.mts):
 * merge-batch's blame ejection and this attribution read the same graph. All members are answered in one operation, on
 * a pool node when this host has no packages; without an answer nobody's reach is known (`no_verdict`).
 */
export const testReachIn =
  (repo: string, ports?: PoolOpPorts) =>
  (changed: readonly (readonly string[])[]): ReachAnswer => {
    if (changed.length === 0) return { kind: 'reached', reaches: [] }
    const r = runPoolOp<ReachFacts[]>(
      {
        label: 'test-reach',
        script: 'scripts/lib/test-reach-op.mts',
        input: changed,
        repo,
        tree: 'worktree',
        refs: [],
        waitForCapacity: true,
        here: () =>
          (require('./test-reach-op.mts') as typeof import('./test-reach-op.mts')).testReaches(
            repo,
            changed,
          ),
        decode: v =>
          Array.isArray(v) && v.length === changed.length && v.every(isReachFacts) ? v : null,
      },
      ports,
    )
    return r.kind === 'answered'
      ? { kind: 'reached', reaches: r.value.map(closureReach) }
      : { kind: 'no_verdict', reason: r.reason }
  }

/** Greppable line of a failing test attributed away from the batch (`FLAKY_UNREACHABLE test=… batch=…`). */
export const FLAKY_UNREACHABLE = 'FLAKY_UNREACHABLE'
/** Quarantine outcome of a FLAKY_UNREACHABLE ledger hit: never auto-quarantined (the base never reproduced it). */
export const FLAKY_UNREACHABLE_QUARANTINE = 'skipped:flaky_unreachable'
/** worker-gate.sh's fast-test phase label prefix (`fast behavioral suites / quarantine / orphan check`). */
const FAST_TEST_PHASE = 'fast behavioral suites'

export interface AttributionMember {
  readonly name: string
  readonly sha: string
}

/** One member's changed files against the gate base, or why they are unknown. */
export type MemberDiff =
  | { readonly kind: 'changed'; readonly files: readonly string[] }
  | { readonly kind: 'unreadable'; readonly reason: string }

export type TestAttribution =
  | { readonly kind: 'flaky_unreachable' }
  | { readonly kind: 'not_open_flaky' }
  | { readonly kind: 'kernel_test' }
  | { readonly kind: 'reachable'; readonly member: string; readonly why: string }
  /** Nobody could compute the reach (no pool node answered): an infrastructure fault, never blame, never cleared. */
  | { readonly kind: 'no_verdict'; readonly reason: string }

export interface FlakeAttributionIo {
  /** Tests with an open FLAKY ledger record; throws on a malformed ledger (nothing is attributed). */
  readonly openFlakyTests: () => ReadonlySet<string>
  readonly isKernelTest: (file: string) => boolean
  /** The kernel-lane paths among `changed` (every path when the manifest is unreadable: fail closed). */
  readonly kernelLane: (changed: readonly string[]) => readonly string[]
  readonly diff: (member: AttributionMember) => MemberDiff
  /** The reach of each changed-file list, all in one call. */
  readonly reach: (changed: readonly (readonly string[])[]) => ReachAnswer
}

export function describeAttribution(v: TestAttribution): string {
  switch (v.kind) {
    case 'flaky_unreachable':
      return 'open FLAKY record, unreachable from every member'
    case 'not_open_flaky':
      return 'no open FLAKY ledger record'
    case 'kernel_test':
      return 'kernel / critical suite (never FLAKY)'
    case 'reachable':
      return `reachable from ${v.member} (${v.why})`
    case 'no_verdict':
      return `no reach verdict (infrastructure): ${v.reason}`
    default:
      return assertNever(v)
  }
}

/** One member's reach facts: unknown (unreadable / kernel-lane diff), or its diff. */
type MemberFacts =
  | { readonly kind: 'unknown'; readonly why: string }
  | { readonly kind: 'known'; readonly changed: readonly string[] }

function memberFacts(m: AttributionMember, io: FlakeAttributionIo): MemberFacts {
  const d = io.diff(m)
  if (d.kind === 'unreadable') return { kind: 'unknown', why: d.reason }
  const kernel = io.kernelLane(d.files)
  if (kernel.length) return { kind: 'unknown', why: `kernel-lane diff ${kernel.join(',')}` }
  return { kind: 'known', changed: d.files }
}

/**
 * The first member known to reach `test` with why. A missing reach answer decides (`no_verdict`) only when no member's
 * own facts do; `flaky_unreachable` when every member is known not to reach it.
 */
function attributeTest(
  test: string,
  facts: readonly { readonly member: AttributionMember; readonly facts: MemberFacts }[],
  reachOf: () => ReachAnswer,
): TestAttribution {
  const known = facts.flatMap(f => (f.facts.kind === 'known' ? [f.facts] : []))
  let unanswered: Extract<ReachAnswer, { readonly kind: 'no_verdict' }> | null = null
  for (const f of facts) {
    const by = (why: string) => ({ kind: 'reachable', member: f.member.name, why }) as const
    if (f.facts.kind === 'unknown') return by(f.facts.why)
    if (f.facts.changed.includes(test)) return by('its diff touches the file')
    const answer = reachOf()
    if (answer.kind === 'no_verdict') {
      unanswered = answer
      continue // a later member may still touch the file itself
    }
    const reach: TestReach = answer.reaches[known.indexOf(f.facts)]!
    if (reach.kind === 'full') return by(`unknown reach: ${reach.reason}`)
    if (reach.tests.has(test)) return by('import-graph closure')
  }
  return unanswered ?? { kind: 'flaky_unreachable' }
}

/**
 * Per-test verdict for `tests` against `members`. The import-graph reach is computed only when some test needs it, then
 * for every member with a readable diff in one call.
 */
export function attributeTests(
  tests: readonly string[],
  members: readonly AttributionMember[],
  io: FlakeAttributionIo,
): Map<string, TestAttribution> {
  const out = new Map<string, TestAttribution>()
  const open = io.openFlakyTests()
  const candidates: string[] = []
  for (const t of tests) {
    if (io.isKernelTest(t)) out.set(t, { kind: 'kernel_test' })
    else if (!open.has(t)) out.set(t, { kind: 'not_open_flaky' })
    else candidates.push(t)
  }
  if (!candidates.length) return out
  if (!members.length) throw new Error('flake attribution needs >= 1 gated member')
  const facts = members.map(member => ({ member, facts: memberFacts(member, io) }))
  let answer: ReachAnswer | undefined
  const reachOf = () =>
    (answer ??= io.reach(facts.flatMap(f => (f.facts.kind === 'known' ? [f.facts.changed] : []))))
  for (const t of candidates) out.set(t, attributeTest(t, facts, reachOf))
  return out
}

/** Failed gate phases other than a finished-red fast-test phase (a typecheck, a static check, a killed suite). */
export function nonTestGatePhases(log: string): string[] {
  return parseFailedPhases(log)
    .filter(p => !(p.status === 'FAIL' && p.label.startsWith(FAST_TEST_PHASE)))
    .map(p => `${p.status} ${p.label}`)
}

/** Start of one fast run's output: a shard section's header, or a run's own start banner (always at line start). */
const FAST_RUN_SPLIT_RE =
  /^(?===== shard \S+ @ \S+ \(exit |Scoped fast-test run: |Discovered \d+ test files )/m

/** run-fast-tests failures that name no test file: a stale quarantine entry (`  STALE <entry>`) and a runner-level
 *  verdict (`FAIL: benchmarks/results/ drift ...`, `FAIL: pool shard error(s):`, `FAIL: fast-test validation ...`). */
const STALE_ENTRY_RE = /^ {2}STALE (.+)$/gm
const RUNNER_FAIL_RE = /^FAIL: (.+)$/gm

/**
 * Failures of a gate log no named failing test file accounts for: each STALE quarantine entry and runner-level
 * `FAIL:` line, and each fast run whose summary counts more failed files than that run names. Each one fails the
 * fast-test phase on its own, so a gate with any is never attributed to its failing test files. Counted per run: a
 * sharded log also holds cross-host retries, so one file can fail, and be counted, in several runs. Pure.
 */
export function unnamedGateFailures(log: string): string[] {
  const out = [
    ...[...log.matchAll(STALE_ENTRY_RE)].map(m => `STALE ${m[1].trim()}`),
    ...[...log.matchAll(RUNNER_FAIL_RE)].map(m => `FAIL: ${m[1].trim()}`),
  ]
  for (const run of log.split(FAST_RUN_SPLIT_RE)) {
    const lines = run.split('\n')
    // Every file a FAIL line names, one a cross-host retry cleared included: this run's summary counts it too.
    const named = new Set(lines.flatMap(l => gateFailFile(l) ?? [])).size
    const counted = lines.reduce((n, l) => n + Number(GATE_SUMMARY_RE.exec(l)?.[1] ?? 0), 0)
    if (counted > named)
      out.push(`fast-test summaries count ${counted} failed file(s), ${named} named`)
  }
  return out
}

/** Section header of a shard (sharded-gate-run.mts) or of a failed one's retry (sharded-gate-cross-host-retry.mts):
 *  `==== shard <spec> @ <node> (exit <rc>[, cancelled | , cross-host retry of <node>])`. */
const SHARD_SECTION_RE =
  /^==== shard (\S+) @ \S+ \(exit [^,)]*(, cancelled|, cross-host retry of [^)\s]+)?\)\s*$/gm
/** worker-gate.sh's final line of a run that reached its verdict (gate-timing-report.mts GATE_WALL_RE). */
const GATE_FINAL_RE = /^worker-gate: (?:PASS|FAIL) \(\d+s\)\s*$/m
/** run-fast-tests start banners (scoped or discovered run) and end summaries: one summary per finished run. */
const FAST_START_RE = /^\s*(?:Scoped fast-test run: |Discovered \d+ test files )/gm
const FAST_SUMMARY_RE = /^\s*Fast-test summary\b/gm
/** worker-gate.sh's background-prebuild split: an early and a build-consumer fast run, each with its own summary. */
const FAST_SPLIT_RE = /^== fast-suite split \(background prebuild\)\s*$/m
/** How many files each of the two gets: one without a file never starts. */
const FAST_SPLIT_FILES_RE = /^fast suites: (\d+) start now, (\d+) build consumer\(s\) wait /m
const FAST_UNSPLIT_RE = /running the unsplit fast suites after the prebuild/
/** `phase_summary` row of a phase that never ran to its end (prebuild killed: the build-consumer run never ran). */
const STOPPED_ROW_RE = /^ {2}STOPPED +(?:[\d.]+|-)s {2}(.+)$/m
/** sharded-gate GATE_TIMING `batches=<done>/<planned>`: tail batches never dispatched when done < planned. */
const BATCHES_RE = /^GATE_TIMING\b.*\bbatches=(\d+)\/(\d+)/m
/** sharded-gate-run.mts per-shard work line: `head=0 batches=-` is a check-only shard (it runs no fast suite). */
const SHARD_WORK_RE = /^\[sharded-gate\] shard \S+: head=(\d+) batches=(\S+)/m

/** Why one worker-gate run's output does not prove every selected test file reached a verdict, or null. */
export function runCoverageGap(run: string, runsTests: boolean): string | null {
  if (!GATE_FINAL_RE.test(run))
    return 'no final `worker-gate: PASS|FAIL` line (cancelled or truncated run)'
  const stopped = STOPPED_ROW_RE.exec(run)
  if (stopped) return `phase stopped before its end: ${stopped[1].trim()}`
  if (!runsTests) return null
  const starts = run.match(FAST_START_RE)?.length ?? 0
  const summaries = run.match(FAST_SUMMARY_RE)?.length ?? 0
  if (!summaries) return 'no `Fast-test summary` line (no fast run reached its verdict)'
  if (starts > summaries)
    return `${starts} fast run(s) started, ${summaries} summarised (a run died without its verdict)`
  if (FAST_SPLIT_RE.test(run) && !FAST_UNSPLIT_RE.test(run)) {
    const split = FAST_SPLIT_FILES_RE.exec(run)
    const runs = split ? split.slice(1).filter(n => n !== '0').length : 2
    if (summaries < runs)
      return `prebuild split ran ${runs} fast runs, ${summaries} summarised (a run died without its verdict)`
  }
  return null
}

/** Test files the log's per-file manifest leaves without a verdict (a failed pool abandons its queue), or null. */
function abandonedFiles(log: string): string | null {
  try {
    const { aborted, unrun } = readGateFileManifest(log)
    const n = aborted.length + unrun.length
    return n > 0 ? `${n} planned test file(s) never reached a verdict` : null
  } catch (err) {
    return (err as Error).message // a truncated / corrupt manifest line
  }
}

/**
 * Why the gate log does not prove full coverage of the selected test set, or null. A sharded log
 * (sharded-gate-run.mts sections) needs every shard uncancelled and finished, and every planned tail batch done;
 * any other log is one worker-gate run. No log may name a planned file without a verdict: a shard that failed fast
 * abandons its queued files, and its siblings may all have finished (they are kept while a timeout is retried
 * elsewhere). A cross-host retry is a section of its own, so its final line never stands in for the shard above it.
 * Unknown shapes fail closed (no final line / no summary => a gap).
 */
function gateCoverageGap(log: string): string | null {
  const abandoned = abandonedFiles(log)
  if (abandoned) return abandoned
  const heads = [...log.matchAll(SHARD_SECTION_RE)]
  if (!heads.length) return runCoverageGap(log, true)
  const batches = BATCHES_RE.exec(log)
  if (batches && Number(batches[1]) < Number(batches[2]))
    return `sharded gate: ${batches[1]}/${batches[2]} tail batches done`
  for (const [i, h] of heads.entries()) {
    if (h[2] === ', cancelled') return `shard ${h[1]} cancelled before its verdict`
    const section = log.slice(h.index, heads[i + 1]?.index ?? log.length)
    const work = SHARD_WORK_RE.exec(section)
    // A retry re-runs files its shard already named: it has to finish, but it covers nothing of its own.
    const covers = !h[2] && (!work || work[1] !== '0' || work[2] !== '-')
    const gap = runCoverageGap(section, covers)
    if (gap) return `shard ${h[1]}: ${gap}`
  }
  return null
}

export interface UnreachableFlake {
  readonly test: string
  /** The gate's failing case names of the file (the de-flake owner's evidence); [] when the log lists none. */
  readonly cases: readonly string[]
}

export type GateFlakeVerdict =
  | { readonly kind: 'attributed'; readonly tests: readonly UnreachableFlake[] }
  /** Nothing to blame, but nobody could compute a reach that decides: an infrastructure fault, retried, never landed. */
  | { readonly kind: 'unanswered'; readonly reason: string }
  | { readonly kind: 'keep'; readonly reason: string }

type Keep = Extract<GateFlakeVerdict, { readonly kind: 'keep' }>

/** The part of `attributeGateFailure` no member decides: the failing test files, every one an open-FLAKY test. */
function openFlakyFailure(
  log: string,
  io: Pick<FlakeAttributionIo, 'openFlakyTests' | 'isKernelTest'>,
): Keep | { readonly kind: 'open_flaky'; readonly files: readonly string[] } {
  const files = failingTestFilesFromGateLog(log)
  if (!files.length) return { kind: 'keep', reason: 'the gate log names no failing test file' }
  const phases = nonTestGatePhases(log)
  if (phases.length) return { kind: 'keep', reason: `failed gate phase(s) ${phases.join(' | ')}` }
  const unnamed = unnamedGateFailures(log)
  if (unnamed.length)
    return { kind: 'keep', reason: `failure(s) no test file names: ${unnamed.join(' | ')}` }
  const gap = gateCoverageGap(log)
  if (gap) return { kind: 'keep', reason: `incomplete gate coverage: ${gap}` }
  try {
    const open = io.openFlakyTests()
    for (const test of files) {
      const kind = io.isKernelTest(test) ? 'kernel_test' : open.has(test) ? null : 'not_open_flaky'
      if (kind) return { kind: 'keep', reason: `${test}: ${describeAttribution({ kind })}` }
    }
  } catch (err) {
    return { kind: 'keep', reason: `attribution failed: ${(err as Error).message}` }
  }
  return { kind: 'open_flaky', files }
}

/** False: the red gate with this log is never landed as FLAKY_UNREACHABLE, whoever its members are. */
export function mayLandRedGate(
  logPath: string,
  o: { readonly stateDir: string; readonly isKernelTest: (file: string) => boolean },
): boolean {
  let log: string
  try {
    log = readFileSync(logPath, 'utf8')
  } catch {
    return false // attributeUnreachable reads the same log and lands nothing without it
  }
  const io = { openFlakyTests: () => openFlakyTests(o.stateDir), isKernelTest: o.isKernelTest }
  return openFlakyFailure(log, io).kind === 'open_flaky'
}

/**
 * A failed gate's log against its members: `attributed` only when every failing test is `flaky_unreachable`, and
 * `unanswered` only when every other one is: a test with a reason to blame keeps the blame whatever else is unknown.
 */
export function attributeGateFailure(
  log: string,
  members: readonly AttributionMember[],
  io: FlakeAttributionIo,
): GateFlakeVerdict {
  const red = openFlakyFailure(log, io)
  if (red.kind === 'keep') return red
  const { files } = red
  let verdicts: Map<string, TestAttribution>
  try {
    verdicts = attributeTests(files, members, io)
  } catch (err) {
    return { kind: 'keep', reason: `attribution failed: ${(err as Error).message}` }
  }
  let unanswered: string | null = null
  for (const [test, v] of verdicts) {
    const reason = `${test}: ${describeAttribution(v)}`
    switch (v.kind) {
      case 'flaky_unreachable':
        break
      case 'no_verdict':
        unanswered ??= reason
        break
      case 'not_open_flaky':
      case 'kernel_test':
      case 'reachable':
        return { kind: 'keep', reason }
      default:
        return assertNever(v)
    }
  }
  if (unanswered !== null) return { kind: 'unanswered', reason: unanswered }
  const cases = failingCasesFromGateLog(log)
  return {
    kind: 'attributed',
    tests: files.map(test => ({ test, cases: cases.get(test)?.cases ?? [] })),
  }
}

export function formatFlakyUnreachableLine(test: string, batch: readonly string[]): string {
  return `${FLAKY_UNREACHABLE} test=${test} batch=${batch.join(',')}`
}

/** Changed files of `sha` since its merge-base with `baseSha` (the branch's own diff). */
export function memberDiff(repo: string, baseSha: string, sha: string): MemberDiff {
  const mb = git(repo, ['merge-base', baseSha, sha], { allowFail: true })
  if (!mb.ok)
    return { kind: 'unreadable', reason: `no merge-base of ${sha.slice(0, 8)}: ${mb.err}` }
  const d = git(repo, ['diff', '--name-only', '--no-renames', mb.out, sha], { allowFail: true })
  if (!d.ok)
    return { kind: 'unreadable', reason: `diff of ${sha.slice(0, 8)} unreadable: ${d.err}` }
  return { kind: 'changed', files: d.out.split('\n').filter(Boolean) }
}

/** Kernel-lane paths of `changed` by the checkout's manifest; every path when the manifest is unreadable. */
export function kernelLanePaths(repo: string, changed: readonly string[]): string[] {
  let manifest: ReadonlySet<string>
  try {
    const files: unknown = JSON.parse(readFileSync(join(repo, KERNEL_MANIFEST_REL), 'utf8'))?.files
    if (!Array.isArray(files) || !files.every(f => typeof f === 'string'))
      throw new Error('no "files" array')
    manifest = new Set(files)
  } catch {
    return [...changed] // unknown manifest: every path may be kernel (fail closed, nothing attributed)
  }
  return kernelLaneFilesTouched(changed, manifest)
}

export function defaultFlakeAttributionIo(o: {
  readonly repo: string
  readonly baseSha: string
  readonly stateDir: string
  readonly isKernelTest: (file: string) => boolean
  readonly reach: FlakeAttributionIo['reach']
}): FlakeAttributionIo {
  return {
    openFlakyTests: () => openFlakyTests(o.stateDir),
    isKernelTest: o.isKernelTest,
    kernelLane: changed => kernelLanePaths(o.repo, changed),
    diff: m => memberDiff(o.repo, o.baseSha, m.sha),
    reach: o.reach,
  }
}
