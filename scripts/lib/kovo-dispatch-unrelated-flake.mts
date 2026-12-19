/**
 * kovo-dispatch auto-repair: a merge-gate bounce caused only by flaky test files that the branch never
 * touched (`unrelated_gate_flake`). Those flakes belong to the Merge Ops de-flake streams. A repair worker
 * must not edit them on an unrelated branch, so auto-repair re-merges the branch unchanged once instead.
 *
 * A pre-enqueue `fast-test` failure gets the same verdict from its raw runner tail + structured `failedFiles`
 * (`preEnqueueFlakeVerdict`), and one whose isolated recheck found no capacity defers to the merge gate unchanged
 * (`deferCapacityTimeoutFlake`).
 *
 * The verdict applies only when ALL of these hold (otherwise the caller keeps today's classification, so
 * the fallback is always the normal repair path and never a silent success):
 *   - the base verdict is a repairable `fast-test` bounce, and every root-cause worker-gate phase (when a
 *     FAILED_PHASES line exists) is a fast behavioral suite (no typecheck / lint / ratchet / conflict);
 *   - the gate log names >= 1 failing test file, every failing file has flake evidence (`OPEN_HANDLE_HANG`, or
 *     `FLAKY_PASS:` = its isolated retry passed, or pure timeout / load evidence: `TEST_TIMEOUT`, `GATE_FILE_VERDICT
 *     {"verdict":"timeout"}`, a FAIL row whose every case is a `TIMEOUT (>Ns)` / `test timed out after Nms` /
 *     `spawnSync .. ETIMEDOUT` case), and none has a hard-fail line (`FLAKE_RETRY_FAIL:` = failed again in
 *     isolation, or `TEST_FAIL`): a failure that repeats in isolation is deterministic, and repo-wide guard /
 *     ratchet tests fail on branches that never touch them. Timeout evidence never counts beside an assertion /
 *     `ENOBUFS` / `maxBuffer` / tsc line, a non-timeout case, or a case that failed before a wall-cap kill;
 *   - the branch's own changed files are known, and none of them is a failing file or appears anywhere in
 *     the log excerpt.
 */
import type { FlakeRecheckVerdict } from './kovo-dispatch-auto-merge.mts'
import { readGateFileManifest } from './gate-file-manifest.mts'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { parseFailedPhases, withoutInventoryLines, type GatePhase } from './merge-gate-phases.mts'
import { computeImpactedTests } from './test-impact.ts'

export const UNRELATED_GATE_FLAKE = 'unrelated_gate_flake'

/** The branch's own changed files, or `unknown` when git could not answer (fail closed: no flake verdict). */
export type BranchFiles =
  | { readonly kind: 'known'; readonly files: readonly string[] }
  | { readonly kind: 'unknown' }
export const UNKNOWN_BRANCH_FILES: BranchFiles = Object.freeze({ kind: 'unknown' })

export interface UnrelatedGateFlakeVerdict {
  readonly repairable: false
  readonly reason: typeof UNRELATED_GATE_FLAKE
  readonly files: readonly string[]
}
interface BaseVerdict {
  readonly repairable: boolean
  readonly reason: string
}

/** `branchTouchedFiles` result (`string[] | null`) -> `BranchFiles`. */
export function branchFilesFrom(files: readonly string[] | null): BranchFiles {
  return files ? { kind: 'known', files } : UNKNOWN_BRANCH_FILES
}

function assertNever(x: never): never {
  throw new Error(`unexpected variant: ${JSON.stringify(x)}`)
}

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** worker-gate / pre-enqueue phase-tail prefix (`   | <line>`): the runner line follows it verbatim. */
const TAIL_PREFIX_RE = /^\s*\| ?/
/** Per-file verdict lines: `FLAKY_PASS:` / `OPEN_HANDLE_HANG` are flake evidence, `TEST_TIMEOUT` is timeout evidence,
 *  `FLAKE_RETRY_FAIL:` / `TEST_FAIL` are hard fails (deterministic). */
const FILE_VERDICT_RE =
  /^\s*(?:\[affected-first\] )?(FLAKY_PASS:|TEST_TIMEOUT|OPEN_HANDLE_HANG|FLAKE_RETRY_FAIL:|TEST_FAIL) (?:\[[^\]]*\] )?(tests\/[\w./-]+\.test\.[cm]?[jt]sx?)(?![\w./-])/
const FLAKE_EVIDENCE_TOKENS: ReadonlySet<string> = new Set(['FLAKY_PASS:', 'OPEN_HANDLE_HANG'])
const HARD_FAIL_TOKENS: ReadonlySet<string> = new Set(['FLAKE_RETRY_FAIL:', 'TEST_FAIL'])
/** fast-test-hang-classifier TEST_TIMEOUT tail: the cases that failed before the wall-cap kill. */
const KILLED_CASES_RE = /\b\d+ case\(s\) failed before the kill: (.+)$/
/** run-fast-tests.sh failing-file row (`  FAIL <file> (<n> unlisted / <m> cases, ..) — <reason>`) and its case rows. */
const FAIL_BLOCK_RE =
  /^(\s*)FAIL (?:\[[^\]]*\] )?(tests\/[\w./-]+\.test\.[cm]?[jt]sx?) \((\d+) unlisted\b[^)]*\)(?: — (.*))?/
const CASE_ROW_RE = /^\s*- \[[^\]]+\] (.*)$/
/** run-fast-tests.sh's synthetic wall-cap case (`<timeout>`, error `TIMEOUT (>Ns)`). */
const WALL_CAP_CASE = '<timeout>'
/** A timeout / load failure: the runner's wall-cap kill, a node:test case timeout, a child spawn timeout. */
const TIMEOUT_SIGNAL_RE =
  /\bTIMEOUT \(>\s*\d+|\btest timed out after \d+\s*ms\b|\bspawnSync\b.*\bETIMEDOUT\b/
/** node:test cascade of a timed-out parent: counts only beside >= 1 timeout case of the same FAIL row. */
const CANCELLED_BY_PARENT_RE = /\btest did not finish before its parent\b/
/** Any of these anywhere in the log is a real failure: no timeout evidence counts (FLAKY_PASS still does). */
const HARD_FAIL_RE =
  /AssertionError|ERR_ASSERTION|\bENOBUFS\b|\bmaxBuffer\b|\berror TS\d+|<process-error>/
const FAST_TEST_PHASE_RE = /^fast behavioral suites\b/

/** Log lines with ANSI codes and the phase-tail `| ` prefix stripped. */
function logLines(text: string): string[] {
  return text.split('\n').map(l => l.replace(ANSI_RE, '').replace(TAIL_PREFIX_RE, ''))
}

/** One run-fast-tests FAIL row: whether its listed cases are all timeouts, and those timeout case names. */
interface FailBlock {
  readonly allTimeout: boolean
  readonly timeoutCases: readonly string[]
}
/** file -> FAIL block. All-timeout needs >= 1 listed case, every unlisted failure listed, each one a timeout or a
 *  cancelled-by-parent cascade, and >= 1 timeout. A row without case rows lists its inline `<case> — <error>` reason
 *  as its one case (complete only for `1 unlisted`). */
function failBlocks(lines: readonly string[]): ReadonlyMap<string, FailBlock> {
  const blocks = new Map<string, FailBlock>()
  for (let i = 0; i < lines.length; i += 1) {
    const head = FAIL_BLOCK_RE.exec(lines[i])
    if (!head) continue
    const cases: { name: string; text: string }[] = []
    let j = i + 1
    for (; j < lines.length && /^\s*/.exec(lines[j])![0].length > head[1].length; j += 1) {
      const row = CASE_ROW_RE.exec(lines[j])
      if (row) cases.push({ name: row[1].replace(/ \([^)]*\)$/, ''), text: row[1] })
      else if (cases.length) cases[cases.length - 1].text += `\n${lines[j]}`
    }
    i = j - 1
    if (cases.length === 0 && head[4]) cases.push({ name: head[4].split(' — ')[0], text: head[4] })
    const timeout = cases.filter(c => c.name === WALL_CAP_CASE || TIMEOUT_SIGNAL_RE.test(c.text))
    const cascades = cases.filter(c => !timeout.includes(c) && CANCELLED_BY_PARENT_RE.test(c.text))
    const allTimeout =
      timeout.length > 0 &&
      cases.length >= Number(head[3]) &&
      timeout.length + cascades.length === cases.length
    const prior = blocks.get(head[2])
    blocks.set(head[2], {
      allTimeout: allTimeout && (prior?.allTimeout ?? true),
      timeoutCases: [...(prior?.timeoutCases ?? []), ...timeout.map(c => c.name)],
    })
  }
  return blocks
}

/** Manifest `timeout` files, or null for a corrupt manifest (fail closed: no timeout evidence). */
function manifestTimeouts(lines: readonly string[]): readonly string[] | null {
  try {
    return readGateFileManifest(lines.join('\n')).timeout
  } catch {
    return null // readGateFileManifest throws only on a truncated / corrupt manifest line
  }
}

interface FileEvidence {
  readonly flaky: ReadonlySet<string>
  readonly hardFail: ReadonlySet<string>
}
/**
 * Files of a gate log whose every failure is a timeout (THE all-timeout classifier; also sharded-gate-cross-host-retry):
 * `TEST_TIMEOUT`, `GATE_FILE_VERDICT {"verdict":"timeout"}`, or a FAIL row whose every case is a timeout (see
 * `failBlocks`). Empty when the log has hard-fail evidence (`HARD_FAIL_RE`) or a corrupt manifest; a file is excluded
 * when any FAIL row of it lists a non-timeout case, it has a `TEST_FAIL` / `OPEN_HANDLE_HANG` line, or a
 * `TEST_TIMEOUT` line says a case that is no listed timeout case failed before the kill. Pure.
 */
export function gateTimeoutFiles(text: string): ReadonlySet<string> {
  const lines = logLines(text)
  const blocks = failBlocks(lines)
  const timeoutCases = new Set([...blocks.values()].flatMap(b => b.timeoutCases))
  const timeouts = new Set<string>()
  const blocked = new Set([...blocks].filter(([, b]) => !b.allTimeout).map(([f]) => f))
  for (const [f, b] of blocks) if (b.allTimeout) timeouts.add(f)
  for (const line of lines) {
    const m = FILE_VERDICT_RE.exec(line)
    if (m?.[1] === 'TEST_TIMEOUT') {
      const killed = KILLED_CASES_RE.exec(line)?.[1].split('; ') ?? []
      ;(killed.every(c => timeoutCases.has(c)) ? timeouts : blocked).add(m[2])
    } else if (m?.[1] === 'TEST_FAIL' || m?.[1] === 'OPEN_HANDLE_HANG') blocked.add(m[2])
  }
  const manifest = manifestTimeouts(lines)
  if (manifest === null || lines.some(l => HARD_FAIL_RE.test(l))) return new Set()
  return new Set([...timeouts, ...manifest].filter(f => !blocked.has(f)))
}
/** Per-file flake evidence: `FLAKY_PASS:` / `OPEN_HANDLE_HANG` always count, then `gateTimeoutFiles`. */
function fileEvidence(text: string): FileEvidence {
  const flaky = new Set<string>(gateTimeoutFiles(text))
  const hardFail = new Set<string>()
  for (const line of logLines(text)) {
    const m = FILE_VERDICT_RE.exec(line)
    if (m && FLAKE_EVIDENCE_TOKENS.has(m[1])) flaky.add(m[2])
    else if (m && HARD_FAIL_TOKENS.has(m[1])) hardFail.add(m[2])
  }
  return { flaky, hardFail }
}

/** Every root-cause FAILED_PHASES phase is a fast behavioral suite (vacuously true without the line). */
function onlyFastTestPhases(text: string): boolean {
  return rootCauseFastOnly(parseFailedPhases(text))
}
/** Every root-cause phase (the FAIL ones, else all) of a FAILED_PHASES list is a fast behavioral suite. */
export function rootCauseFastOnly(phases: readonly GatePhase[]): boolean {
  const root = phases.filter(p => p.status === 'FAIL')
  return (root.length ? root : phases).every(p => FAST_TEST_PHASE_RE.test(p.label))
}

/** The failing files (the log's FAIL lines + `named`) when each has flake evidence and none a hard fail, else null. */
function flakyFailingFiles(text: string, named: readonly string[]): readonly string[] | null {
  const failing = [
    ...new Set([...failingTestFilesFromGateLog(logLines(text).join('\n')), ...named]),
  ].sort()
  const { flaky, hardFail } = fileEvidence(text)
  return failing.length > 0 && failing.every(f => flaky.has(f) && !hardFail.has(f)) ? failing : null
}

/** The flake verdict when none of the branch's own files failed or appears in the log excerpt (unknown: null). */
function untouchedBy(
  failing: readonly string[],
  text: string,
  branchFiles: () => BranchFiles,
): UnrelatedGateFlakeVerdict | null {
  const scope = branchFiles()
  switch (scope.kind) {
    case 'unknown':
      return null
    case 'known': {
      const excerpt = withoutInventoryLines(logLines(text).join('\n'))
      const touched = scope.files.some(f => failing.includes(f) || excerpt.includes(f))
      return touched ? null : { repairable: false, reason: UNRELATED_GATE_FLAKE, files: failing }
    }
    default:
      return assertNever(scope)
  }
}

/**
 * `unrelated_gate_flake` verdict for a merge bounce, or `null` to keep `base` (see module doc).
 * `branchFiles` is a thunk: git runs only for a bounce that is otherwise a flake candidate.
 */
export function unrelatedGateFlakeVerdict(
  text: string,
  base: BaseVerdict,
  branchFiles: () => BranchFiles,
): UnrelatedGateFlakeVerdict | null {
  if (!base.repairable || base.reason !== 'fast-test' || !onlyFastTestPhases(text)) return null
  const failing = flakyFailingFiles(text, [])
  return failing && untouchedBy(failing, text, branchFiles)
}

/** A failed pre-enqueue check's structured fields (kovo-dispatch-results.mjs `preEnqueueMerge`). */
interface PreEnqueueFailureView {
  readonly reason: unknown
  /** The check's raw runner tail (`PreEnqueueFailure.detail`), never the lossy merge summary. */
  readonly detail: unknown
  readonly failedFiles: readonly string[] | undefined
}

/**
 * `unrelated_gate_flake` verdict of a failed pre-enqueue check, or null: a `fast-test` failure naming >= 1 file
 * (`failedFiles`; a tail naming any other file is ambiguous) where every file is a flake under the module-doc rules.
 */
function preEnqueueFlake(
  pre: PreEnqueueFailureView,
  branchFiles: () => BranchFiles,
): UnrelatedGateFlakeVerdict | null {
  const named = pre.failedFiles ?? []
  if (pre.reason !== 'fast-test' || typeof pre.detail !== 'string' || named.length === 0)
    return null
  const failing = flakyFailingFiles(pre.detail, named)
  if (!failing || failing.length !== new Set(named).size) return null
  return untouchedBy(failing, pre.detail, branchFiles)
}

/** A pre-enqueue bounce's merge record fields (`preEnqueueMerge`). */
interface PreEnqueueMergeView {
  readonly preEnqueueReason?: unknown
  readonly preEnqueueDetail?: unknown
  readonly preEnqueueFailedFiles?: readonly string[]
}
/** classifyMergeResult: the structured pre-enqueue `fast-test` verdict narrowed to `unrelated_gate_flake`, or null. */
export function preEnqueueFlakeVerdict(
  merge: PreEnqueueMergeView | null | undefined,
  base: BaseVerdict,
  branchFiles: () => BranchFiles,
): UnrelatedGateFlakeVerdict | null {
  if (!merge || !base.repairable || base.reason !== 'fast-test') return null
  const view = {
    reason: merge.preEnqueueReason,
    detail: merge.preEnqueueDetail,
    failedFiles: merge.preEnqueueFailedFiles,
  }
  return preEnqueueFlake(view, branchFiles)
}

/**
 * A pre-enqueue `fast-test` failure whose isolated flake recheck never ran (`capacity-timeout`: the pool stayed
 * saturated) defers to the merge gate unchanged (true; logs PRE_ENQUEUE_FLAKE_DEFERRED) when it is an unrelated flake
 * against the branch files the recheck already read. Every other verdict / failure returns false (normal repair).
 */
export function deferCapacityTimeoutFlake(
  stream: string,
  pre: PreEnqueueFailureView,
  verdict: FlakeRecheckVerdict,
  say: (line: string) => void,
): boolean {
  if (verdict.kind !== 'capacity-timeout') return false
  const flake = preEnqueueFlake(pre, () => ({ kind: 'known', files: verdict.touched }))
  if (!flake) return false
  say(
    `[kovo-dispatch] PRE_ENQUEUE_FLAKE_DEFERRED job=${stream} files=${flake.files.join(',')} ` +
      '(timeout/load flake, isolated recheck had no capacity; the merge gate re-runs it, no AUTO_REPAIR)',
  )
  return true
}

interface FlakeRow {
  readonly stream: string
}
/**
 * The re-merge request of an unrelated-flake bounce: the unchanged head's one flake re-arm (`flakeRetry: true` ->
 * merge-train `flakeRetry`, `FLAKE_RETRY_REARM`), so it re-enqueues even though main has not moved. Required: a plain
 * main-moved re-merge of the same head is refused by the queue (merge-train-head-refusal.mts) and never re-runs.
 */
interface FlakeRemergeRequest {
  readonly flakeRetry: true
}
const FLAKE_REMERGE: FlakeRemergeRequest = Object.freeze({ flakeRetry: true })

/** $0 unchanged flake re-merges one auto-repair row may spend before AUTO_REPAIR_STOP (operator brief bound). */
export const MAX_UNRELATED_FLAKE_REMERGES = 2 // kovo-cap: physical:UNRELATED_FLAKE_REMERGES_2

interface FlakeStepDeps<R> {
  /** The row spent its MAX_UNRELATED_FLAKE_REMERGES flake re-merges: a repeat flake stops instead of re-merging. */
  readonly again: boolean
  readonly remerge: (row: FlakeRow, request: FlakeRemergeRequest) => Promise<R>
  readonly say: (line: string) => void
}

/**
 * Auto-repair step for an `unrelated_gate_flake` bounce: re-merges the unchanged branch through its flake re-arm
 * (AUTO_REPAIR_REMERGE_FLAKE, never a worker) and resolves the merge result; once `again` (the caller's
 * MAX_UNRELATED_FLAKE_REMERGES are spent) it resolves `null` (AUTO_REPAIR_STOP). The queue's once-per-head
 * `flakeRearmSha` may refuse an earlier repeat of the same head.
 */
export async function remergeUnrelatedFlake<R>(
  row: FlakeRow,
  verdict: UnrelatedGateFlakeVerdict,
  { again, remerge, say }: FlakeStepDeps<R>,
): Promise<R | null> {
  const tag = `job=${row.stream}`
  if (again) {
    say(
      `[kovo-dispatch] AUTO_REPAIR_STOP ${tag} reason=${UNRELATED_GATE_FLAKE} (owned by de-flake; not branch-repairable)`,
    )
    return null
  }
  say(`[kovo-dispatch] AUTO_REPAIR_REMERGE_FLAKE ${tag} files=${verdict.files.join(',')}`)
  return remerge(row, FLAKE_REMERGE)
}

/**
 * `--target-branch` preflight (`runTargetPreflightGate`) flake triage. One failed preflight gate is
 * `retryable` ONLY when ALL of these hold; every other shape (and every error) is `retryable: false`:
 *   - the gate named >= 1 root-cause phase and every one is a fast behavioral suite (a typecheck, lint,
 *     ratchet or other static phase is never a flake), and it named >= 1 failing test file;
 *   - the branch's touched files are known and the import closure is `scoped` (a FULL closure covers
 *     every test), and no failing test is touched, in that closure, or opaque to it;
 *   - each failing test either PASSES one isolated re-run on the branch head, or fails that re-run and
 *     then fails on `baseRef` with the identical non-empty failure signature (red on base too).
 */
export type TestClosure =
  | {
      readonly kind: 'scoped'
      /** Tests whose dependency closure contains a touched file. */
      readonly closureTests: readonly string[]
      /** Tests with an unresolvable dependency: treated as inside the closure. */
      readonly opaqueTests: readonly string[]
    }
  | { readonly kind: 'full'; readonly reason: string }

export type IsolatedCheckRef =
  | { readonly kind: 'head' }
  | { readonly kind: 'base'; readonly ref: string }
export type IsolatedCheckResult =
  | { readonly kind: 'pass' }
  /** `signature`: the normalized failure (failing subtests + assertion); compared verbatim head vs base. */
  | { readonly kind: 'fail'; readonly signature: string }
  | { readonly kind: 'error'; readonly detail: string }

export interface TargetBranchPreflightFlakeInput {
  readonly failedTests: readonly string[]
  /** Gate FAILED_PHASES (`parseFailedPhases(gateLog)`). */
  readonly failedPhases: readonly GatePhase[]
  readonly touchedFiles: BranchFiles
  readonly baseRef: string
  readonly closure: (touched: readonly string[]) => TestClosure
  readonly runIsolatedCheck: (req: {
    readonly test: string
    readonly ref: IsolatedCheckRef
  }) => Promise<IsolatedCheckResult>
}

export type TargetBranchPreflightFlake =
  | {
      readonly retryable: true
      readonly reason: string
      readonly unrelatedTests: readonly string[]
    }
  | { readonly retryable: false; readonly reason: string }

/** Production `closure` dep: the gate's own fail-closed reverse-import-graph selector. */
export function testImpactClosure(repoRoot: string): (touched: readonly string[]) => TestClosure {
  return touched => {
    const r = computeImpactedTests(repoRoot, touched)
    return r.mode === 'scoped'
      ? { kind: 'scoped', closureTests: r.closureTests, opaqueTests: r.opaqueTests }
      : { kind: 'full', reason: r.reason }
  }
}

/** Why `test` is not an unrelated flake, or `null` when its isolated evidence clears it. */
async function isolatedFlakeBlocker(
  test: string,
  baseRef: string,
  run: TargetBranchPreflightFlakeInput['runIsolatedCheck'],
): Promise<string | null> {
  const head = await run({ test, ref: { kind: 'head' } })
  switch (head.kind) {
    case 'pass':
      return null
    case 'error':
      return `${test}: isolated head re-run errored (${head.detail})`
    case 'fail':
      break
    default:
      return assertNever(head)
  }
  if (!head.signature) return `${test}: isolated head re-run failed without a failure signature`
  const base = await run({ test, ref: { kind: 'base', ref: baseRef } })
  switch (base.kind) {
    case 'pass':
      return `${test}: fails in isolation on head but passes on ${baseRef} (branch-caused)`
    case 'error':
      return `${test}: ${baseRef} re-run errored (${base.detail})`
    case 'fail':
      return base.signature === head.signature
        ? null
        : `${test}: ${baseRef} failure differs from the head failure (branch-caused)`
    default:
      return assertNever(base)
  }
}

/** `--target-branch` preflight flake triage (contract: the doc block above `TestClosure`). */
export async function classifyTargetBranchPreflightFlake(
  input: TargetBranchPreflightFlakeInput,
): Promise<TargetBranchPreflightFlake> {
  const no = (reason: string): TargetBranchPreflightFlake => ({ retryable: false, reason })
  const { failedTests, failedPhases, touchedFiles, baseRef } = input
  if (!failedPhases.length) return no('gate named no FAILED_PHASES (unknown failure)')
  if (!rootCauseFastOnly(failedPhases))
    return no(`non-test gate phase failed: ${failedPhases.map(p => p.label).join('; ')}`)
  const failing = [...new Set(failedTests)].sort()
  if (!failing.length) return no('fast-suite phase failed without a named test file')
  if (!baseRef) return no('no base ref to compare against')
  switch (touchedFiles.kind) {
    case 'unknown':
      return no('branch touched files unknown')
    case 'known':
      break
    default:
      return assertNever(touchedFiles)
  }
  const closure = input.closure(touchedFiles.files)
  switch (closure.kind) {
    case 'full':
      return no(`import closure is FULL (${closure.reason})`)
    case 'scoped':
      break
    default:
      return assertNever(closure)
  }
  const inside = new Set([...touchedFiles.files, ...closure.closureTests, ...closure.opaqueTests])
  const related = failing.filter(t => inside.has(t))
  if (related.length) return no(`failing test(s) inside the branch closure: ${related.join(',')}`)
  for (const test of failing) {
    const blocker = await isolatedFlakeBlocker(test, baseRef, input.runIsolatedCheck)
    if (blocker) return no(blocker)
  }
  return {
    retryable: true,
    reason: `unrelated flake: ${failing.length} test(s) outside the branch closure clear isolated re-run / ${baseRef}`,
    unrelatedTests: failing,
  }
}
