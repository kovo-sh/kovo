/**
 * kovo-dispatch auto-repair: a merge-gate bounce caused only by flaky test files that the branch never
 * touched (`unrelated_gate_flake`). Those flakes belong to the Merge Ops de-flake streams. A repair worker
 * must not edit them on an unrelated branch, so auto-repair re-merges the branch unchanged once instead.
 *
 * The verdict applies only when ALL of these hold (otherwise the caller keeps today's classification, so
 * the fallback is always the normal repair path and never a silent success):
 *   - the base verdict is a repairable `fast-test` bounce, and every root-cause worker-gate phase (when a
 *     FAILED_PHASES line exists) is a fast behavioral suite (no typecheck / lint / ratchet / conflict);
 *   - the gate log names >= 1 failing test file, and every failing file has a flake-class line
 *     (`FLAKE_RETRY_FAIL:` / `TEST_TIMEOUT` / `OPEN_HANDLE_HANG`);
 *   - the branch's own changed files are known, and none of them is a failing file or appears anywhere in
 *     the log excerpt.
 */
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { parseFailedPhases, type GatePhase } from './merge-gate-phases.mts'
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
const FLAKE_CLASS_RE =
  /^\s*(?:\[affected-first\] )?(?:FLAKE_RETRY_FAIL:|TEST_TIMEOUT|OPEN_HANDLE_HANG) (?:\[[^\]]*\] )?(tests\/[\w./-]+\.test\.[cm]?[jt]sx?)(?![\w./-])/
const FAST_TEST_PHASE_RE = /^fast behavioral suites\b/

function flakeClassFiles(text: string): Set<string> {
  const out = new Set<string>()
  for (const raw of text.split('\n')) {
    const m = FLAKE_CLASS_RE.exec(raw.replace(ANSI_RE, ''))
    if (m) out.add(m[1])
  }
  return out
}

/**
 * The log minus whole-run inventory lines (`GATE_FILE_MS` / `GATE_TIMING`): those list every test that RAN,
 * so a branch that adds or edits any test file would always "appear in the excerpt" and never get the verdict.
 */
function withoutInventoryLines(text: string): string {
  return text
    .split('\n')
    .filter(l => !/^\s*(?:GATE_FILE_MS|GATE_TIMING)\b/.test(l.replace(ANSI_RE, '')))
    .join('\n')
}

/** Every root-cause FAILED_PHASES phase is a fast behavioral suite (vacuously true without the line). */
function onlyFastTestPhases(text: string): boolean {
  return rootCauseFastOnly(parseFailedPhases(text))
}
function rootCauseFastOnly(phases: readonly GatePhase[]): boolean {
  const root = phases.filter(p => p.status === 'FAIL')
  return (root.length ? root : phases).every(p => FAST_TEST_PHASE_RE.test(p.label))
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
  const failing = failingTestFilesFromGateLog(text)
  const flaky = flakeClassFiles(text)
  if (failing.length === 0 || !failing.every(f => flaky.has(f))) return null
  const scope = branchFiles()
  switch (scope.kind) {
    case 'unknown':
      return null
    case 'known': {
      const excerpt = withoutInventoryLines(text)
      const touched = scope.files.some(f => failing.includes(f) || excerpt.includes(f))
      return touched ? null : { repairable: false, reason: UNRELATED_GATE_FLAKE, files: failing }
    }
    default:
      return assertNever(scope)
  }
}

interface FlakeRow {
  readonly stream: string
}
interface FlakeStepDeps<R> {
  /** A flake re-merge already ran for this row: a repeat flake stops instead of re-merging again. */
  readonly again: boolean
  readonly remerge: (row: FlakeRow) => Promise<R>
  readonly say: (line: string) => void
}

/**
 * Auto-repair step for an `unrelated_gate_flake` bounce: the first one re-merges the unchanged branch
 * (AUTO_REPAIR_REMERGE_FLAKE) and resolves the merge result; a repeat resolves `null` (AUTO_REPAIR_STOP).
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
  return remerge(row)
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
