/**
 * Bounded merge-gate repair eligibility: one pure classifier deciding whether a failed merge gate gets ONE automated
 * repair round, an artifact regeneration, or a hard escalation to the coordinator.
 *
 *   - classifyGateFailure(): `GateRepairDecision` ADT. Red-main locks, R3-05 kernel review rejections and any prior
 *     repair round escalate immediately (zero retries). Conflicts resolve only when EVERY conflicted file is a
 *     regenerated artifact (`REGENERATED_ARTIFACTS`); any other conflict escalates. 1..maxFailingTests failing test
 *     files (default `BOUNDED_REPAIR_TEST_FILES`) get exactly one repair round; more escalate. A failed gate phase
 *     (`GatePhaseFailure`) refines the rest: a failed `static:` check escalates `static_check_failed` naming the
 *     check and its files; a failed typecheck whose `file(line,col): error TS` locations, together with the failing
 *     tests, span 1..maxFailingTests files gets the same single round (an unlocated typecheck failure escalates).
 *   - parseFailedGatePhases(): the root-cause phases of merge-gate-phases.mts `parseFailedPhases` (the ONE
 *     `worker-gate: FAILED_PHASES=` parser; FAIL phases, or every listed phase when all are collateral, as in
 *     `classifyGatePhases`) typed as `GatePhaseFailure`, plus the full tsc output the gate prints for typecheck.
 *   - parseFailingTestFilesFromGateLog(): failing `tests/**\/*.test.{ts,mts,mjs,js}` files named by a merge-gate log
 *     (delegates the gate-line grammar to merge-batch-main-red.mts `failingTestFilesFromGateLog`) or by top-level
 *     Node test runner TAP `not ok <n> - tests/...` lines, or by the pre-enqueue Docker lane's `DOCKER_FAILED_SUITE <file>`.
 *   - renderBoundedRepairBrief(): the neutral 1-round repair brief (lint-clean under check-worker-brief.mjs) citing the
 *     failing test files and typecheck locations, the original branch lease, and the R3-05 review lane when the repair
 *     touches the kernel.
 *   - unclassifiedBounceRepair(): the dispatcher's auto-repair loop (kovo-dispatch-dag.mjs `runAutoRepair`) consults it
 *     for a merge bounce its mechanical classifier calls `unknown`: the full gate log's failing tests and failed phases decide ONE
 *     bounded Opus round (`BOUNDED_REPAIR_MODEL`, the brief above) or an escalation naming `decision.reason`.
 *   - repairNamedStaleDeletions(): a pre-enqueue `stale-revert` bounce whose every STALE_REVERT finding is a pure
 *     deletion some `merge-base..tip` commit message names (path or basename) gets one `Revert-of: <landing>` commit
 *     per landing appended to the branch, then the guard re-runs (AUTO_REPAIR_REVERT_OF). A restored older blob, an
 *     unnamed deletion, a git fault or a still-failing re-check stops (fail closed: the 2026-12-13 silently deleted
 *     tests class stays blocked) and the branch ref is left at (or rolled back to) its original tip.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { DOCKER_FAILED_SUITE } from './docker-landing-lane.mts'
import { findStaleReverts, type StaleRevert } from './stale-revert-guard.mts'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import { KERNEL_PARITY_CASE_BRIEF_LINES } from './kernel-parity-case-brief.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import type { BranchLeaseDerivation } from './merge-train-orphan-derived-lease.mts'

/** The only conflicted files a gate repair may regenerate instead of escalating (generated, never hand-edited). */
export const REGENERATED_ARTIFACTS: readonly string[] = Object.freeze([
  'scripts/fast-test-timings.json',
  'scripts/kernel-manifest.json',
])

/** Operator-set bound on failing test files one repair round may own (brief: Coordinator Autopilot B). */
const BOUNDED_REPAIR_TEST_FILES = 2

/** Kernel test suites inside the protected fence: a repair touching them always needs R3-05 review. */
const KERNEL_FENCE_TESTS: readonly string[] = ['tests/parity/', 'tests/kernel-parity-pin.test.ts']

const REPAIRABLE_TEST_RE = /^tests\/(?:[\w.-]+\/)*[\w.-]+\.test\.(?:ts|mts|mjs|js)$/
// Top-level Node test runner TAP verdict for one test file: `not ok 3 - tests/a.test.ts`.
const TAP_FILE_FAIL_RE = /^not ok \d+ - (tests\/[\w./-]+\.test\.[cm]?[jt]sx?)\s*(?:#.*)?$/
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** Kernel paths inside the protected fence a typecheck repair may name (R3-05 review whenever touched). */
const KERNEL_FENCE_PATHS: readonly string[] = [
  ...KERNEL_FENCE_TESTS,
  'src/server/kernel/',
  'src/server/proof-kernel/',
]
// Non-pretty tsc diagnostic (gate output is never a TTY): `tests/a.test.ts(149,23): error TS2339: ...`.
const TSC_ERROR_RE = /^(?:\s*\|\s*)?([^\s()|`]+)\((\d+),(\d+)\): error (TS\d+):/
// A concrete repo-relative file token a static check printed (globs such as `.agents/**` never match).
const FILE_TOKEN_RE =
  /(?<=^|[\s"'`(,=])((?:[\w.@+-]+\/)*[\w@+-][\w.@+-]*\.[A-Za-z]\w*)(?=$|[\s"'`),:;])/g
const STATIC_PHASE_PREFIX = 'static: '
const TYPECHECK_PHASE = 'typecheck'

export type EscalationReason =
  | 'r305_review_rejected'
  | 'red_main_lock'
  | 'round_budget_exhausted'
  | 'too_many_failing_tests'
  | 'non_test_failure'
  | 'static_check_failed'
  | 'unknown_gate_failure'
  | 'pre_gate_block'
  | 'unleased_branch'
  | 'empty_branch_diff'
  | 'original_brief_unreadable'
  | 'repair_refused' // kovo-dispatch refused the orphan repair at launch (merge-train-orphan-dispatch-log.mts)

export type AutoRegenerateDecision = {
  readonly kind: 'auto_regenerate'
  readonly files: readonly string[]
  readonly reason: 'generated_artifact_conflict'
}

/** One `file(line,col): error TSxxxx` diagnostic of a failed gate typecheck. */
export type TypecheckLocation = {
  readonly file: string
  readonly line: number
  readonly col: number
  readonly code: string
}

/** One failed worker-gate phase: typecheck (with its tsc locations), a `static:` check (with the files it listed),
 *  or any other phase label (fast suites, unwired ratchet, prod deps, ...). */
export type GatePhaseFailure =
  | { readonly kind: 'typecheck'; readonly locations: readonly TypecheckLocation[] }
  | { readonly kind: 'static'; readonly check: string; readonly files: readonly string[] }
  | { readonly kind: 'phase'; readonly label: string }

export type AutoRepairDecision = {
  readonly kind: 'auto_repair'
  readonly maxRounds: 1
  readonly round: number
  readonly failingTests: readonly string[]
  /** Typecheck diagnostics the round must clear (empty for a test-only failure). */
  readonly typecheckErrors: readonly TypecheckLocation[]
  readonly requiresKernelReview: boolean
  readonly reason: 'bounded_unit_test_failure' | 'bounded_typecheck_failure'
}

export type EscalateDecision = {
  readonly kind: 'escalate'
  readonly reason: EscalationReason
  readonly detail: string
}

export type GateRepairDecision = AutoRegenerateDecision | AutoRepairDecision | EscalateDecision

export interface GateFailureInput {
  readonly conflictFiles: readonly string[]
  readonly failingTestFiles: readonly string[]
  /** Failed worker-gate phases (`parseFailedGatePhases`); `[]` when the log named none. */
  readonly failedPhases: readonly GatePhaseFailure[]
  readonly isRedLock: boolean
  readonly isR305ReviewRejection: boolean
  readonly touchesKernel: boolean
  readonly priorRepairRounds: number
  /** Failing test files one round may own; absent = `BOUNDED_REPAIR_TEST_FILES` (2). Integer >= 1. */
  readonly maxFailingTests?: number
}

/** `tests/**\/*.test.{ts,mts,mjs,js}` without traversal segments. */
export function isRepairableTestPath(path: string): boolean {
  return REPAIRABLE_TEST_RE.test(path) && !path.split('/').includes('..')
}

/** Repo-relative path without traversal, absolute root, backticks or line breaks. */
function isRepoRelativePath(path: string): boolean {
  return (
    path !== '' &&
    !path.startsWith('/') &&
    !/[`\r\n\\]/.test(path) &&
    !path.split('/').some(seg => seg === '..' || seg === '.' || seg === '')
  )
}

const formatLocation = (l: TypecheckLocation) => `${l.file}(${l.line},${l.col}) ${l.code}`

function sortedUnique(values: readonly string[]): string[] {
  return [...new Set(values)].sort()
}

function escalate(reason: EscalationReason, detail: string): EscalateDecision {
  return { kind: 'escalate', reason, detail }
}

function assertCount(name: string, value: number, min: number): void {
  if (!Number.isSafeInteger(value) || value < min)
    throw new RangeError(
      `classifyGateFailure: ${name} must be an integer >= ${min} (got ${String(value)})`,
    )
}

/** Pure repair eligibility of one failed merge gate. Every ambiguous shape escalates. */
export function classifyGateFailure(input: GateFailureInput): GateRepairDecision {
  const maxFailingTests = input.maxFailingTests ?? BOUNDED_REPAIR_TEST_FILES
  assertCount('priorRepairRounds', input.priorRepairRounds, 0)
  assertCount('maxFailingTests', maxFailingTests, 1)
  const conflicts = sortedUnique(input.conflictFiles)
  const failing = sortedUnique(input.failingTestFiles)

  if (input.isRedLock)
    return escalate('red_main_lock', 'main is red-locked: no branch repair until main is green')
  if (input.isR305ReviewRejection)
    return escalate(
      'r305_review_rejected',
      'R3-05 kernel review rejected the branch: a human reviewer owns the next step',
    )
  if (input.priorRepairRounds >= 1)
    return escalate(
      'round_budget_exhausted',
      `${input.priorRepairRounds} repair round(s) already spent (budget 1)`,
    )

  if (conflicts.length > 0) {
    const foreign = conflicts.filter(f => !REGENERATED_ARTIFACTS.includes(f))
    if (foreign.length === 0)
      return { kind: 'auto_regenerate', files: conflicts, reason: 'generated_artifact_conflict' }
    return escalate('non_test_failure', `conflict on non-generated file(s): ${foreign.join(', ')}`)
  }

  const statics: Extract<GatePhaseFailure, { kind: 'static' }>[] = []
  const typechecks: Extract<GatePhaseFailure, { kind: 'typecheck' }>[] = []
  const others: string[] = []
  for (const phase of input.failedPhases) {
    switch (phase.kind) {
      case 'static':
        statics.push(phase)
        break
      case 'typecheck':
        typechecks.push(phase)
        break
      case 'phase':
        others.push(phase.label)
        break
      default: {
        const never: never = phase
        throw new TypeError(`classifyGateFailure: unhandled phase ${JSON.stringify(never)}`)
      }
    }
  }
  if (statics.length > 0)
    return escalate(
      'static_check_failed',
      statics
        .map(s => `static check "${s.check}" failed (files: ${s.files.join(', ') || 'none named'})`)
        .join('; '),
    )
  const typecheckErrors = dedupeLocations(typechecks.flatMap(t => t.locations))
  if (typechecks.length > 0 && typecheckErrors.length === 0)
    return escalate(
      'non_test_failure',
      'typecheck failed with no `file(line,col): error TS` location (budget ceiling or crash)',
    )
  const badTsc = sortedUnique(typecheckErrors.map(l => l.file).filter(f => !isRepoRelativePath(f)))
  if (badTsc.length > 0)
    return escalate(
      'non_test_failure',
      `typecheck error path(s) outside the repo: ${badTsc.join(', ')}`,
    )

  const nonTest = failing.filter(f => !isRepairableTestPath(f))
  if (nonTest.length > 0)
    return escalate('non_test_failure', `failing path(s) are not test files: ${nonTest.join(', ')}`)
  const repairFiles = sortedUnique([...failing, ...typecheckErrors.map(l => l.file)])
  if (repairFiles.length > maxFailingTests)
    return escalate(
      'too_many_failing_tests',
      `${repairFiles.length} failing test/typecheck files (bound ${maxFailingTests}): ${repairFiles.join(', ')}`,
    )
  if (repairFiles.length === 0)
    return others.length > 0
      ? escalate(
          'non_test_failure',
          `failed gate phase(s) named no failing test file: ${sortedUnique(others).join('; ')}`,
        )
      : escalate(
          'unknown_gate_failure',
          'gate failed with no conflict and no failing test file named',
        )

  const kernelFile = repairFiles.some(f =>
    KERNEL_FENCE_PATHS.some(p => (p.endsWith('/') ? f.startsWith(p) : f === p)),
  )
  return {
    kind: 'auto_repair',
    maxRounds: 1,
    round: input.priorRepairRounds + 1,
    failingTests: failing,
    typecheckErrors,
    requiresKernelReview: input.touchesKernel || kernelFile,
    reason: typecheckErrors.length > 0 ? 'bounded_typecheck_failure' : 'bounded_unit_test_failure',
  }
}

function dedupeLocations(locations: readonly TypecheckLocation[]): TypecheckLocation[] {
  const byKey = new Map<string, TypecheckLocation>()
  for (const l of locations) byKey.set(formatLocation(l), l)
  return [...byKey.values()].sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.col - b.col ||
      a.code.localeCompare(b.code),
  )
}

/**
 * Root-cause failed worker-gate phases of a gate log. The phase grammar is merge-gate-phases.mts `parseFailedPhases`
 * (the last `FAILED_PHASES=` line; no line => no phases); its FAIL phases are the root causes, and only when every
 * listed phase is collateral (ABORTED / KILLED / INFRA) do they all count, exactly as `classifyGatePhases` decides.
 * `typecheck` carries every tsc diagnostic the log prints; `static: <check>` carries the concrete file tokens of its
 * captured tail. Pure.
 */
export function parseFailedGatePhases(logText: string): readonly GatePhaseFailure[] {
  const text = logText.replace(ANSI_RE, '')
  const all = parseFailedPhases(text)
  const root = all.filter(p => p.status === 'FAIL')
  const phases = root.length ? root : all
  return [...phases]
    .sort((a, b) => a.label.localeCompare(b.label))
    .map((phase): GatePhaseFailure => {
      if (phase.label === TYPECHECK_PHASE)
        return { kind: 'typecheck', locations: dedupeLocations(typecheckLocations(text)) }
      if (phase.label.startsWith(STATIC_PHASE_PREFIX)) {
        const files = phase.tail.flatMap(l => [...l.matchAll(FILE_TOKEN_RE)].map(m => m[1]!))
        return {
          kind: 'static',
          check: phase.label.slice(STATIC_PHASE_PREFIX.length),
          files: sortedUnique(files.filter(isRepoRelativePath)),
        }
      }
      return { kind: 'phase', label: phase.label }
    })
}

/** Every `file(line,col): error TSxxxx` diagnostic the gate log prints (the full tsc output, not only its tail). */
function typecheckLocations(text: string): TypecheckLocation[] {
  return text.split('\n').flatMap(line => {
    const tsc = TSC_ERROR_RE.exec(line.trimEnd())
    return tsc ? [{ file: tsc[1]!, line: Number(tsc[2]), col: Number(tsc[3]), code: tsc[4]! }] : []
  })
}

/** Sorted unique failing test files named by a merge-gate, Docker lane or Node test runner log. Pure. */
export function parseFailingTestFilesFromGateLog(logText: string): readonly string[] {
  const named = [...failingTestFilesFromGateLog(logText)]
  for (const raw of logText.split('\n')) {
    const line = raw.replace(ANSI_RE, '').trimEnd()
    const m = TAP_FILE_FAIL_RE.exec(line)
    if (m) named.push(m[1]!)
    const own = line.replace(/^\s*\|\s*/, '') // a phase tail line
    if (own.startsWith(DOCKER_FAILED_SUITE)) named.push(own.slice(DOCKER_FAILED_SUITE.length))
  }
  return sortedUnique(named.filter(isRepairableTestPath))
}

export interface BoundedRepairBriefInput {
  readonly stream: string
  readonly branch: string
  readonly lease: readonly string[]
  readonly decision: AutoRepairDecision
}

function assertBriefToken(name: string, value: string): void {
  if (value.trim() === '' || /[`\r\n]/.test(value))
    throw new TypeError(
      `renderBoundedRepairBrief: ${name} must be a non-empty single-line value without backticks`,
    )
}

/** Neutral 1-round repair brief for an `auto_repair` decision: failing tests, original lease, R3-05 lane. */
export function renderBoundedRepairBrief(input: BoundedRepairBriefInput): string {
  const { stream, branch, lease, decision } = input
  assertBriefToken('stream', stream)
  assertBriefToken('branch', branch)
  if (lease.length === 0)
    throw new TypeError('renderBoundedRepairBrief: lease must name at least one path')
  for (const path of lease) assertBriefToken('lease path', path)
  const tests = decision.failingTests
  const tsc = decision.typecheckErrors
  for (const path of tests)
    if (!isRepairableTestPath(path))
      throw new TypeError(`renderBoundedRepairBrief: not a test file: ${path}`)
  for (const loc of tsc)
    if (!isRepoRelativePath(loc.file) || !/^TS\d+$/.test(loc.code))
      throw new TypeError(`renderBoundedRepairBrief: not a repo typecheck location: ${loc.file}`)
  if (tests.length + tsc.length === 0)
    throw new TypeError(
      'renderBoundedRepairBrief: the decision names no failing test or typecheck error',
    )
  const what = [
    tests.length > 0 ? 'the failing test file(s)' : '',
    tsc.length > 0 ? 'the typecheck error(s)' : '',
  ]
  const lines = [
    `# Bounded merge-gate repair: ${stream} (round ${decision.round} of ${decision.maxRounds})`,
    '',
    generatedRawFactsLine('repair'),
    '',
    '## Goal',
    `Fix ${what.filter(Boolean).join(' and ')} below on \`${branch}\` without changing the branch's intended behavior.`,
  ]
  if (tests.length > 0) lines.push('', '## Failing test files', ...tests.map(f => `- \`${f}\``))
  if (tsc.length > 0)
    lines.push('', '## Typecheck errors', ...tsc.map(l => `- \`${formatLocation(l)}\``))
  lines.push(
    '',
    '## Strictly Scoped File Lease',
    ...lease.map(p => `- \`${p}\``),
    '',
    '## Rules',
    '- Fix the cause inside the lease; edit a cited test file only when its expectation is stale for this branch.',
    tests.length > 0
      ? `- Run \`node --test ${tests.join(' ')}\` and the incremental typecheck, then commit.`
      : '- Run the incremental typecheck until it reports no error, then commit.',
    `- This is the only repair round: if the cited failures persist, stop and report; the dispatcher escalates.`,
  )
  if (decision.requiresKernelReview)
    lines.push(
      '',
      '## R3-05 kernel review',
      '- This branch touches confirmation-kernel files: the R3-05 independent kernel review lane still applies.',
      '- Close a post-merge finding only with a `Fixes-post-merge: <id>` trailer; never mark a behavioral kernel change `Kernel-cosmetic:`.',
      '',
      ...KERNEL_PARITY_CASE_BRIEF_LINES,
    )
  return `${lines.join('\n')}\n`
}

/** Model of the single bounded repair round (the job's kernel-review flags are kept by the dispatcher). */
export const BOUNDED_REPAIR_MODEL = 'opus'

/** The merge result fields the gate log is read from (merge-train / merge-batch / merge-stream producers). */
export interface BouncedMerge {
  readonly line?: string | null
  readonly summary?: string | null
  readonly logPath?: string | null
}

export interface UnclassifiedBounceInput {
  readonly stream: string
  readonly branch: string
  /**
   * The job's declared lease; null / empty = unleased: the round's lease is then `deriveLease()` (the one shared
   * rule, merge-train-orphan-derived-lease.mts `deriveBranchLease`), or that derivation's `unleased_branch` escalation.
   */
  readonly lease: readonly string[] | null
  /** `deriveBranchLease` over the branch head; called only when unleased. */
  readonly deriveLease: () => BranchLeaseDerivation
  readonly say: (line: string) => void
  readonly merge: BouncedMerge | null
  readonly isRedLock: boolean
  readonly touchesKernel: boolean
  /** Bounded rounds this row already spent in the current auto-repair loop. */
  readonly priorRepairRounds: number
  readonly readFile?: (path: string) => string
}

export type BoundedRepairRound = {
  readonly kind: 'bounded_repair'
  readonly decision: AutoRepairDecision
  readonly brief: string
}

export type UnclassifiedBounceVerdict = BoundedRepairRound | EscalateDecision

/** Status line + summary + the full gate log at `logPath`; an unreadable log escalates (never guessed). */
function bouncedGateText(
  merge: BouncedMerge | null,
  readFile: (path: string) => string,
): { readonly text: string } | EscalateDecision {
  const head = [merge?.line ?? '', merge?.summary ?? ''].join('\n')
  const path = merge?.logPath
  if (typeof path !== 'string' || path === '') return { text: head }
  try {
    return { text: `${head}\n${readFile(path)}` }
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    return escalate('unknown_gate_failure', `gate log ${path} unreadable: ${e.code ?? e.message}`)
  }
}

/**
 * One merge bounce the mechanical classifier could not name: `bounded_repair` (one round, rendered brief) only for
 * `classifyGateFailure` `auto_repair` on a leased branch (or one whose lease derives from its diff); every other shape
 * escalates with its reason.
 */
export function unclassifiedBounceRepair(
  input: UnclassifiedBounceInput,
): UnclassifiedBounceVerdict {
  const read = bouncedGateText(input.merge, input.readFile ?? (p => readFileSync(p, 'utf8')))
  if ('kind' in read) return read
  const decision = classifyGateFailure({
    conflictFiles: [], // conflicts are named by the mechanical classifier and never reach this path
    failingTestFiles: parseFailingTestFilesFromGateLog(read.text),
    failedPhases: parseFailedGatePhases(read.text),
    isRedLock: input.isRedLock,
    isR305ReviewRejection: false, // an R3-05 block is a mechanical-classifier hard stop, never `unknown`
    touchesKernel: input.touchesKernel,
    priorRepairRounds: input.priorRepairRounds,
  })
  switch (decision.kind) {
    case 'escalate':
      return decision
    case 'auto_regenerate':
      return escalate(
        'non_test_failure',
        `unexpected artifact conflict: ${decision.files.join(', ')}`,
      )
    case 'auto_repair': {
      const declared = input.lease ?? []
      const derived = declared.length > 0 ? null : input.deriveLease()
      if (derived?.kind === 'escalate') return derived
      const lease = derived ? derived.globs : declared
      if (derived)
        input.say(`merge-train: REPAIR_LEASE_DERIVED branch=${input.branch} files=${lease.length}`)
      const brief = renderBoundedRepairBrief({
        stream: input.stream,
        branch: input.branch,
        lease,
        decision,
      })
      return { kind: 'bounded_repair', decision, brief }
    }
    default: {
      const never: never = decision
      throw new TypeError(`unclassifiedBounceRepair: unhandled decision ${JSON.stringify(never)}`)
    }
  }
}

/** Wall clock of one git call of the named-deletion repair (local object store; a hung git fails closed). */
const REVERT_OF_GIT_TIMEOUT_MS = 60_000

export type NamedDeletionRepair =
  | {
      readonly kind: 'revert_of'
      readonly commit: string
      readonly findings: readonly StaleRevert[]
    }
  | { readonly kind: 'stop'; readonly detail: string }

export interface NamedDeletionRepairInput {
  readonly repo: string
  /** The target the pre-enqueue guard compared against (commit-ish). */
  readonly target: string
  readonly branch: string
  readonly say: (line: string) => void
}

// Characters that continue a path token: a name only counts when no such character touches it.
const PATH_CONT_RE = /[\w@+-]/
const PATH_SEP_RE = /[/.]/

/** `message` names `name` as a whole path token (a `/` may precede a basename; a trailing `.` is punctuation). */
function namesToken(message: string, name: string, allowSlashBefore: boolean): boolean {
  for (let i = message.indexOf(name); i >= 0; i = message.indexOf(name, i + 1)) {
    const before = i > 0 ? message[i - 1]! : ''
    const after = message[i + name.length] ?? ''
    const next = message[i + name.length + 1] ?? ''
    const beforeOk =
      before === '' ||
      !(
        PATH_CONT_RE.test(before) ||
        (PATH_SEP_RE.test(before) && !(allowSlashBefore && before === '/'))
      )
    const afterOk =
      after === '' ||
      !(PATH_CONT_RE.test(after) || after === '/' || (after === '.' && PATH_CONT_RE.test(next)))
    if (beforeOk && afterOk) return true
  }
  return false
}

function namesPath(message: string, path: string): boolean {
  const base = path.slice(path.lastIndexOf('/') + 1)
  return namesToken(message, path, false) || namesToken(message, base, true)
}

/**
 * Auto-repair of a STALE_REVERT bounce that only deletes paths the branch's own commits name: appends one
 * `Revert-of:` trailer commit (same tree) to `refs/heads/<branch>` and re-runs the guard. Every other shape stops.
 */
export function repairNamedStaleDeletions(input: NamedDeletionRepairInput): NamedDeletionRepair {
  const git = (args: string[], stdin?: string) => {
    const r = spawnSync('git', ['-C', input.repo, ...args], {
      encoding: 'utf8',
      input: stdin,
      timeout: REVERT_OF_GIT_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    })
    if (r.status === 0) return { ok: true as const, out: r.stdout.trim() }
    const why = r.error?.message ?? (String(r.stderr ?? '').trim() || `exit ${r.status}`)
    return { ok: false as const, why: `git ${args[0]}: ${why}` }
  }
  const stop = (detail: string): NamedDeletionRepair => ({ kind: 'stop', detail })
  const ref = `refs/heads/${input.branch}`
  const tip = git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  if (!tip.ok) return stop(tip.why)
  const found = findStaleReverts({ repo: input.repo, target: input.target, tip: tip.out })
  if (found.kind === 'inconclusive') return stop(`stale-revert guard inconclusive: ${found.detail}`)
  if (found.value.length === 0) return stop(`no STALE_REVERT finding on ${tip.out.slice(0, 12)}`)
  const restores = found.value.filter(f => f.kind === 'restore').map(f => f.path)
  if (restores.length)
    return stop(`restores superseded content (not a deletion): ${restores.join(', ')}`)
  const base = git(['merge-base', input.target, tip.out])
  if (!base.ok) return stop(base.why)
  const log = git(['log', '-z', '--format=%B', `${base.out}..${tip.out}`])
  if (!log.ok) return stop(log.why)
  const messages = log.out.split('\0')
  const unnamed = found.value
    .filter(f => !messages.some(m => namesPath(m, f.path)))
    .map(f => f.path)
  if (unnamed.length)
    return stop(`deletion named by no branch commit message: ${unnamed.join(', ')}`)
  const landings = [...new Set(found.value.map(f => f.supersededBy))]
  const message = [
    'chore(merge-train): Revert-of for deletions the branch names',
    '',
    ...found.value.map(f => `- ${f.path} (added by ${f.supersededBy.slice(0, 12)})`),
    '',
    ...landings.map(l => `Revert-of: ${l}`),
    '',
  ].join('\n')
  const commit = git(['commit-tree', `${tip.out}^{tree}`, '-p', tip.out, '-F', '-'], message)
  if (!commit.ok) return stop(commit.why)
  const moved = git(['update-ref', ref, commit.out, tip.out])
  if (!moved.ok) return stop(moved.why)
  const again = findStaleReverts({ repo: input.repo, target: input.target, tip: commit.out })
  if (again.kind === 'conclusive' && again.value.length === 0) {
    for (const f of found.value)
      input.say(`[kovo-dispatch] AUTO_REPAIR_REVERT_OF path=${f.path} landing=${f.supersededBy}`)
    return { kind: 'revert_of', commit: commit.out, findings: found.value }
  }
  const back = git(['update-ref', ref, tip.out, commit.out])
  const still =
    again.kind === 'inconclusive'
      ? `inconclusive: ${again.detail}`
      : again.value.map(f => f.path).join(', ')
  return stop(`re-check still flags (${still})${back.ok ? '' : `; rollback failed: ${back.why}`}`)
}
