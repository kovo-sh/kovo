/**
 * kovo-dispatch auto-repair: a KERNEL branch whose merge gate failed only on non-kernel test files that each passed a
 * cross-host retry (`GATE_CROSS_HOST_RETRY ... failed_again=0`, sharded-gate-cross-host-retry.mts) re-enqueues the
 * SAME head once instead of stopping (AUTO_REPAIR_KERNEL_FLAKE_RETRY). R3-05 is untouched: the re-enqueued head runs
 * the same merge gate (kernel review included); nothing is skipped, only re-gated.
 *
 * Eligible ONLY when ALL of these hold; anything missing or ambiguous keeps today's stop (fail closed):
 *   - the merge result is a structured `GATE_FAILED` with a readable gate log (`merge.logPath`);
 *   - every original (non-retry) gate section that names FAILED_PHASES names only fast behavioral suites as its root
 *     cause, and at least one does (a typecheck / lint / static / kernel-check phase is never a flake);
 *   - the original sections name >= 1 failing test file, and each one RAN in a clean cross-host retry section: its
 *     `GATE_CROSS_HOST_RETRY` line says exit=0, failed_again=0, passed=files, a different host, nothing lost;
 *   - every failure of the original sections names a file (gate-failure-naming.mts): a retry re-runs files only;
 *   - every failing test file is non-kernel (`test-impact-kernel-tests.mts`; unknown = kernel). The verdict needs a parser:
 *     a host without one asks a pool node, and no answer is a stop that names the infrastructure.
 * The gate log is the only record of the cross-host retry (no structured gate-result field carries it), so its
 * sections are parsed here: `==== shard <spec> @ <node> (exit N[, cross-host retry of <from>])`.
 * The queue side (one re-arm per head despite an unmoved main) is `flakeRetryRearms` (merge-train-head-refusal.mts).
 */
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { readGateFailures } from './gate-failure-naming.mts'
import { parseFailedPhases } from './merge-gate-phases.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { rootCauseFastOnly } from './kovo-dispatch-unrelated-flake.mts'
import { type PoolOpAnswer, type PoolOpPorts, runPoolOp } from './pool-op.mts'
import type { KernelTestVerdict } from './test-impact-kernel-tests.mts'

const require = createRequire(import.meta.url)

export const KERNEL_FLAKE_RETRY = 'kernel_branch_flake_retry'

export type KernelFlakeRetry =
  | { readonly kind: 'retry'; readonly tests: readonly string[] }
  | { readonly kind: 'stop'; readonly reason: string }

/** The repair loop's default: no gate-log / graph IO wired, so never a retry (today's stop). */
export const KERNEL_FLAKE_RETRY_UNWIRED = (): KernelFlakeRetry => ({
  kind: 'stop',
  reason: 'kernel flake retry not wired',
})

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const SECTION_SPLIT_RE = /^(?===== shard \S+ @ \S+ \(exit )/m
const RETRY_HEAD_RE = /^==== shard \S+ @ (\S+) \(exit [^,)]*, cross-host retry of (\S+)\)/
const RETRY_LINE_RE =
  /^\[sharded-gate\] GATE_CROSS_HOST_RETRY shard=\S+ from=(\S+) to=(\S+) exit=(\S+) files=(\d+) passed=(\d+) failed_again=(\d+)(.*)$/m

type CrossHostEvidence =
  | { readonly kind: 'cleared'; readonly tests: readonly string[] }
  | { readonly kind: 'not-cleared'; readonly reason: string }

/** Test files a clean retry section ran, or why the section clears nothing. */
function clearedBy(section: string): { files: readonly string[] } | { why: string } {
  const head = RETRY_HEAD_RE.exec(section)
  const m = RETRY_LINE_RE.exec(section)
  if (!head || !m)
    return { why: 'cross-host retry section without a parseable GATE_CROSS_HOST_RETRY line' }
  const [, from, to, exit, files, passed, again, rest] = m
  if (head[1] !== to || head[2] !== from)
    return { why: `retry header/line host mismatch (${from}->${to})` }
  if (from === to) return { why: `retry ran on the failing host ${from}` }
  if (/\blost=/.test(rest)) return { why: `retry ${from}->${to} lost` }
  if (exit !== '0' || again !== '0' || passed !== files || files === '0')
    return {
      why: `retry ${from}->${to} exit=${exit} files=${files} passed=${passed} failed_again=${again}`,
    }
  return { files: [...harvestGateFileMs(section).keys()] }
}

/** Gate log -> the failing test files when each one passed a clean cross-host retry (see module doc). Pure. */
export function crossHostClearedFailures(log: string): CrossHostEvidence {
  const no = (reason: string): CrossHostEvidence => ({ kind: 'not-cleared', reason })
  const sections = log.replace(ANSI_RE, '').split(SECTION_SPLIT_RE)
  const retries = sections.filter(s => RETRY_HEAD_RE.test(s))
  const originals = sections.filter(s => !RETRY_HEAD_RE.test(s))
  const phased = originals.map(s => parseFailedPhases(s)).filter(p => p.length > 0)
  if (phased.length === 0) return no('gate log names no FAILED_PHASES')
  if (!phased.every(rootCauseFastOnly)) return no('a non-test gate phase failed')
  const { named: failing, unattributed } = readGateFailures(originals.join('\n'), 'log')
  if (failing.length === 0) return no('gate log names no failing test file')
  if (unattributed.length > 0)
    return no(`failure(s) no test file names: ${unattributed.join(' | ')}`)
  const cleared = new Set<string>()
  const why: string[] = []
  for (const s of retries) {
    const c = clearedBy(s)
    if ('why' in c) why.push(c.why)
    else for (const f of c.files) cleared.add(f)
  }
  const uncovered = failing.filter(f => !cleared.has(f))
  if (uncovered.length > 0)
    return no(
      `no clean cross-host retry pass for ${uncovered.join(',')}` +
        (why.length ? ` (${why.join('; ')})` : ''),
    )
  return { kind: 'cleared', tests: failing }
}

/** The merge-result fields the decision reads (kovo-dispatch merge record / merge-train outcome). */
export interface FlakeMergeView {
  readonly status?: string | null
  readonly logPath?: string | null
}

type KernelTestAnswer = PoolOpAnswer<ReadonlyMap<string, KernelTestVerdict>>

export interface KernelFlakeRetryIo {
  /** The gate log's text, null when unreadable. */
  readonly readLog: (path: string) => string | null
  /** Kernel verdict per failing test file (kernel-tests-op.mts), or no verdict when no pool node answered. */
  readonly kernelTests: (tests: readonly string[]) => KernelTestAnswer
}

/** Whether a kernel branch's failed merge is a re-enqueueable non-kernel cross-host flake (see module doc). */
export function kernelBranchFlakeRetry(
  merge: FlakeMergeView | null | undefined,
  io: KernelFlakeRetryIo,
): KernelFlakeRetry {
  const stop = (reason: string): KernelFlakeRetry => ({ kind: 'stop', reason })
  if (merge?.status !== MERGE_STATUS.GATE_FAILED)
    return stop(`merge status ${merge?.status ?? 'unknown'} is not ${MERGE_STATUS.GATE_FAILED}`)
  if (!merge.logPath) return stop('no gate log path')
  const log = io.readLog(merge.logPath)
  if (log === null) return stop(`gate log unreadable: ${merge.logPath}`)
  const evidence = crossHostClearedFailures(log)
  if (evidence.kind === 'not-cleared') return stop(evidence.reason)
  const answer = io.kernelTests(evidence.tests)
  if (answer.kind === 'no_verdict')
    return stop(`no kernel verdict on the failed tests (infrastructure): ${answer.reason}`)
  const verdicts = answer.value
  const kernel = evidence.tests.flatMap(t => {
    const v = verdicts.get(t) ?? { kind: 'kernel' as const, why: 'unclassified' }
    return v.kind === 'kernel' ? [`${t} (${v.why})`] : []
  })
  if (kernel.length > 0) return stop(`kernel test failed: ${kernel.join(', ')}`)
  return { kind: 'retry', tests: evidence.tests }
}

interface FlakeRow {
  readonly stream: string
}
interface FlakeStepDeps<R> {
  /** This head already spent its one flake retry: a repeat stops instead. */
  readonly again: boolean
  readonly reenqueue: (row: FlakeRow) => Promise<R>
  readonly say: (line: string) => void
}

/**
 * Auto-repair step for an eligible kernel-branch flake: the first re-enqueues the unchanged head
 * (AUTO_REPAIR_KERNEL_FLAKE_RETRY) and resolves its merge result; a repeat resolves `null` (AUTO_REPAIR_STOP).
 */
export async function retryKernelBranchFlake<R>(
  row: FlakeRow,
  decision: Extract<KernelFlakeRetry, { kind: 'retry' }>,
  { again, reenqueue, say }: FlakeStepDeps<R>,
): Promise<R | null> {
  const tag = `job=${row.stream}`
  if (again) {
    say(
      `[kovo-dispatch] AUTO_REPAIR_STOP ${tag} reason=${KERNEL_FLAKE_RETRY} ` +
        `(second flake on the same head; one retry per head)`,
    )
    return null
  }
  say(`[kovo-dispatch] AUTO_REPAIR_KERNEL_FLAKE_RETRY ${tag} tests=${decision.tests.join(',')}`)
  return reenqueue(row)
}

const isVerdictRow = (row: unknown): row is [string, KernelTestVerdict] => {
  if (!Array.isArray(row) || typeof row[0] !== 'string') return false
  const v = (row[1] ?? {}) as { readonly kind?: unknown; readonly why?: unknown }
  return v.kind === 'non-kernel' || (v.kind === 'kernel' && typeof v.why === 'string')
}
const verdictRows = (v: unknown): ReadonlyMap<string, KernelTestVerdict> | null =>
  Array.isArray(v) && v.every(isVerdictRow) ? new Map(v) : null

/** Production IO over the branch checkout at `root`: the gate log off disk, the kernel verdicts of `root`'s graph. */
export function kernelFlakeRetryIo(root: string, ports?: PoolOpPorts): KernelFlakeRetryIo {
  return {
    readLog: path => {
      if (!existsSync(path)) return null
      try {
        return readFileSync(path, 'utf8')
      } catch (err) {
        process.stderr.write(
          `kernel-branch-flake-retry: gate log ${path} unreadable: ${(err as Error).message}\n`,
        )
        return null
      }
    },
    kernelTests: tests =>
      runPoolOp(
        {
          label: 'kernel-tests',
          script: 'scripts/lib/kernel-tests-op.mts',
          input: tests,
          repo: root,
          tree: 'worktree',
          refs: [],
          waitForCapacity: true,
          here: () =>
            new Map(
              (
                require('./kernel-tests-op.mts') as typeof import('./kernel-tests-op.mts')
              ).kernelTestRows(root, tests),
            ),
          decode: verdictRows,
        },
        ports,
      ),
  }
}
