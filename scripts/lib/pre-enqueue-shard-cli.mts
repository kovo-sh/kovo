/**
 * The shard side of a pre-queue check (`runPreEnqueueShardCli`, routed from the `pre-enqueue-check.mts tree` CLI entry):
 *   - `stream` (`--test-only --files <head> --files-stream <token>`): one `run-fast-tests.sh --files-stream --json` runs
 *     the head and pulls every batch per file (`pre-enqueue-shard-stream.mts`); its receipt's `ran` is head + every batch.
 *   - `overlap` (shard 1: `--files` without `--test-only`): a `--checks-only` child (tsc + static ratchets) runs beside
 *     a `--test-only` child (its suites, streamed with `--files-stream`) instead of before it. Its CHECKS_PASSED line
 *     is relayed as soon as it prints; a checks failure cancels the suites; a suite failure still waits for the
 *     checks, so every diagnostic of both halves reaches the receipt.
 */
import { spawn } from 'node:child_process'
import { pipedChildExit } from './exit-settled-spawn.mts'
import { BATCH_RECEIPTS_FLAG } from './fast-test-batch-receipts.mts'
import { GATE_BATCH_TOKEN_RE, parseShardTestList } from './gate-batch-dispatch.mts'
import { assertNever, type ChildExit, exitStatus } from './merge-infra-verdict.mts'
import type { ShardResult } from './pre-enqueue-shard-run.mts'
import { faultLine, INCONCLUSIVE_TAG, runStreamShard } from './pre-enqueue-shard-stream.mts'
import {
  type CpuLimitOf,
  JUDGE_CPU_FLAG,
  noCpuLimit,
  runnerCpuLimit,
} from './pre-enqueue-test-cpu.mts'
import { RESULT_MARKER, remoteTreeVerdict } from './pre-enqueue-tree-result.mts'

const SHA_RE = /^[0-9a-f]{40}$/
type TreeIo = { cwd: string; env: NodeJS.ProcessEnv; out: (line: string) => void }

type PreEnqueueShardCliMode =
  | {
      readonly kind: 'stream'
      readonly main: string
      readonly tip: string
      readonly head: string[]
      readonly token: string
      readonly batchReceipts: boolean
      readonly cpuLimitOf: CpuLimitOf
    }
  | { readonly kind: 'overlap'; readonly argv: readonly string[] }
  | { readonly kind: 'usage' }

/** Null: the plain tree CLI handles `argv` (unscoped, pinned, `--checks-only`, a static `--test-only` list). */
export function preEnqueueShardCliMode(argv: readonly string[]): PreEnqueueShardCliMode | null {
  const has = (f: string) => argv.includes(f)
  const flag = (f: string) => (has(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  if (argv[0] !== 'tree' || !has('--files') || has('--pinned') || has('--checks-only')) return null
  if (!has('--test-only')) return { kind: 'overlap', argv }
  if (!has('--files-stream')) return null
  const [main, tip, token] = [flag('--main'), flag('--tip'), flag('--files-stream')]
  const head = parseShardTestList(flag('--files'))
  if (!SHA_RE.test(main) || !SHA_RE.test(tip) || !GATE_BATCH_TOKEN_RE.test(token) || !head)
    return { kind: 'usage' }
  const batchReceipts = has(BATCH_RECEIPTS_FLAG)
  const cpuLimitOf = has(JUDGE_CPU_FLAG) ? runnerCpuLimit : noCpuLimit
  return { kind: 'stream', main, tip, head, token, batchReceipts, cpuLimitOf }
}

export function runPreEnqueueShardCli(
  mode: PreEnqueueShardCliMode,
  io: TreeIo,
  script: string,
): Promise<number> {
  switch (mode.kind) {
    case 'usage':
      io.out(
        'usage: pre-enqueue-check.mts tree --main <sha> --tip <sha> --files <json> [--test-only] [--files-stream <token>]',
      )
      return Promise.resolve(2)
    case 'stream':
      return runStreamShard(mode, io)
    case 'overlap':
      return runOverlap(mode.argv, io, script)
    default:
      return assertNever(mode)
  }
}

/** One tree run's end (merge-infra-verdict ChildExit) and its verdict lines. */
type TreeLine = { readonly exit: ChildExit; readonly lines: readonly string[] }
const resultOf = (r: TreeLine) =>
  remoteTreeVerdict(exitStatus(r.exit), r.lines.join('\n'), 'this shard')

/** One child tree run: exit code and its verdict lines (the RESULT / INCONCLUSIVE lines are never relayed). */
function treeChild(
  script: string,
  argv: readonly string[],
  io: TreeIo,
): { readonly done: Promise<TreeLine>; kill(): void } {
  const child = spawn(process.execPath, [script, ...argv], {
    cwd: io.cwd,
    env: io.env,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const lines: string[] = []
  let partial = ''
  const take = (line: string) => {
    if (line.startsWith(RESULT_MARKER) || line.startsWith(INCONCLUSIVE_TAG)) lines.push(line)
    else io.out(line)
  }
  child.stdout.setEncoding('utf8')
  child.stdout.on('data', (chunk: string) => {
    const parts = (partial + chunk).split('\n')
    partial = parts.pop() ?? ''
    parts.forEach(take)
  })
  const done = pipedChildExit(child).then((exit): TreeLine => {
    if (partial) take(partial)
    return { exit, lines }
  })
  return {
    done,
    kill: () =>
      void (child.exitCode === null && child.signalCode === null && child.kill('SIGTERM')),
  }
}

const failed = (r: ShardResult) => r.kind === 'conclusive' && !r.value.ok

/**
 * Shard 1: `--checks-only` (tsc + static ratchets) beside `--test-only` (the suites). A conclusive checks failure
 * cancels the suites; otherwise both settle and every failure's diagnostics are kept (checks first).
 */
async function runOverlap(argv: readonly string[], io: TreeIo, script: string): Promise<number> {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const range = ['tree', '--main', flag('--main'), '--tip', flag('--tip')]
  const stream = argv.includes('--files-stream') ? ['--files-stream', flag('--files-stream')] : []
  const started = Date.now()
  const checks = treeChild(script, [...range, '--checks-only'], io)
  const tests = treeChild(
    script,
    [...range, '--files', flag('--files'), '--test-only', JUDGE_CPU_FLAG, ...stream],
    io,
  )
  const stop = () => {
    checks.kill()
    tests.kill()
  }
  process.once('SIGTERM', stop)
  try {
    const c = await checks.done
    const cr = resultOf(c)
    if (failed(cr) || cr.kind === 'inconclusive') tests.kill()
    const t = await tests.done
    return emitOverlap(c, cr, t, resultOf(t), Date.now() - started, io)
  } finally {
    process.removeListener('SIGTERM', stop)
  }
}

function emitOverlap(
  c: TreeLine,
  cr: ShardResult,
  t: TreeLine,
  tr: ShardResult,
  elapsedMs: number,
  io: TreeIo,
): number {
  const raw = (r: TreeLine) => {
    for (const line of r.lines) io.out(line)
    return exitStatus(r.exit)
  }
  if (cr.kind === 'conclusive' && !cr.value.ok) {
    const suites = tr.kind === 'conclusive' && !tr.value.ok ? tr.value : null
    const merged = suites
      ? {
          ...cr.value,
          detail: `${cr.value.detail}\n-- fast-test (overlapped) --\n${suites.detail}`,
          failedFiles: [...new Set([...cr.value.failedFiles, ...suites.failedFiles])],
          ...(suites.slowTests ? { slowTests: suites.slowTests } : {}),
        }
      : cr.value
    io.out(`${RESULT_MARKER}${JSON.stringify({ ...merged, elapsedMs })}`)
    return 1
  }
  if (tr.kind === 'conclusive' && !tr.value.ok) return raw(t)
  if (cr.kind === 'inconclusive') return c.lines.length ? raw(c) : faultLine(cr, io)
  if (tr.kind === 'inconclusive') return t.lines.length ? raw(t) : faultLine(tr, io)
  if (cr.value.ok && tr.value.ok) {
    // The checks half's plan / tsc / static beside the suites half's tests (pre-enqueue-phase-ms.mts).
    const checks = cr.value.phasesMs
    const suites = tr.value.phasesMs
    const phasesMs = checks && suites ? { phasesMs: { ...checks, tests: suites.tests } } : {}
    const receipt = { ...tr.value, tsc: cr.value.tsc, elapsedMs, ...phasesMs }
    io.out(`${RESULT_MARKER}${JSON.stringify(receipt)}`)
    return 0
  }
  return faultLine(
    { fault: 'no_verdict', detail: 'overlapped shard 1: a half settled without a verdict' },
    io,
  )
}
