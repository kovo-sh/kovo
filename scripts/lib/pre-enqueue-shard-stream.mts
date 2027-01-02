/**
 * A pre-enqueue test shard (`tree --test-only --files <head> --files-stream <token>`): ONE suite runner for the whole
 * shard, exactly as a merge-gate shard runs it. `run-fast-tests.sh --files-stream --json` takes the head and pulls the
 * coordinator's batches per file, so a free slot starts the next file at once and no batch waits for the slowest file
 * of the one before.
 *
 * The runner's stderr is relayed line by line while it runs: the WANT / DONE / END markers the coordinator answers,
 * the per-file verdicts, the slot-wait line and `GATE_POOL_TIMING` with the pool's real slots and idle buckets. Its
 * stdout is the one report the receipt is built from (`judgeStreamedSuites`): `ran` lists exactly the files with a
 * result. A failure still finishes every delivered file first, so the receipt names every failing one; a runner that
 * ends without a complete report is inconclusive and the coordinator hands its files back.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createInterface } from 'node:readline'
import { pipedChildExit } from './exit-settled-spawn.mts'
import { defaultGit } from './fork-diff.mts'
import { judgeStreamedSuites, streamRunnerArgs } from './gate-batch-dispatch.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  assertNever,
  type ChildExit,
  childVerdict,
  gateVerdict,
  INFRA_FAULT_EXIT,
} from './merge-infra-verdict.mts'
import { NODE_RUNTIME_MISMATCH_EXIT } from './node-runtime-pin.mts'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { hostDepsFailure } from './pre-enqueue-host-deps.mts'
import { localHeavyDeferral } from './pre-enqueue-static-ratchets.mts'
import { slowTestsField } from './pre-enqueue-slow-tests.mts'
import { type CpuLimitOf, judgeTestCpu, withCpuVerdict } from './pre-enqueue-test-cpu.mts'
import { suiteCasesField } from './tests-only-failures.mts'
import { FAST_TEST_EXITS, preEnqueueOutputTail, suitesFailure } from './pre-enqueue-tree-check.mts'
import { RESULT_MARKER } from './pre-enqueue-tree-result.mts'

interface ShardIo {
  readonly cwd: string
  readonly env: NodeJS.ProcessEnv
  readonly out: (line: string) => void
}
interface StreamedHead {
  readonly main: string
  readonly head: readonly string[]
  readonly token: string
  /** One receipt line per finished list as well (fast-test-batch-receipts.mts). */
  readonly batchReceipts: boolean
  /** How much processor time a changed test file may use (pre-enqueue-test-cpu.mts). */
  readonly cpuLimitOf: CpuLimitOf
}

export const INCONCLUSIVE_TAG = 'PRE_ENQUEUE_INCONCLUSIVE '
/** The runner's machine lines: relayed like the rest, but no part of a failure's diagnostics. */
const PROTOCOL_LINE_RE = /^(?:\[gate-batch\] |GATE_)/

export function faultLine(
  r: { readonly fault: string; readonly detail: string },
  io: Pick<ShardIo, 'out'>,
): number {
  io.out(`${INCONCLUSIVE_TAG}fault=${r.fault} ${r.detail}`)
  return INFRA_FAULT_EXIT
}

/** Run the shard; exit 0 pass / 1 fail with one receipt line, INFRA_FAULT_EXIT with an inconclusive line. */
export async function runStreamShard(mode: StreamedHead, io: ShardIo): Promise<number> {
  const started = performance.now()
  const parked = localHeavyDeferral('pre-enqueue test shard', io.env)
  if (parked) return faultLine({ fault: 'setup', detail: parked }, io)
  const stats = (selected: number, selection: string) => {
    const tests = Math.round(performance.now() - started)
    const phasesMs = { plan: 0, setup: 0, tsc: 0, static: 0, tests }
    return { elapsedMs: tests, selected, deferredBuild: 0, selection, sharded: 0, phasesMs }
  }
  const settle = (result: PreEnqueueResult): number => {
    io.out(`${RESULT_MARKER}${JSON.stringify(result)}`)
    return result.ok ? 0 : 1
  }
  const hostDeps = hostDepsFailure(io.cwd)
  if (hostDeps) return settle({ ok: false, ...hostDeps, ...stats(0, 'host-deps') })

  const { exit, stdout, diagnostics } = await runStreamedRunner(mode, io)
  const label = 'fast-test runner'
  const verdict =
    exit.kind === 'exited'
      ? gateVerdict(exit.code, label, FAST_TEST_EXITS)
      : childVerdict<never>(exit, label, () => null)
  if (verdict.kind === 'inconclusive') return faultLine(verdict, io)
  const status = verdict.value === 'pass' ? 0 : 1
  const failed = (output: string, selected: number, code = status) =>
    settle(suitesFailure({ status: code, output }, stats(selected, 'stream')))
  if (verdict.value === 'node-runtime')
    return failed(`${stdout}\n${diagnostics}`, 0, NODE_RUNTIME_MISMATCH_EXIT)
  const suites = judgeStreamedSuites(mode.head, status, stdout, diagnostics)
  switch (suites.kind) {
    case 'no-verdict':
      return faultLine(
        { fault: 'no_verdict', detail: preEnqueueOutputTail(`batch stream: ${suites.detail}`) },
        io,
      )
    case 'refused':
      return failed(suites.output, mode.head.length)
    case 'ran': {
      const { files, rows } = suites
      const { NODE_TEST_CONTEXT: _parent, ...env } = ensureKovoTmpEnv(io.env)
      const cpu = judgeTestCpu({
        ...{ wt: io.cwd, main: mode.main, rows, limitOf: mode.cpuLimitOf, git: defaultGit, env },
        spawn: (cmd, args, opts) => spawnSync(cmd, args, { ...opts, encoding: 'utf8' }),
      })
      const fields = { ...slowTestsField(suites.slowTests), ...suiteCasesField(suites.suites) }
      const ended = { ...stats(files.length, `stream: ${files.length} file(s)`), ...fields }
      const result: PreEnqueueResult = suites.ok
        ? { ok: true, tsc: 'skipped:shard', ran: files, ...ended }
        : suitesFailure({ status, output: suites.output }, { ...ended, selection: 'stream' })
      return settle(withCpuVerdict(result, rows, cpu))
    }
    default:
      return assertNever(suites)
  }
}

/** The one runner child. It stays in this shard's process group, so a cancelled remote gate takes it down too. */
async function runStreamedRunner(
  { main, head, token, batchReceipts }: StreamedHead,
  io: ShardIo,
): Promise<{ readonly exit: ChildExit; readonly stdout: string; readonly diagnostics: string }> {
  // A parent `node --test` context would make the suites report into it (exit 0) instead of failing.
  const { NODE_TEST_CONTEXT: _parent, ...env } = ensureKovoTmpEnv(io.env)
  const child = spawn('bash', streamRunnerArgs(io.cwd, head, token, batchReceipts), {
    cwd: io.cwd,
    env: { ...env, KOVO_AFFECTED_BASE: main },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  child.stdout.setEncoding('utf8').on('data', (chunk: string) => void (stdout += chunk))
  const diagnostics: string[] = []
  createInterface({ input: child.stderr }).on('line', line => {
    io.out(line)
    if (!PROTOCOL_LINE_RE.test(line)) diagnostics.push(line)
  })
  const exit = await pipedChildExit(child)
  return { exit, stdout, diagnostics: diagnostics.join('\n') }
}
