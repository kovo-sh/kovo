/**
 * The preflight gate of the `--preflight-review` / `--target-branch` chains (kovo-dispatch-preflight-review.mjs):
 * the `worker-gate.sh --preflight` spawn spec, one local run of it, and the ONE mapping from a gate / repair-session
 * child's exit to `{ ok, tail, output, infra }`. A run that named no verdict is `infra`, never a FAIL on the branch.
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { withUnwiredDeferEnv } from './dispatch-preflight.mts'
import { PREFLIGHT_GATE_CMD, PREFLIGHT_TAIL_LINES } from './kovo-dispatch-preflight-repair.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  childVerdict,
  closeExit,
  foldInfraVerdict,
  gateVerdict,
  inconclusive,
  WORKER_GATE_EXITS,
  type ChildExit,
} from './merge-infra-verdict.mts'

/** Custom / hermetic preflight gate command (`bash -c`, in the worktree), like merge-batch's KOVO_MERGE_BATCH_GATE_CMD. */
export const PREFLIGHT_GATE_CMD_ENV = 'KOVO_PREFLIGHT_GATE_CMD'
/** Backstop wall-clock for the preflight gate (worker-gate targets <= 15s warm; tsc cold can be slower). */
export const PREFLIGHT_GATE_TIMEOUT_SEC = 900

type Env = Record<string, string | undefined>

/** What `runVerdict` reads of a finished child: a `spawnSync` result, or `spawnAllSync`'s (its `error` is a string). */
export interface GateChildResult {
  readonly status?: number | null
  readonly signal?: string | null
  readonly stdout?: unknown
  readonly stderr?: unknown
  readonly error?: string | NodeJS.ErrnoException | null
}

/** `infra` (the detail) is set exactly when the run named no verdict. */
export interface GateRunResult {
  readonly ok: boolean
  readonly tail: string
  readonly output: string
  readonly infra: string | null
}

interface GateSpecInput {
  readonly worktree: string
  readonly base: string
  readonly env: Env
  readonly deferUnwired: boolean
}

interface GateSpec {
  readonly cmd: string
  readonly args: string[]
  readonly opts: {
    readonly env: Env
    readonly encoding: 'utf8'
    readonly maxBuffer: number
    readonly cwd: string
    readonly timeout: number
  }
}

const output = (r: GateChildResult): string => `${r?.stdout ?? ''}\n${r?.stderr ?? ''}`.trim()
const tail = (r: GateChildResult): string =>
  output(r).split('\n').slice(-PREFLIGHT_TAIL_LINES).join('\n')

/**
 * `{ cmd, args, opts }` of the preflight gate (shared by `runPreflightGate` and the concurrent gate + review round).
 * `deferUnwired` (a non-main `--target-branch`, `deferUnwiredForTarget`) sets `KOVO_GATE_DEFER_UNWIRED=1`; otherwise
 * the var is stripped so an ambient value can never defer check-unwired on a main-targeted preflight.
 */
export function preflightGateSpec({ worktree, base, env, deferUnwired }: GateSpecInput): GateSpec {
  const custom = env[PREFLIGHT_GATE_CMD_ENV]
  const [cmd, ...args] = custom ? ['bash', '-c', custom] : PREFLIGHT_GATE_CMD
  const opts = {
    env: withUnwiredDeferEnv({ ...ensureKovoTmpEnv(env), KOVO_GATE_BASE_REF: base }, deferUnwired),
    encoding: 'utf8' as const,
    maxBuffer: 64 << 20,
    cwd: worktree,
    timeout: PREFLIGHT_GATE_TIMEOUT_SEC * 1000,
  }
  return { cmd: cmd!, args, opts }
}

/** A gate no host may run (`local` disabled, no remote placed): no verdict, never a FAIL on the branch. */
export function unplacedGate(reason: string): GateRunResult {
  const line = `preflight gate unplaced: ${reason}`
  return foldInfraVerdict<boolean, GateRunResult>(inconclusive('setup', line), {
    conclusive: ok => ({ ok, tail: line, output: line, infra: null }),
    inconclusive: (_fault, detail) => ({ ok: false, tail: detail, output: detail, infra: detail }),
  })
}

/**
 * A spawnSync-shaped gate / session run -> `{ ok, tail, output, infra }` (`output`: full stdout + stderr). Only a run
 * that exited names a verdict; exit 75 (worker-gate INFRA_FAULT / remote transport), 124 / 126 / 127 / > 128, a timeout
 * kill or a spawn error is `infra`
 * (the detail): never a FAIL on the branch, so it neither earns a self-repair turn nor a rejection.
 */
export function runVerdict(r: GateChildResult, label = 'preflight gate'): GateRunResult {
  const error = r.error
    ? typeof r.error === 'string'
      ? r.error
      : (r.error.code ?? r.error.message)
    : ''
  const exit: ChildExit = error
    ? error === 'ETIMEDOUT'
      ? { kind: 'timed_out', detail: error }
      : { kind: 'spawn_error', message: String(error) }
    : closeExit(r.status ?? null, r.signal ?? null, '')
  const v =
    exit.kind === 'exited'
      ? gateVerdict(exit.code, label, WORKER_GATE_EXITS)
      : childVerdict<number>(exit, label, () => null)
  return foldInfraVerdict<number, GateRunResult>(v, {
    conclusive: rc => ({ ok: rc === 0, tail: tail(r), output: output(r), infra: null }),
    inconclusive: (_fault, detail) => ({
      ok: false,
      tail: tail(r),
      output: output(r),
      infra: detail,
    }),
  })
}

/**
 * `bash scripts/worker-gate.sh --preflight` in `worktree` with `KOVO_GATE_BASE_REF=<base>` (so the size /
 * contract / trailer / format checks diff against the stream's real base) -> `{ ok, tail }`. Shared by the
 * preflight-review chain and the pre-`fastMergeOntoTarget` fail-fast (kovo-dispatch-helpers.mjs).
 */
export function runPreflightGate({
  worktree,
  base,
  env = process.env,
  spawnSync = nodeSpawnSync,
  deferUnwired = false,
}: {
  readonly worktree: string
  readonly base: string
  readonly env?: Env
  readonly spawnSync?: (cmd: string, args: string[], opts: GateSpec['opts']) => GateChildResult
  readonly deferUnwired?: boolean
}): GateRunResult {
  const { cmd, args, opts } = preflightGateSpec({ worktree, base, env, deferUnwired })
  return runVerdict(spawnSync(cmd, args, opts))
}
