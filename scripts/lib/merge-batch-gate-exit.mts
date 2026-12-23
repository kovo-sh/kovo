/**
 * Gate exits and preflight R3-05 outcomes of scripts/merge-batch.mjs, read through the merge-infra verdict
 * primitive (scripts/lib/merge-infra-verdict.mts) so a fault never becomes a branch verdict:
 *   - `runLogged`: a gate child's shell-convention status (a kill is 128 + n, a spawn failure 127), never `?? 1`;
 *   - `gateOutcome`: exit 75 (worker-gate INFRA_FAULT / remote-gate no verdict), a kill or a spawn failure is
 *     `unavailable` (GATE_UNAVAILABLE, retried), only a gate that ran and exited is pass / fail;
 *   - `preflightReviewStatus`: a preflight kernel review `violation` is a verdict the checker returned (its
 *     timeout / spawn error / missing JSON already arrive as `infra_fault`, the only transient path), so it is
 *     terminal (BLOCKED_KERNEL_REVIEW) whether or not the branch's own diff touches the kernel lane: a corpus
 *     case cited by an accepted post-review closure refuses a test-only branch deterministically, and re-queuing
 *     it as GATE_UNAVAILABLE re-runs the same refusal forever.
 */
import { spawn } from 'node:child_process'
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  closeExit,
  exitStatus,
  foldInfraVerdict,
  gateVerdict,
  WORKER_GATE_EXITS,
  type ChildExit,
} from './merge-infra-verdict.mts'

export type GateOutcome =
  | { readonly ok: boolean; readonly host: string; readonly rc: number }
  | {
      readonly ok: false
      readonly unavailable: true
      readonly host: string
      readonly rc: number
      readonly fault: string
    }

/** Run a gate child with stdout + stderr appended to `logPath`; resolves its shell-convention status. */
export function runLogged(
  cmd: string,
  args: readonly string[],
  o: { readonly cwd: string; readonly env: NodeJS.ProcessEnv; readonly logPath: string },
): Promise<number> {
  return new Promise(resolveP => {
    const fd = openSync(o.logPath, 'a')
    const env = ensureKovoTmpEnv({ ...process.env, ...o.env })
    const child = spawn(cmd, args, { cwd: o.cwd, env, stdio: ['ignore', fd, fd] })
    let settled = false
    const settle = (exit: ChildExit) => {
      if (settled) return
      settled = true
      closeSync(fd)
      resolveP(exitStatus(exit))
    }
    child.on('error', err => settle({ kind: 'spawn_error', message: err.message }))
    child.on('close', (code, signal) => settle(closeExit(code, signal, '')))
  })
}

/** Bytes read back from a gate log's end for a no-verdict detail: its last few short CLI lines, never the log. */
const LOG_TAIL_BYTES = 4096

/**
 * The last `lines` non-empty lines appended to `logPath` after byte `from`, joined with ' | ' ('' when none): a
 * no-verdict remote gate's own stderr reason (pool-scheduler remote-gate) for the MERGE_INFRA_FAULT detail.
 */
export function logTailSince(logPath: string, from: number, lines = 3): string {
  let fd: number | null = null
  try {
    fd = openSync(logPath, 'r')
    const size = fstatSync(fd).size
    const start = Math.max(from, size - LOG_TAIL_BYTES)
    const buf = Buffer.alloc(Math.max(0, size - start))
    readSync(fd, buf, 0, buf.length, start)
    const all = buf.toString('utf8').split('\n')
    return all
      .map(l => l.trim())
      .filter(Boolean)
      .slice(-lines)
      .join(' | ')
  } catch (err) {
    return `(gate log unreadable: ${(err as NodeJS.ErrnoException).code ?? String(err)})`
  } finally {
    if (fd !== null) closeSync(fd)
  }
}

/** A gate's status on `host` -> pass / fail, or `unavailable` with the fault when the gate named no verdict. */
export function gateOutcome(rc: number, host: string): GateOutcome {
  return foldInfraVerdict(gateVerdict(rc, `${host} gate`, WORKER_GATE_EXITS), {
    conclusive: code => ({ ok: code === 0, host, rc }),
    inconclusive: (_fault, detail) => ({ ok: false, unavailable: true, host, rc, fault: detail }),
  })
}

/** Fallback block reason when the checker refused without a note. */
const PREFLIGHT_REVIEW_DEFAULT_NOTE = 'independent kernel review lane (R3-05) required'

/** Queue status + note of a branch whose preflight refusal reproduces solo on the batch base (merge-batch-preflight-review.mts). */
export function preflightReviewStatus(req: { readonly note: string }): {
  readonly status: 'BLOCKED_KERNEL_REVIEW'
  readonly note: string
} {
  return { status: 'BLOCKED_KERNEL_REVIEW', note: req.note || PREFLIGHT_REVIEW_DEFAULT_NOTE }
}
