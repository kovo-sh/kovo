/**
 * Gate exits and preflight R3-05 outcomes of scripts/merge-batch.mjs, read through the merge-infra verdict
 * primitive (scripts/lib/merge-infra-verdict.mts) so a fault never becomes a branch verdict:
 *   - `runLogged`: a gate child's shell-convention status (a kill is 128 + n, a spawn failure 127), never `?? 1`;
 *   - `gateOutcome`: exit 75 (worker-gate INFRA_FAULT / remote-gate no verdict), a kill or a spawn failure is
 *     `unavailable` (GATE_UNAVAILABLE, retried), only a gate that ran and exited is pass / fail;
 *   - `preflightReviewStatus`: a failed preflight kernel review blocks only a branch whose own diff touches the
 *     kernel lane; with no kernel-lane path the checker itself faulted (timeout, spawn error, no JSON), which is
 *     transient (GATE_UNAVAILABLE), exactly like land()'s landing-tip review.
 */
import { spawn } from 'node:child_process'
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { partitionKernelMembers } from './merge-batch-kernel-isolation.mts'
import {
  blameVerdict,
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
  return foldInfraVerdict(
    gateVerdict(rc, `${host} gate`, WORKER_GATE_EXITS),
    {
      conclusive: code => ({ ok: code === 0, host, rc }),
      inconclusive: (_fault, detail) => ({ ok: false, unavailable: true, host, rc, fault: detail }),
    },
  )
}

/** Queue status + note of one branch whose preflight review (`<baseSha>..<tip>`) failed with `note`. */
export function preflightReviewStatus<B extends { readonly sha: string }>(req: {
  readonly repo: string
  readonly baseSha: string
  readonly tip: string
  readonly member: B
  readonly note: string
}): { readonly status: 'BLOCKED_KERNEL_REVIEW' | 'GATE_UNAVAILABLE'; readonly note: string } {
  const iso = partitionKernelMembers({ ...req, members: [req.member] })
  const blame = blameVerdict(iso.kernel, 'no kernel-lane path in this branch')
  if (blame.kind === 'inconclusive')
    return { status: 'GATE_UNAVAILABLE', note: `preflight R3-05 review faulted: ${req.note}` }
  // Single-member preflight: the reviewer's own note is the block reason; an unreadable manifest (failClosed)
  // only means the branch is blamed fail-closed, which BLOCKED_KERNEL_REVIEW already states.
  return { status: 'BLOCKED_KERNEL_REVIEW', note: req.note }
}
