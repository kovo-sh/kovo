/**
 * merge-gate-log-placement: the `GATE_PLACEMENT node=… host=… reason=… scores=…` header at the top of every
 * merge-batch gate log (local, remote, sibling retry, sharded), so a gate log alone says where the gate ran and why.
 *
 * `scores` are the pool-scheduler `pick --json` decision's per-node coordinator-reserve scores, parsed once by
 * lib/merge-gate-placement.mjs `parsePickDecision` (lib/pool-coordinator-reserve.mts `scoreGatePlacement`:
 * `node:free/reserve` cores). Only nodes that were admitted alone appear, so a local gate with
 * `reason=no_remote_eligible` and a local-only `scores=` list means no remote passed admission (predicted in-flight
 * cost or headroom floor), not that `local` outscored a remote.
 *
 * Zero dependencies beyond node:fs.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'

export interface GateLogScore {
  readonly node: string
  readonly free: number
  readonly reserve: number
}

export interface GateLogPlacement {
  /** Pool node name (`local` for the coordinator worktree gate). */
  readonly node: string
  /** SSH host the gate ran on (`local` for the worktree gate). */
  readonly host: string
  readonly reason: string
  readonly scores: readonly GateLogScore[]
}

const TOKEN_RE = /^[\w.:@/+-]{1,120}$/
const token = (v: unknown, fallback: string): string =>
  typeof v === 'string' && TOKEN_RE.test(v) ? v : fallback

export function formatGateLogPlacement(p: GateLogPlacement): string {
  const scores = p.scores.length
    ? p.scores.map(s => `${s.node}:${s.free}/${s.reserve}`).join(',')
    : 'none'
  const node = token(p.node, 'unknown')
  return `GATE_PLACEMENT node=${node} host=${token(p.host, node)} reason=${token(p.reason, 'unknown')} scores=${scores}`
}

/**
 * Put the placement line at the top of `logPath`: a fresh log gets it first; a log a gate already wrote to (sharded
 * gate, sibling retry) gets it prepended above the existing output.
 */
export function writeGateLogPlacement(logPath: string, p: GateLogPlacement): void {
  const line = `${formatGateLogPlacement(p)}\n`
  const prior = existsSync(logPath) ? readFileSync(logPath, 'utf8') : ''
  writeFileSync(logPath, line + prior)
}

export interface LocalGateReasonInput {
  /** `--remote-gate off` / a custom gate command: never placed remotely. */
  readonly remoteGateOff: boolean
  /** The scheduler itself leased `local` for this gate. */
  readonly held: boolean
  /** A remote gate ran and was unreachable (exit 75) with no sibling left. */
  readonly retried: boolean
  readonly pickReason: string | undefined
}

/** Why a merge-batch gate fell to the local worktree (the `reason=` of its GATE_PLACEMENT header). */
export function localGateReason(i: LocalGateReasonInput): string {
  if (i.remoteGateOff) return 'remote_gate_off'
  if (i.held) return i.pickReason || 'scheduler_picked_local'
  if (i.retried) return 'remote_unreachable'
  return `no_remote_placeable:${i.pickReason || 'wait'}`
}
