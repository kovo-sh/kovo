/**
 * Builtin dispatch outcomes for the bench trajectory digest (`scripts/bench-trajectory-digest.mts`), typed by the
 * host's own `DispatchOutcome` (`src/server/engine/coding-swarm/builtin-sandbox-relay.ts`):
 *
 *   - `calls`: each transcript `bash` call routed by the host's own `parseCodingSwarmCommand` (transcript mode):
 *     `host_builtin` (one plain builtin call served host-side), `sandbox_shell` (a shell command, including a compound
 *     `relay` command whose builtins the sandbox shell reached through the relay) or `usage_refused` (the parser's
 *     `exit=2` usage error); the call alone never shows a relay hop, so `relay_builtin` stays `0` there. A `relay`
 *     call's visible `kovo-run` steps are still counted (`relayed`): its proves are proves, but its exit is the shell's
 *     (no pipefail) and its body may be filtered, so it never reads as a verdict;
 *   - `relay`: the builtin frames the sandbox relay served from inside the container shell, recorded AT EXECUTION TIME
 *     as `workspace.relay.dispatch.<outcome>` run counters (the latest cumulative `engineCounters` snapshot);
 *     `null` when the run left no counter snapshot (unknown, never `0`).
 *
 * Also owns the host tool-result framing (`exit=<code>` first line) the call classification reads.
 */
import {
  hasProveStep,
  parseCodingSwarmCommand,
  type ParsedCodingSwarmCommand,
} from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  DISPATCH_OUTCOMES,
  type DispatchOutcome,
  RELAY_DISPATCH_COUNTER_PREFIX,
} from '../../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { classifyKovoRunCall, type KovoRunCallClass } from './bench-trajectory-classify.mts'

export type { DispatchOutcome }

/** Run events carrying the run's CUMULATIVE `engineCounters` (the latest one wins). */
export const COUNTER_SNAPSHOT_EVENT_KINDS = [
  'v9.option7.completed',
  COUNTERS_CHECKPOINT_EVENT,
] as const

/** Host tool-result framing: first line `exit=<code>`. */
const EXIT_LINE_RE = /^exit=(-?\d+)(?:\n|$)/

export interface ToolResult {
  readonly exit: number | null
  readonly isError: boolean
  readonly body: string
}

/** One transcript `toolResult` message: its `exit=<code>` header and the body after it. */
export function toolResultOf(msg: Readonly<Record<string, unknown>>): ToolResult {
  const content = Array.isArray(msg.content) ? (msg.content as Record<string, unknown>[]) : []
  const text = content
    .filter(c => c?.type === 'text' && typeof c.text === 'string')
    .map(c => String(c.text))
    .join('\n')
  const m = EXIT_LINE_RE.exec(text)
  return {
    exit: m ? Number(m[1]) : null,
    isError: msg.isError === true,
    body: m ? text.slice(m[0].length) : text,
  }
}

export interface BashCallDispatch {
  readonly parsed: ParsedCodingSwarmCommand
  /** The `kovo-run` call class (`null` unless the call is one plain, directly dispatched `kovo-run`). */
  readonly kovoRun: KovoRunCallClass | null
  /** The visible `kovo-run` steps of a `relay` call (`null` for every other parse). */
  readonly relayed: RelayedKovoRuns | null
  readonly outcome: DispatchOutcome
}

/** A `relay` call's visible `kovo-run` steps by class (a loop body counts once: the steps the command text shows). */
export interface RelayedKovoRuns {
  readonly kovoRun: number
  readonly prove: number
  /** `--dry-run` + CLI usage refusals among `prove` (never a host settlement). */
  readonly proveNonSettling: number
}

/** `hasProveStep` gates the prove count; each step is classified by its argv alone (the relay's exit is the shell's). */
function relayedKovoRunsOf(parsed: ParsedCodingSwarmCommand): RelayedKovoRuns | null {
  if (parsed.kind !== 'relay') return null
  const classes = parsed.steps
    .filter(s => s.builtin === 'kovo-run')
    .map(s => classifyKovoRunCall(s.argv, null, null))
  const settles = hasProveStep(parsed)
    ? classes.flatMap(k => (k.kind === 'prove' ? [k.settles] : []))
    : []
  return {
    kovoRun: classes.length,
    prove: settles.length,
    proveNonSettling: settles.filter(s => !s).length,
  }
}

const outcomeOf = (parsed: ParsedCodingSwarmCommand): DispatchOutcome => {
  switch (parsed.kind) {
    case 'builtin':
      return 'host_builtin'
    case 'relay':
    case 'shell':
      return 'sandbox_shell'
    case 'error':
      return 'usage_refused'
    default: {
      const unhandled: never = parsed
      throw new Error(`unhandled coding swarm parse variant: ${JSON.stringify(unhandled)}`)
    }
  }
}

/** Route one transcript `bash` call exactly as the host parsed it, plus its `kovo-run` verdict class. */
export function classifyBashCall(
  command: string,
  stdinArg: unknown,
  result: ToolResult | null,
): BashCallDispatch {
  const stdin = typeof stdinArg === 'string' ? stdinArg : undefined
  const parsed = parseCodingSwarmCommand(command, stdin, 'transcript')
  const kovoRun =
    parsed.kind === 'builtin' && parsed.builtin === 'kovo-run'
      ? classifyKovoRunCall(parsed.argv, null, result)
      : null
  return { parsed, kovoRun, relayed: relayedKovoRunsOf(parsed), outcome: outcomeOf(parsed) }
}

/** Add a `relay` call's visible `kovo-run` steps to the digest's trajectory counts. */
export function tallyRelayedKovoRuns(
  c: { kovoRunCalls: number; proveCalls: number; proveNonSettling: number },
  relayed: RelayedKovoRuns,
): void {
  c.kovoRunCalls += relayed.kovoRun
  c.proveCalls += relayed.prove
  c.proveNonSettling += relayed.proveNonSettling
}

export type DispatchTally = Readonly<Record<DispatchOutcome, number>>

export interface DispatchSummary {
  /** Transcript `bash` calls by the host parser's route; `null` = no readable transcript. */
  readonly calls: DispatchTally | null
  /** Relay frames recorded at execution time (`workspace.relay.dispatch.*`); `null` = no counter snapshot. */
  readonly relay: DispatchTally | null
}

const emptyTally = (): Record<DispatchOutcome, number> => ({
  host_builtin: 0,
  sandbox_shell: 0,
  relay_builtin: 0,
  usage_refused: 0,
})

export function createDispatchCollector(): {
  observe(outcome: DispatchOutcome): void
  tally(): DispatchTally
} {
  const t = emptyTally()
  return {
    observe: outcome => void (t[outcome] += 1),
    tally: () => ({ ...t }),
  }
}

/** Relay outcomes from one cumulative `engineCounters` snapshot (`null` = the run left none). */
export function relayDispatchOf(engineCounters: unknown): DispatchTally | null {
  if (!engineCounters || typeof engineCounters !== 'object' || Array.isArray(engineCounters))
    return null
  const counters = engineCounters as Record<string, unknown>
  const t = emptyTally()
  for (const outcome of DISPATCH_OUTCOMES) {
    const v = counters[`${RELAY_DISPATCH_COUNTER_PREFIX}${outcome}`]
    if (typeof v === 'number' && Number.isFinite(v)) t[outcome] = v
  }
  return t
}

const tallyText = (t: DispatchTally): string => DISPATCH_OUTCOMES.map(o => `${o}:${t[o]}`).join(' ')

const tallyOrUnknown = (t: DispatchTally | null): string => (t ? tallyText(t) : '-')

/** One Markdown bullet for a run section (`-` for an unknown half). */
export const renderDispatchLine = (d: DispatchSummary): string =>
  `- dispatch calls ${tallyOrUnknown(d.calls)}; relay ${tallyOrUnknown(d.relay)}`
