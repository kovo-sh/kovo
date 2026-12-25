/**
 * Builtin dispatch outcomes for the bench trajectory digest (`scripts/bench-trajectory-digest.mts`), typed by the
 * host's own `DispatchOutcome` (`src/server/engine/coding-swarm/builtin-sandbox-relay.ts`):
 *
 *   - `calls`: each transcript `bash` call routed by the host's own `parseCodingSwarmCommand` (transcript mode):
 *     `host_builtin` (one plain builtin call served host-side), `sandbox_shell` (a shell command, including a compound
 *     `relay` command whose builtins the sandbox shell reached through the relay) or `usage_refused` (the parser's
 *     `exit=2` usage error); the call alone never shows a relay hop, so `relay_builtin` stays `0` there. A `relay`
 *     call's proves (and a `shell` call's: a loop / script body naming `kovo-run --prove` the parser shows no step for)
 *     are still counted (`relayed`): its proves are proves, but its exit is the shell's (no pipefail) and its body may
 *     be filtered, so it never reads as a verdict. The count is the larger of the visible prove steps and the prove
 *     documents the host rendered into the body (one per prove the relay served, so a loop counts per iteration);
 *   - `relay`: the builtin frames the sandbox relay served from inside the container shell, recorded AT EXECUTION TIME
 *     as `workspace.relay.dispatch.<outcome>` run counters (the latest cumulative `engineCounters` snapshot);
 *     `null` when the run left no counter snapshot (unknown, never `0`).
 *
 * Also owns the host tool-result framing (`exit=<code>` first line) the call classification reads.
 */
import {
  hasProveStep,
  isProveArgv,
  parseCodingSwarmCommand,
  type ParsedCodingSwarmCommand,
} from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  DISPATCH_OUTCOMES,
  type DispatchOutcome,
  RELAY_DISPATCH_COUNTER_PREFIX,
} from '../../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { parseProveHeader } from '../../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import type { SessionToolResult } from '../../src/server/session-query/types.ts'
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

/** One tool call's persisted result: its `exit=<code>` header and the body after it (`null` when none persisted). */
export function toolResultOf(result: SessionToolResult): ToolResult | null {
  if (result.kind === 'pending') return null
  const m = EXIT_LINE_RE.exec(result.text)
  return {
    exit: m ? Number(m[1]) : null,
    isError: result.isError,
    body: m ? result.text.slice(m[0].length) : result.text,
  }
}

export interface BashCallDispatch {
  readonly parsed: ParsedCodingSwarmCommand
  /** The `kovo-run` call class (`null` unless the call is one plain, directly dispatched `kovo-run`). */
  readonly kovoRun: KovoRunCallClass | null
  /** The relayed `kovo-run` runs of a `relay` / prove-naming `shell` call (`null` for every other call). */
  readonly relayed: RelayedKovoRuns | null
  readonly outcome: DispatchOutcome
}

/** A relayed call's `kovo-run` runs by class: visible steps, raised to the prove documents its body shows. */
export interface RelayedKovoRuns {
  readonly kovoRun: number
  readonly prove: number
  /** Rendered prove documents opening `"confirmed": true` (a kernel confirmation); never read from an exit code. */
  readonly proveConfirmed: number
  /** `--dry-run` + CLI usage refusals among `prove` (never a host settlement). */
  readonly proveNonSettling: number
}

/**
 * v1 prove documents the host rendered into a body (`renderProveRun`, pretty or `jq -c`): every verdict, rejection and CLI
 * usage refusal opens with `confirmed`, every `--dry-run` with `dryRun`, at column 0 (nested objects are indented).
 */
const PROVE_DOCUMENT_RE = /^\{\s*"(confirmed|dryRun)"\s*:\s*(true|false)\b/gm
/** A CLI usage refusal's member (`proveUsageError`); an escaped key inside a string value never matches. */
const USAGE_ERROR_MEMBER_RE = /(?<!\\)"usageError"\s*:/

/** The pretty `--json` v2 document's header member line (`  "header": "<header>",`). */
const V2_HEADER_MEMBER = '"header": '

/**
 * W1-format verdict headers in a body (`parseProveHeader`, the one header grammar): a plain-text verdict's header line
 * or the header member of a pretty `--json` v2 document. Every header is one settled verdict.
 */
function proveHeadersOf(body: string): { prove: number; proveConfirmed: number } {
  let prove = 0
  let proveConfirmed = 0
  for (const line of body.split('\n')) {
    const member = line.trimStart()
    const text = member.startsWith(V2_HEADER_MEMBER) ? jsonStringOf(member) : line
    const header = text === null ? null : parseProveHeader(text)
    if (header === null) continue
    prove += 1
    if (header.kind === 'confirmed') proveConfirmed += 1
  }
  return { prove, proveConfirmed }
}

/** The JSON string value of a `"header": "<value>"[,]` member line, else `null`. */
function jsonStringOf(member: string): string | null {
  const raw = member.slice(V2_HEADER_MEMBER.length).replace(/,$/, '')
  try {
    const v: unknown = JSON.parse(raw)
    return typeof v === 'string' ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

function proveDocumentsOf(body: string): Omit<RelayedKovoRuns, 'kovoRun'> {
  const starts = [...body.matchAll(PROVE_DOCUMENT_RE)]
  const headers = proveHeadersOf(body)
  const proveConfirmed = starts.filter(m => m[1] === 'confirmed' && m[2] === 'true').length
  let proveNonSettling = 0
  for (const [i, m] of starts.entries()) {
    const doc = body.slice(m.index, starts[i + 1]?.index ?? body.length)
    if (m[1] === 'dryRun' || USAGE_ERROR_MEMBER_RE.test(doc)) proveNonSettling += 1
  }
  return {
    prove: starts.length + headers.prove,
    proveConfirmed: proveConfirmed + headers.proveConfirmed,
    proveNonSettling,
  }
}

/** The words of a shell line naming a `kovo-run --prove` site outside heredoc bodies, else `null`. */
function proveSiteWords(
  parsed: Extract<ParsedCodingSwarmCommand, { readonly kind: 'shell' | 'relay' }>,
): readonly string[] | null {
  // A quoted script (`bash -c "kovo-run ..."`) is one word of the line: split it (and `$(`, `{`) further.
  const words = (parsed.lineArgv ?? [parsed.command])
    .flatMap(w => w.split(/[\s;&|(){}`]+/))
    .map(w => w.replace(/^["']|["']$/g, ''))
  return words.includes('kovo-run') && isProveArgv(words) ? words : null
}

/**
 * Visible relay steps: `hasProveStep` gates the prove count; each step is classified by its argv alone (the relay's
 * exit is the shell's). A `shell` call shows no step, so one naming `kovo-run --prove` (a loop / script body) is one
 * prove at least, non-settling when it is a `--dry-run`.
 */
function visibleKovoRunsOf(parsed: ParsedCodingSwarmCommand): RelayedKovoRuns | null {
  if (parsed.kind === 'shell') {
    const words = proveSiteWords(parsed)
    if (words === null) return null
    const proveNonSettling = words.includes('--dry-run') ? 1 : 0
    return { kovoRun: 1, prove: 1, proveConfirmed: 0, proveNonSettling }
  }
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
    proveConfirmed: 0,
    proveNonSettling: settles.filter(s => !s).length,
  }
}

/**
 * A relayed call's `kovo-run` runs: the prove documents the host rendered into the body once they cover the visible
 * steps (a loop body is one visible step but one document per iteration, and a document shows a usage refusal the argv
 * alone cannot); a filtered body shows fewer documents than steps, so the steps stand. Only a call naming a
 * `kovo-run --prove` site reads documents, so a `cat` of an earlier result never counts as a prove.
 */
function relayedKovoRunsOf(
  parsed: ParsedCodingSwarmCommand,
  result: ToolResult | null,
): RelayedKovoRuns | null {
  const visible = visibleKovoRunsOf(parsed)
  if (visible === null || result === null || parsed.kind === 'builtin' || parsed.kind === 'error')
    return visible
  if (proveSiteWords(parsed) === null) return visible
  const docs = proveDocumentsOf(result.body)
  if (docs.prove === 0 || docs.prove < visible.prove) return visible
  return { kovoRun: visible.kovoRun + docs.prove - visible.prove, ...docs }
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
  return {
    parsed,
    kovoRun,
    relayed: relayedKovoRunsOf(parsed, result),
    outcome: outcomeOf(parsed),
  }
}

/** Add a relayed call's `kovo-run` runs to the digest's trajectory counts. */
export function tallyRelayedKovoRuns(
  c: { kovoRunCalls: number; proveCalls: number; proveConfirmed: number; proveNonSettling: number },
  relayed: RelayedKovoRuns,
): void {
  c.kovoRunCalls += relayed.kovoRun
  c.proveCalls += relayed.prove
  c.proveConfirmed += relayed.proveConfirmed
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
