/**
 * The coding swarm's ONE model-facing tool surface (C38 W3): the static provider schema list `CODING_SWARM_TOOLS` and
 * its exhaustive dispatcher `dispatchCodingSwarmToolCall`, plus the host builtin table `dispatchCodingSwarmBuiltin`
 * every `bash` command routes through. `scripts/check-seam-reachability.ts` reads these three declarations statically:
 * every offered tool is dispatched, every dispatched tool is offered, and every host builtin (the `kovo-run --prove`
 * verdict channel included) is documented in the `bash` schema the model sees.
 *
 *   - `kovo-run` and `kovo-board` are ALWAYS served host-side (prove host / confirmation kernel / board), so every
 *     request crosses the host broker and every verdict is settled by `rt.kernel` — never self-asserted;
 *   - one plain builtin call is dispatched directly from the tool call; a compound command that invokes a builtin
 *     (`|`, `;`, `&&`, `||`, redirections, loops) runs in the workspace sandbox's real `bash`, whose `kovo-run` /
 *     `kovo-board` shims reach this SAME builtin table through the per-worker relay (`seam-workspace.ts`);
 *   - any other command goes to the worker's `shell` handler (workspace sandbox, else a read-only fallback).
 *
 * `parseCodingSwarmCommand` extracts heredocs and classifies the call before dispatch. Malformed arguments result in a
 * structured tool error (exit 2).
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_HOST_WAIT_MS,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_TIMEOUT_MS,
} from '../../core/budgets/run-safety-budgets-shell.ts'
import type { RuntimeSandboxExecResult } from '../../core/ports/kovo-scan-runtime.ts'
import {
  renderKovoRunArgs,
  renderKovoRunPremiseArgs,
} from '../../verify/coding-prove/kovo-run-grammar.ts'
import { scriptCallsKovoProve } from '../../verify/coding-prove/kovo-run-unified-route.ts'
import { KOVO_LOGIN_AS_FORM } from '../../verify/coding-prove/sdk-inline-forms.ts'
import type { AttorneyNetwork } from '../../verify/policy-corroboration/case-file.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { SwarmLlmToolCall, SwarmLlmToolDef } from './worker-loop.ts'
import {
  type CodingSwarmHostBuiltin,
  hasProveStep,
  isProveArgv,
  parseCodingSwarmCommand,
  type ParsedCodingSwarmCommand,
  stripHeredocBodies,
} from './builtin-command-parser.ts'
import { KOVO_RUN_INLINE_FLAG } from './kovo-run-inline.ts'
import { renderKovoRunDiscoveryLine } from './kovo-run-render.ts'
import { KOVO_BOARD_USAGE } from './kovo-board-command.ts'
import { kovoRunHostError } from './run-artifacts.ts'
import { sandboxDeadShellOf } from './shell-health.ts'

export type CodingSwarmToolOutput = { readonly text: string; readonly exitCode: number }

/** Structured usage / invalid-args tool error (exit 2): the call never ran. */
export const usageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/**
 * Whether a shell command invokes host builtins: `relayed` = a compound command whose `kovo-run` / `kovo-board`
 * invocations only reach the host through the workspace relay shims (no workspace, no relay).
 */
export type ShellHostBuiltins = 'none' | 'relayed'

/**
 * The shell deadline class of one command: `relayed_kovo_run` = a relayed command whose visible steps include a
 * `kovo-run` (explore or prove): its host rounds (a cold fork checkout, two kernel-settled rounds) run host-side while
 * the sandbox shell waits.
 */
export type ShellTimeoutClass = 'default' | 'relayed_kovo_run'

/**
 * The explicit `timeoutMs` of one sandbox shell call. A `relayed_kovo_run` command gets the registered shell ceiling
 * (`MAX_SHELL_TIMEOUT_MS`) capped by the run's remaining wall time (`deadlineMs`, epoch ms; absent = unbounded) and
 * floored at `MIN_SHELL_TIMEOUT_MS`; the time its relayed rounds run host-side is not billed to it
 * ({@link shellHostWaitMsOf}). Every other command keeps `DEFAULT_SHELL_TIMEOUT_MS`.
 */
export function shellTimeoutMsOf(
  timeout: ShellTimeoutClass,
  deadlineMs: number | undefined,
  nowMs: number,
): number {
  switch (timeout) {
    case 'default':
      return DEFAULT_SHELL_TIMEOUT_MS
    case 'relayed_kovo_run': {
      const remainingMs = deadlineMs === undefined ? MAX_SHELL_TIMEOUT_MS : deadlineMs - nowMs
      return Math.max(MIN_SHELL_TIMEOUT_MS, Math.min(MAX_SHELL_TIMEOUT_MS, Math.floor(remainingMs)))
    }
    default: {
      const unhandled: never = timeout
      throw new Error(`unhandled shell timeout class: ${String(unhandled)}`)
    }
  }
}

/**
 * The most host-served time one sandbox shell call may spend unbilled: for a `relayed_kovo_run`, whatever run time is left
 * past its own `timeoutMs` (a cold fork checkout may outlast any shell ceiling); no other command waits on a round.
 */
export function shellHostWaitMsOf(
  timeout: ShellTimeoutClass,
  timeoutMs: number,
  deadlineMs: number | undefined,
  nowMs: number,
): number {
  switch (timeout) {
    case 'default':
      return 0
    case 'relayed_kovo_run': {
      if (deadlineMs === undefined) return MAX_SHELL_HOST_WAIT_MS
      const leftMs = Math.floor(deadlineMs - nowMs) - timeoutMs
      return Math.max(0, Math.min(MAX_SHELL_HOST_WAIT_MS, leftMs))
    }
    default:
      return assertNever(timeout, 'ShellTimeoutClass')
  }
}

/** The refusal of a `relayed` command on a worker without a workspace sandbox (no relay shims to serve it). */
export const NO_RELAY_USAGE =
  'bash: a compound command invoking kovo-run / kovo-board runs in the workspace sandbox bash through the kovo ' +
  'relay, and this worker has no workspace sandbox: run each kovo-run / kovo-board as its own bash call ' +
  "(one plain invocation, optional <<'EOF' heredoc)"

/**
 * Which model tool call a `kovo-run` invocation answers: a plain builtin call carries its provider `toolCallId`; a
 * builtin relayed from inside a compound command (`seam-workspace.ts` relay) reaches the host with no call id.
 */
export type KovoRunOrigin =
  | { readonly kind: 'tool_call'; readonly toolCallId: string }
  | { readonly kind: 'relayed' }

/** Host-side handlers behind the tool surface (bound per worker session). */
export interface CodingSwarmToolHandlers {
  /** `kovo-run` explore or proof (`kovo-run-unified-route.ts`); the script arrives on `stdin` (heredoc or argument). */
  kovoRun(
    argv: string[],
    stdin: string | undefined,
    origin: KovoRunOrigin,
  ): Promise<CodingSwarmToolOutput>
  kovoBoard(argv: string[], stdin: string | undefined): CodingSwarmToolOutput
  /** `kovo-graph` read-only query over the run plane's code graph (`code-graph-plane.ts`); `stdin` feeds `symbols -`. */
  kovoGraph(
    argv: string[],
    stdin: string | undefined,
  ): CodingSwarmToolOutput | Promise<CodingSwarmToolOutput>
  /** Every command that is not one plain builtin call (`argv` is the parsed `command`). */
  shell(
    command: string,
    argv: string[],
    stdin: string | undefined,
    hostBuiltins: ShellHostBuiltins,
    timeout: ShellTimeoutClass,
  ): Promise<CodingSwarmToolOutput>
  counter(name: string): void
}

/** The `command` parameter both `bash` surfaces (worker and attorney) share verbatim. */
const BASH_COMMAND_PARAM = { type: 'string', description: 'The command line.' } as const

const BASH_TOOL: SwarmLlmToolDef = {
  type: 'function',
  function: {
    name: 'bash',
    description: [
      'Run a command line.',
      // The `runToolCallBatch` scheduling contract (`codingSwarmCallScheduling`), stated once.
      'Several bash calls in one turn run concurrently; results return in call order. A kovo-run proof call ' +
        '(a kovo.prove script, --oracle) or a compound command invoking a host builtin runs alone, in call order.',
      'Host builtins:',
      `  kovo-run ${renderKovoRunArgs()} <<'EOF' ... EOF   run a kovo.* script:`,
      '    a script calling kovo.prove(...) is a verdict (two kernel-settled rounds; the host picks the oracle: no',
      '    flag); any other script explores once (never settles; output tagged [r<N>]). --oracle <o> names one',
      '    family of the oracle catalog (discovery line below). Legacy alias: kovo-run --prove [<oracle>]',
      `  kovo-run ${renderKovoRunPremiseArgs()}   0-request RBAC premise query (JSON)`,
      renderKovoRunDiscoveryLine(),
      KOVO_LOGIN_AS_FORM,
      `  ${KOVO_BOARD_USAGE}`,
      '  kovo-graph overview|symbols|callers|callees|subclasses|decorated [--without]|sql ...   read-only code',
      '    graph of /repos (white-box; rg -n ... | kovo-graph symbols - maps hits to enclosing defs; --help)',
      'Every kovo-run writes its full output to last-run.out. One plain builtin call runs host-side directly; a',
      'compound command (|, ;, &&, ||, >, loops) runs in the workspace sandbox bash, where kovo-run / kovo-board /',
      'kovo-graph are relay shims served by the same host builtins (bash semantics: no pipefail).',
      // Every tool named here is version-checked by worker/Dockerfile's final smoke RUN (static parity test).
      'Available container tools: rg, jq, python3, ast-grep (sg), opengrep. ' +
        'curl and wget are absent in the --network none container; live HTTP goes through kovo-run.',
      'Other commands run in the workspace sandbox when one is bound; otherwise only read-only',
      '`ls [dir]`, `cat <file>`, `sed -n "A,Bp" <file>` are available. Output past the sandbox ceiling is',
      'spilled to a file; the result names its path.',
    ].join('\n'),
    parameters: {
      type: 'object',
      properties: {
        command: BASH_COMMAND_PARAM,
        stdin: {
          type: 'string',
          description:
            'Optional stdin (kovo-run script or board text); a heredoc in command is equivalent.',
        },
      },
      required: ['command'],
      additionalProperties: false,
    },
  },
}

/**
 * The same `bash` schema in the provider (pi-ai `Tool`) shape the run's live turn driver offers: registered once in
 * `OPTION7_PI_TOOLS` so a coding-swarm turn served through the seam LLM port sees exactly `CODING_SWARM_TOOLS`.
 */
export const CODING_SWARM_BASH_PI_TOOL: Tool = {
  name: BASH_TOOL.function.name,
  description: BASH_TOOL.function.description,
  parameters: BASH_TOOL.function.parameters,
}

/** The attorney `bash` description's network line per binding (`No network` only when no live broker is bound). */
function attorneyBashNetworkLineOf(network: AttorneyNetwork): string {
  switch (network.kind) {
    case 'offline':
      return 'No network; there are no host builtins.'
    case 'live_read_only':
      return (
        "Host builtin: kovo-run <<'EOF' ... EOF runs one read-only explore script against the live application " +
        '(GET / HEAD only; any other method is refused before the wire; --prove is not served). No other network.'
      )
    default:
      return assertNever(network, 'AttorneyNetwork')
  }
}

/**
 * The Tier 2 Defense-Attorney `bash` (run close, `orchestration/run-session-judged.ts`): the same sandbox shell with
 * the scan's host builtins switched off. `kovo-board` is never served (an attorney never reads or writes the scan's
 * board); `kovo-run` is served READ-ONLY (explore rounds over the post-worker adjudicator) only when the scan's live
 * broker is bound (`live_read_only`). Every other command runs in the attorney's own sandbox: `/repos` read-only, a
 * fresh `/kovo-scratch`, and `/kovo-shared` (`kovo.d.ts` + `docs/*.md`) read-only.
 */
export function attorneyBashToolDefOf(network: AttorneyNetwork): SwarmLlmToolDef {
  return {
    type: 'function',
    function: {
      name: BASH_TOOL.function.name,
      description: [
        'Run a command line in your sandbox (bash). Several bash calls in one turn run in call order.',
        'Mounts: /repos (the application repository, read-only), /kovo-scratch (your private scratch, read/write),',
        `/kovo-shared (read-only: kovo.d.ts and docs/*.md). ${attorneyBashNetworkLineOf(network)}`,
        'Available container tools: rg, jq, python3, ast-grep (sg), opengrep. Output past the sandbox ceiling is',
        'spilled to a file; the result names its path (read ranges with sed -n).',
      ].join('\n'),
      parameters: {
        type: 'object',
        properties: { command: BASH_COMMAND_PARAM },
        required: ['command'],
        additionalProperties: false,
      },
    },
  }
}

/** The attorney `bash` in the provider (pi-ai `Tool`) shape its own turn driver offers (never `OPTION7_PI_TOOLS`). */
export function attorneyBashPiToolOf(def: SwarmLlmToolDef): Tool {
  return {
    name: def.function.name,
    description: def.function.description,
    parameters: def.function.parameters,
  }
}

/** Provider tool schemas offered on every worker turn (a static list so the seam guard resolves every name). */
export const CODING_SWARM_TOOLS: readonly SwarmLlmToolDef[] = [BASH_TOOL]

/** Dispatch one model tool call; every name in `CODING_SWARM_TOOLS` has exactly one case. */
export async function dispatchCodingSwarmToolCall(
  call: SwarmLlmToolCall,
  h: CodingSwarmToolHandlers,
): Promise<CodingSwarmToolOutput> {
  switch (call.function.name) {
    case 'bash':
      return dispatchBash(call.function.arguments, h, { kind: 'tool_call', toolCallId: call.id })
    default:
      return usageError(`unknown tool '${call.function.name}'; the only tool is bash`)
  }
}

async function dispatchBash(
  rawArgs: string,
  h: CodingSwarmToolHandlers,
  origin: KovoRunOrigin,
): Promise<CodingSwarmToolOutput> {
  const a = readBashArgs(rawArgs)
  if (a === 'malformed_args') {
    h.counter('tool.malformed_args')
    return usageError('bash: arguments must be a JSON object with a string "command"')
  }
  if (a === 'invalid_args') {
    h.counter('tool.invalid_args')
    return usageError('bash: invalid_args: "stdin" must be a string when provided')
  }
  const parsed = parseCodingSwarmCommand(a.command, a.stdin, 'execute')
  switch (parsed.kind) {
    case 'error':
      return usageError(parsed.message)
    case 'builtin':
      return dispatchCodingSwarmBuiltin(parsed.builtin, [...parsed.argv], parsed.stdin, h, origin)
    case 'relay':
    case 'shell': {
      // Heredoc bodies are literal shell text (never argv): an apostrophe inside one is not an unbalanced quote.
      const argv = splitCommandLine(stripHeredocBodies(a.command.trim()))
      if (argv === null) return usageError('bash: unbalanced quotes')
      if (argv.length === 0) return usageError('bash: empty command')
      const hostBuiltins = parsed.kind === 'relay' ? 'relayed' : 'none'
      return h.shell(a.command, argv, a.stdin, hostBuiltins, timeoutClassOf(parsed))
    }
    default: {
      const unhandled: never = parsed
      throw new Error(`unhandled coding swarm parse variant: ${JSON.stringify(unhandled)}`)
    }
  }
}

/**
 * Only a relay parse carries builtin steps here: any `kovo-run` step (explore or prove) runs its rounds host-side while
 * the sandbox shell waits (an explore round's cold fork checkout alone can outlast the plain default), so it gets the
 * registered shell ceiling. A relay of `kovo-board` steps only keeps the default.
 */
const timeoutClassOf = (parsed: ParsedCodingSwarmCommand): ShellTimeoutClass =>
  parsed.kind === 'relay' && parsed.steps.some(s => s.builtin === 'kovo-run')
    ? 'relayed_kovo_run'
    : 'default'

type BashArgs =
  | { readonly command: string; readonly stdin: string | undefined }
  | 'malformed_args'
  | 'invalid_args'

/** The `bash` tool arguments; a malformed / invalid shape is a reason string (never a `{}` fallback). */
function readBashArgs(rawArgs: string): BashArgs {
  let args: unknown
  try {
    args = JSON.parse(rawArgs)
  } catch {
    return 'malformed_args' // a malformed-args tool error (exit 2), never a `{}` fallback
  }
  const a = args as { command?: unknown; stdin?: unknown } | null
  if (typeof a !== 'object' || a === null || typeof a.command !== 'string') return 'malformed_args'
  // A JSON `null` on the optional `stdin` means omitted (DeepSeek Flash emits `"stdin": null`).
  const stdin = a.stdin ?? undefined
  if (stdin !== undefined && typeof stdin !== 'string') return 'invalid_args'
  return { command: a.command, stdin }
}

/**
 * How one call of a multi-call turn is scheduled by `runToolCallBatch`. `ordered`: it runs alone, after every
 * earlier call settled and before any later one starts — a `kovo-run --prove` (its kernel rounds see exactly the
 * live state the calls before it left; cross-worker proves are serialized host-side by the route-family lease) and a
 * compound command invoking a host builtin through the relay (its builtins run mid-shell and may read the worker's one
 * shared `last-run.out` file a sibling would overwrite). Every relay parse invokes a stateful builtin: every `kovo-run`
 * (help included) stages `last-run.out` and `kovo-board` writes the board, so no relay call is safely concurrent. A
 * compound command with no visible builtin is a `shell` parse and already `concurrent`. Every other call — including a
 * malformed one, which settles as a usage error without side effects — is `concurrent`.
 */
export type ToolCallScheduling = 'concurrent' | 'ordered'

export function codingSwarmCallScheduling(call: SwarmLlmToolCall): ToolCallScheduling {
  if (call.function.name !== 'bash') return 'concurrent'
  const a = readBashArgs(call.function.arguments)
  if (typeof a === 'string') return 'concurrent' // dispatch settles it as a usage error (exit 2)
  const parsed = parseCodingSwarmCommand(a.command, a.stdin, 'execute')
  const ordered = parsed.kind === 'relay' || hasProveStep(parsed) || isInlineProveCall(parsed)
  return ordered ? 'ordered' : 'concurrent'
}

/**
 * A plain `kovo-run` whose script (heredoc / stdin, else `-e <code>`) calls `kovo.prove(...)`, direct or as a relayed
 * step: the worker routes it to the proof rounds (`classifyUnifiedKovoRun`) either way, so the scheduler runs it alone
 * exactly like `--oracle` / `--prove`. Exhaustive over parse variants.
 */
function isInlineProveCall(parsed: ParsedCodingSwarmCommand): boolean {
  switch (parsed.kind) {
    case 'builtin':
      return isInlineProveStep(parsed.builtin, parsed.argv, parsed.stdin)
    case 'relay':
      return parsed.steps.some(s => isInlineProveStep(s.builtin, s.argv, s.stdin))
    case 'shell':
    case 'error':
      return false
    default: {
      const unhandled: never = parsed
      throw new Error(`unhandled coding swarm parse variant: ${JSON.stringify(unhandled)}`)
    }
  }
}

function isInlineProveStep(
  builtin: string,
  argv: readonly string[],
  stdin: string | undefined,
): boolean {
  if (builtin !== 'kovo-run') return false
  const at = argv.indexOf(KOVO_RUN_INLINE_FLAG)
  const script = stdin ?? (at < 0 ? undefined : argv[at + 1])
  return script !== undefined && scriptCallsKovoProve(script)
}

/** One turn's tool calls as a batch: `execute` may overlap; `commit` (the transcript append) never does. */
export interface ToolCallBatch<T> {
  readonly schedule: (call: SwarmLlmToolCall) => ToolCallScheduling
  readonly execute: (call: SwarmLlmToolCall) => Promise<T>
  /** Appends one call's result; invoked strictly in `toolCalls` index order, one at a time. */
  readonly commit: (call: SwarmLlmToolCall, result: T) => Promise<void>
  /** Read after every commit: `true` (a terminal control tool settled) skips every later call. */
  readonly stopped: () => boolean
  /** Run telemetry sink: receives `tool_batch.parallel` / `tool_batch.single` (one per executed group). */
  readonly counter: (name: 'tool_batch.parallel' | 'tool_batch.single') => void
}

/**
 * Execute one turn's tool calls: each maximal run of consecutive `concurrent` calls starts together (wall time
 * ~max(t_i), not sum(t_i)); an `ordered` call runs alone at its index. Results are committed in EXACT call-index
 * order whatever the completion order, so the append-only transcript (and the provider KV prefix built from it) is
 * byte-identical to sequential execution. Every call of a run settles before anything is committed; a rejection is
 * rethrown at its own index after the earlier results were committed (sequential semantics, no orphaned work).
 * Each executed group counts once: `tool_batch.parallel` (>= 2 overlapping calls) or `tool_batch.single`.
 */
export async function runToolCallBatch<T>(
  calls: readonly SwarmLlmToolCall[],
  batch: ToolCallBatch<T>,
): Promise<void> {
  let i = 0
  while (i < calls.length) {
    const group: SwarmLlmToolCall[] = [calls[i]!]
    if (batch.schedule(calls[i]!) === 'concurrent') {
      while (
        i + group.length < calls.length &&
        batch.schedule(calls[i + group.length]!) === 'concurrent'
      )
        group.push(calls[i + group.length]!)
    }
    i += group.length
    batch.counter(group.length > 1 ? 'tool_batch.parallel' : 'tool_batch.single')
    const settled = await Promise.allSettled(group.map(call => batch.execute(call)))
    for (const [k, s] of settled.entries()) {
      if (s.status === 'rejected') throw s.reason
      await batch.commit(group[k]!, s.value)
      if (batch.stopped()) return
    }
  }
}

/**
 * Host builtin table, exhaustive over the closed `CodingSwarmHostBuiltin` union: each builtin is documented in the
 * `bash` schema; an `execute` parse (`parseCodingSwarmCommand`) or the relay frame guard (`isCodingSwarmHostBuiltin`,
 * `builtin-sandbox-relay.ts`) narrowed it. A builtin that throws (a graph database that fails to open, a board mirror on
 * a full disk) settles as a structured host error (exit 3), direct or relayed: a rejection here would end the session,
 * and on the Root the run with every sibling proof. Only a dead worker shell, which the run must fail on, is rethrown.
 */
export async function dispatchCodingSwarmBuiltin(
  head: CodingSwarmHostBuiltin,
  argv: string[],
  stdin: string | undefined,
  h: CodingSwarmToolHandlers,
  origin: KovoRunOrigin,
): Promise<CodingSwarmToolOutput> {
  try {
    switch (head) {
      case 'kovo-run': {
        h.counter(isProveArgv(argv) ? 'tool.kovo_run_prove' : 'tool.kovo_run')
        return await h.kovoRun(argv, stdin, origin)
      }
      case 'kovo-board':
        return await h.kovoBoard(argv, stdin)
      case 'kovo-graph':
        h.counter('tool.kovo_graph')
        return await h.kovoGraph(argv, stdin)
      default:
        return assertNever(head, 'coding swarm host builtin')
    }
  } catch (err) {
    if (sandboxDeadShellOf(err) !== null) throw err
    h.counter('tool.builtin_host_error')
    return kovoRunHostError(`${head}: host error: `, err)
  }
}

/** POSIX-ish argv split (single / double quotes, backslash escapes); `null` on unbalanced quotes. */
export function splitCommandLine(line: string): string[] | null {
  const out: string[] = []
  let cur = ''
  let has = false
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!
    if (quote === "'") {
      if (ch === "'") quote = null
      else cur += ch
    } else if (quote === '"') {
      if (ch === '"') quote = null
      else if (ch === '\\' && i + 1 < line.length && '"\\$`'.includes(line[i + 1]!))
        cur += line[++i]
      else cur += ch
    } else if (ch === "'" || ch === '"') {
      quote = ch
      has = true
    } else if (ch === '\\' && i + 1 < line.length) {
      cur += line[++i]
      has = true
    } else if (/\s/.test(ch)) {
      if (has) out.push(cur)
      cur = ''
      has = false
    } else {
      cur += ch
      has = true
    }
  }
  if (quote !== null) return null
  if (has) out.push(cur)
  return out
}

/** The omission marker of a spilled result: the exact gap and the command that reads it back (as `spill-output.ts`). */
function sandboxSpillMarker(r: RuntimeSandboxExecResult): string {
  const path = r.outputPath ?? '(no path)'
  const gap = r.omitted
  const range = gap
    ? `; omitted bytes ${gap.firstByte}-${gap.lastByte}, lines ${gap.firstLine}-${gap.lastLine}: ` +
      `sed -n '${gap.firstLine},${gap.lastLine}p' ${path}`
    : '; omitted range not reported'
  const ceiling = r.spillTruncated ? '; the spill itself hit the sandbox disk ceiling' : ''
  return `… [sandbox output spilled: ${r.totalBytes ?? 'unknown'} bytes total; full output: ${path}${range}${ceiling}] …`
}

/**
 * Render a sandbox exec result without dropping any port field: when the sandbox spilled the combined output
 * (`truncated`, empty streams), the head / tail slices, total size, omitted range and `outputPath` are surfaced.
 */
export function renderSandboxResult(r: RuntimeSandboxExecResult): string {
  // The head ends with its own newline, which the join below supplies.
  const spill = r.truncated
    ? [(r.head ?? '').replace(/\n$/, ''), sandboxSpillMarker(r), r.tail ?? '']
    : []
  const parts = [
    r.stdout,
    r.stderr ? `[stderr]\n${r.stderr}` : '',
    ...spill,
    r.timedOut ? '[timed out]' : '',
    r.signal ? `[terminated by ${r.signal}]` : '',
  ]
  return parts.filter(Boolean).join('\n')
}
