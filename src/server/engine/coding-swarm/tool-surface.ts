/**
 * The coding swarm's ONE model-facing tool surface (C38 W3): the static provider schema list `CODING_SWARM_TOOLS` and
 * its exhaustive dispatcher `dispatchCodingSwarmToolCall`, plus the host builtin table `dispatchCodingSwarmBuiltin`
 * every `bash` command routes through. `scripts/check-seam-reachability.ts` reads these three declarations statically:
 * every offered tool is dispatched, every dispatched tool is offered, and every host builtin (the `kovo-run --prove`
 * verdict channel included) is documented in the `bash` schema the model sees.
 *
 *   - `kovo-run` and `kovo-board` are ALWAYS served host-side (prove host / confirmation kernel / board), so every
 *     request crosses the host broker and every verdict is settled by `rt.kernel` — never self-asserted;
 *   - any other command goes to the worker's `shell` handler (workspace sandbox, else a read-only fallback).
 *
 * `parseCodingSwarmCommand` extracts heredocs and validates any builtin pipe or pure-builtin `&&` chain before dispatch.
 * Malformed arguments result in a structured tool error (exit 2).
 */
import type { Tool } from '@earendil-works/pi-ai'
import type { RuntimeSandboxExecResult } from '../../core/ports/kovo-scan-runtime.ts'
import {
  renderKovoRunExploreArgs,
  renderKovoRunProveArgs,
} from '../../verify/coding-prove/kovo-run-grammar.ts'
import type { SwarmLlmToolCall, SwarmLlmToolDef } from './worker-loop.ts'
import {
  hasProveStep,
  isProveArgv,
  parseCodingSwarmCommand,
  stripHeredocBodies,
  type BuiltinChainStep,
} from './builtin-command-parser.ts'
import { renderKovoRunDiscoveryLine } from './kovo-run-render.ts'
import { KOVO_BOARD_USAGE } from './worker-activity.ts'

export type CodingSwarmToolOutput = { readonly text: string; readonly exitCode: number }

/** Structured usage / invalid-args tool error (exit 2): the call never ran. */
export const usageError = (text: string): CodingSwarmToolOutput => ({ exitCode: 2, text })

/** Host-side handlers behind the tool surface (bound per worker session). */
export interface CodingSwarmToolHandlers {
  /** `kovo-run` explore (no `--prove`) or prove mode; the script arrives on `stdin` (heredoc or argument). */
  kovoRun(argv: string[], stdin: string | undefined): Promise<CodingSwarmToolOutput>
  kovoBoard(argv: string[], stdin: string | undefined): CodingSwarmToolOutput
  /** Every non-builtin command (`argv` is the parsed `command`). */
  shell(command: string, argv: string[], stdin: string | undefined): Promise<CodingSwarmToolOutput>
  /** A builtin's exact non-empty output (any exit) piped through one validated stdin-only filter (`pipeArgv`). */
  pipeBuiltin(output: string, filterArgv: readonly string[]): Promise<CodingSwarmToolOutput>
  counter(name: string): void
}

const BASH_TOOL: SwarmLlmToolDef = {
  type: 'function',
  function: {
    name: 'bash',
    description: [
      'Run a command line. Independent work in one turn: emit SEVERAL bash tool calls together; the host runs',
      'them concurrently and returns every result in call order. They must not depend on each other (no call',
      'reads what a sibling writes): sequence dependent steps in one compound command (`rg -n X src && sed -n',
      '"1,80p" f`) or in the next turn. A kovo-run --prove call or a piped builtin runs alone, in call order.',
      'Host builtins:',
      `  kovo-run ${renderKovoRunExploreArgs()} <<'EOF' ... EOF   explore: run a kovo.* script once (never settles);`,
      '    output is tagged [r<N>]',
      `  kovo-run --prove ${renderKovoRunProveArgs()} [<<'EOF' script]   verdict (kernel-settled)`,
      renderKovoRunDiscoveryLine(),
      `  ${KOVO_BOARD_USAGE}`,
      'Every kovo-run writes its full output to last-run.out; pipe builtin output to one stdin-only jq or rg filter',
      "in the workspace sandbox (for example `| rg '200'`); pipefail: exit = builtin exit || filter exit.",
      'Host builtins chain with && (`kovo-board note "..." && kovo-run ...`): steps run in order and stop at the',
      'first non-zero exit. Chaining a builtin with any other command, redirection and shell substitution are refused.',
      // Every tool named here is version-checked by worker/Dockerfile's final smoke RUN (static parity test).
      'Available container tools: rg, jq, python3, ast-grep (sg), opengrep. ' +
        'curl and wget are absent in the --network none container. Use kovo-run for all live HTTP.',
      'Other commands run in the workspace sandbox when one is bound; otherwise only read-only',
      '`ls [dir]`, `cat <file>`, `sed -n "A,Bp" <file>` are available. Large outputs are spilled to a file;',
      'read the spill path with `sed -n`.',
    ].join('\n'),
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'The command line.' },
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

/** Provider tool schemas offered on every worker turn (a static list so the seam guard resolves every name). */
export const CODING_SWARM_TOOLS: readonly SwarmLlmToolDef[] = [BASH_TOOL]

/** Dispatch one model tool call; every name in `CODING_SWARM_TOOLS` has exactly one case. */
export async function dispatchCodingSwarmToolCall(
  call: SwarmLlmToolCall,
  h: CodingSwarmToolHandlers,
): Promise<CodingSwarmToolOutput> {
  switch (call.function.name) {
    case 'bash':
      return dispatchBash(call.function.arguments, h)
    default:
      return usageError(`unknown tool '${call.function.name}'; the only tool is bash`)
  }
}

async function dispatchBash(
  rawArgs: string,
  h: CodingSwarmToolHandlers,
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
  if (parsed.kind === 'error') return usageError(parsed.message)
  if (parsed.kind === 'builtin_chain') return runBuiltinChain(parsed.steps, h)
  if (parsed.kind === 'builtin') {
    return runPipedBuiltin(parsed, h)
  }
  // Heredoc bodies are literal shell text (never argv): an apostrophe inside one is not an unbalanced quote.
  const argv = splitCommandLine(stripHeredocBodies(a.command.trim()))
  if (argv === null) return usageError('bash: unbalanced quotes')
  if (argv.length === 0) return usageError('bash: empty command')
  return h.shell(a.command, argv, a.stdin)
}

/** One builtin call, piped through its validated filter when it has one (`pipefail` exit). */
async function runPipedBuiltin(
  step: BuiltinChainStep,
  h: CodingSwarmToolHandlers,
): Promise<CodingSwarmToolOutput> {
  const result = await dispatchCodingSwarmBuiltin(step.builtin, [...step.argv], step.stdin, h)
  // pipefail: the filter runs whenever the builtin printed anything, a non-zero builtin exit included.
  if (step.pipeTail === undefined || result.text.length === 0) return result
  return pipefailOf(step.builtin, result, await h.pipeBuiltin(result.text, step.pipeArgv))
}

/**
 * `step1 && step2 && ...` over host builtins: each step (with its own filter, if any) runs after the previous one
 * settled and only when it exited 0. Every executed step's output is kept (in order); the exit is the last executed
 * step's exit.
 */
async function runBuiltinChain(
  steps: readonly BuiltinChainStep[],
  h: CodingSwarmToolHandlers,
): Promise<CodingSwarmToolOutput> {
  const texts: string[] = []
  let exitCode = 0
  for (const step of steps) {
    const result = await runPipedBuiltin(step, h)
    texts.push(result.text.replace(/\n+$/, ''))
    exitCode = result.exitCode
    if (exitCode !== 0) break
  }
  return { exitCode, text: texts.filter(Boolean).join('\n') }
}

/**
 * `set -o pipefail` over `builtin | filter`: exit = `builtinExit || filterExit`. A failing builtin's exit is named on
 * one trailing line (the full output stays readable in `last-run.out`) so a filtered-away error is never silent.
 */
function pipefailOf(
  builtin: string,
  result: CodingSwarmToolOutput,
  filtered: CodingSwarmToolOutput,
): CodingSwarmToolOutput {
  if (result.exitCode === 0) return filtered
  const note = `[pipefail] ${builtin} exited ${result.exitCode}; its full output is in last-run.out`
  const text = filtered.text.replace(/\n+$/, '')
  return { exitCode: result.exitCode, text: text ? `${text}\n${note}` : note }
}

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
  if (a.stdin !== undefined && typeof a.stdin !== 'string') return 'invalid_args'
  return { command: a.command, stdin: a.stdin }
}

/**
 * How one call of a multi-call turn is scheduled by `runToolCallBatch`. `ordered`: it runs alone, after every
 * earlier call settled and before any later one starts — a `kovo-run --prove` (its kernel rounds see exactly the
 * live state the calls before it left; cross-worker proves are serialized host-side by the route-family lease) and a
 * piped builtin (its output is staged in the worker's one shared `last-run.out` file); a builtin `&&` chain is
 * `ordered` exactly when one of its steps is a `kovo-run --prove` or is piped. Every other call — including
 * a malformed one, which settles as a usage error without side effects — is `concurrent`.
 */
export type ToolCallScheduling = 'concurrent' | 'ordered'

export function codingSwarmCallScheduling(call: SwarmLlmToolCall): ToolCallScheduling {
  if (call.function.name !== 'bash') return 'concurrent'
  const a = readBashArgs(call.function.arguments)
  if (typeof a === 'string') return 'concurrent' // dispatch settles it as a usage error (exit 2)
  const parsed = parseCodingSwarmCommand(a.command, a.stdin, 'execute')
  if (parsed.kind === 'builtin' && parsed.pipeTail !== undefined) return 'ordered'
  if (parsed.kind === 'builtin_chain' && parsed.steps.some(s => s.pipeTail !== undefined))
    return 'ordered'
  return hasProveStep(parsed) ? 'ordered' : 'concurrent'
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
 * Host builtin table: each builtin is documented in the `bash` schema; `parseCodingSwarmCommand` classified it (or the
 * workspace relay received it from an in-container shim, `seam-workspace.ts`).
 */
export function dispatchCodingSwarmBuiltin(
  head: string,
  argv: string[],
  stdin: string | undefined,
  h: CodingSwarmToolHandlers,
): Promise<CodingSwarmToolOutput> | CodingSwarmToolOutput {
  switch (head) {
    case 'kovo-run':
      h.counter(isProveArgv(argv) ? 'tool.kovo_run_prove' : 'tool.kovo_run')
      return h.kovoRun(argv, stdin)
    case 'kovo-board':
      return h.kovoBoard(argv, stdin)
    default:
      // A builtin the parser knows but this surface does not serve: never silently run it as a shell command.
      return { exitCode: 127, text: `bash: ${head}: unsupported host builtin` }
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

/**
 * Render a sandbox exec result without dropping any port field: when the sandbox spilled the combined output
 * (`truncated`, empty streams), the head / tail slices, total size and the in-sandbox `outputPath` are surfaced.
 */
export function renderSandboxResult(r: RuntimeSandboxExecResult): string {
  const spill = r.truncated
    ? [
        r.head ?? '',
        `… [sandbox output spilled: ${r.totalBytes ?? 'unknown'} bytes total; full output: ${r.outputPath ?? '(no path)'}` +
          `${r.spillTruncated ? '; the spill itself hit the sandbox disk ceiling' : ''}; read ranges with sed -n] …`,
        r.tail ?? '',
      ]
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
