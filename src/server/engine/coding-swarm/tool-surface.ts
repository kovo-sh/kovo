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
 * `parseCodingSwarmCommand` extracts heredocs and validates any builtin pipe before dispatch. Malformed arguments
 * result in a structured tool error (exit 2).
 */
import type { Tool } from '@earendil-works/pi-ai'
import { quotePosixShellArg } from '../../../shared/curl-parser.ts'
import { MAX_SHELL_COMMAND_BYTES } from '../../core/budgets/run-safety-budgets-shell.ts'
import type { RuntimeSandboxExecResult } from '../../core/ports/kovo-scan-runtime.ts'
import type { SwarmLlmToolCall, SwarmLlmToolDef } from './worker-loop.ts'
import { parseCodingSwarmCommand } from './builtin-command-parser.ts'
import { renderKovoRunProveArgs } from './kovo-run-render.ts'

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
  counter(name: string): void
}

const BASH_TOOL: SwarmLlmToolDef = {
  type: 'function',
  function: {
    name: 'bash',
    description: [
      'Run one command. Host builtins:',
      "  kovo-run <<'EOF' ... EOF   explore: run a kovo.* script once (never settles); output is tagged [r<N>]",
      `  kovo-run --prove ${renderKovoRunProveArgs()} [<<'EOF' script]`,
      '    (verdict: the script (or explore script r<N>) runs in two isolated rounds settled by the kernel)',
      '  kovo-board fact <text...> | kovo-board lead <targetArea> <text...>',
      "Pipe successful builtin output to one stdin-only jq or rg filter in the workspace sandbox (for example `| rg '200'`).",
      'Builtin chaining, redirection and shell substitution are refused.',
      'Available container tools: rg, jq, python3, ast-grep (sg), opengrep, /opt/kovo-worker/analyzers/call-graph.ts. ' +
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
  let args: unknown
  try {
    args = JSON.parse(rawArgs)
  } catch {
    args = undefined // reported below as a malformed-args tool error (never a `{}` fallback)
  }
  const a = args as { command?: unknown; stdin?: unknown } | undefined
  if (typeof a !== 'object' || a === null || typeof a.command !== 'string') {
    h.counter('tool.malformed_args')
    return usageError('bash: arguments must be a JSON object with a string "command"')
  }
  if (a.stdin !== undefined && typeof a.stdin !== 'string') {
    h.counter('tool.invalid_args')
    return usageError('bash: invalid_args: "stdin" must be a string when provided')
  }
  const parsed = parseCodingSwarmCommand(a.command, a.stdin, 'execute')
  if (parsed.kind === 'error') return usageError(parsed.message)
  if (parsed.kind === 'builtin') {
    const result = await dispatchCodingSwarmBuiltin(
      parsed.builtin,
      [...parsed.argv],
      parsed.stdin,
      h,
    )
    if (parsed.pipeTail === undefined || result.exitCode !== 0) return result
    // The sandbox accepts a command string. Quote argv and transport the output literally, including NUL bytes.
    const input = result.text.replace(/\\/g, '\\\\').replace(/\0/g, '\\0000')
    const filter = parsed.pipeArgv.map(quotePosixShellArg).join(' ')
    const command = `printf %b ${quotePosixShellArg(input)} | ${filter}`
    if (Buffer.byteLength(command) > MAX_SHELL_COMMAND_BYTES) {
      return { exitCode: 1, text: 'bash: builtin output exceeds the sandbox pipe limit' }
    }
    // The filter args contain no file operands. Only the command name is relevant to the host fallback.
    return h.shell(command, [parsed.pipeArgv[0]], undefined)
  }
  const argv = splitCommandLine(a.command.trim())
  if (argv === null) return usageError('bash: unbalanced quotes')
  if (argv.length === 0) return usageError('bash: empty command')
  return h.shell(a.command, argv, a.stdin)
}

const isProveArgv = (argv: readonly string[]): boolean =>
  argv.some(a => a === '--prove' || a.startsWith('--prove='))

/** Host builtin table: each builtin is documented in the `bash` schema; `parseCodingSwarmCommand` classified it. */
function dispatchCodingSwarmBuiltin(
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
