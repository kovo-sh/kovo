/**
 * What a reply's native tool calls ask the host for (`replyFormat: "tool_calls"`). Every `bash` command is read by the
 * production parsers (`parseCodingSwarmCommand`, `parseKovoRunCommand`), so a grader sees what the host would have served.
 */
import {
  type CodingSwarmHostBuiltin,
  parseCodingSwarmCommand,
} from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { kovoRunScriptOf } from '../../src/server/engine/coding-swarm/kovo-run-inline.ts'
import {
  kovoRunRouteOf,
  parseKovoRunCommand,
} from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import { CODING_SWARM_BASH_PI_TOOL } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import { type GraderFailure, isRecord, type ReplyToolCall } from './flash-dx-eval-spec.mts'

export type ToolCallsRead =
  /** `script`: the first proof the turn submits (`''`: none). */
  | { readonly kind: 'read'; readonly calls: readonly ReplyToolCall[]; readonly script: string }
  | ({ readonly kind: 'malformed' } & GraderFailure)

const malformed = (failureClass: string, detail: string): ToolCallsRead => ({
  ...{ kind: 'malformed', failureClass, detail },
})

/** The commands of the turn's `bash` calls, parsed. */
const parsedCommandsOf = (calls: readonly ReplyToolCall[]) =>
  calls.flatMap(({ name, args }) =>
    name === CODING_SWARM_BASH_PI_TOOL.name && typeof args.command === 'string'
      ? [
          parseCodingSwarmCommand(
            args.command,
            typeof args.stdin === 'string' ? args.stdin : undefined,
            'execute',
          ),
        ]
      : [],
  )

/** Every invocation of one host builtin in the turn, in order. */
export function builtinStepsOf(
  calls: readonly ReplyToolCall[],
  builtin: CodingSwarmHostBuiltin,
): readonly { readonly argv: readonly string[]; readonly stdin: string | undefined }[] {
  return parsedCommandsOf(calls)
    .flatMap(p => (p.kind === 'relay' ? p.steps : p.kind === 'builtin' ? [p] : []))
    .filter(step => step.builtin === builtin)
}

/** The script of a `kovo-run` the host would prove, `null` for any other run of it, or why the host refuses the line. */
function proofOf(argv: readonly string[], stdin: string | undefined) {
  const command = parseKovoRunCommand(argv)
  if (typeof command === 'string') return { usage: command }
  if (command.kind === 'help' || command.kind === 'premise' || command.dryRun) return null
  const source = kovoRunScriptOf(command.inline, stdin)
  if ('usage' in source) return source
  const script = source.script ?? ''
  return kovoRunRouteOf(command, script) === 'explore' ? null : { script }
}

/** Read the raw calls of one reply; arguments that are no JSON object, or a line the host refuses, are malformed. */
export function readToolCalls(
  raw: readonly { readonly name: string; readonly arguments: string }[],
): ToolCallsRead {
  const calls: ReplyToolCall[] = []
  for (const call of raw) {
    let args: unknown
    try {
      args = JSON.parse(call.arguments)
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
    }
    if (!isRecord(args))
      return malformed(
        'tool_arguments_unparseable',
        `${call.name}: ${call.arguments.slice(0, 200)} is not a JSON object`,
      )
    calls.push({ name: call.name, args })
  }
  for (const parsed of parsedCommandsOf(calls))
    if (parsed.kind === 'error') return malformed('tool_usage_error', parsed.message)
  let script = ''
  for (const step of builtinStepsOf(calls, 'kovo-run')) {
    const proof = proofOf(step.argv, step.stdin)
    if (proof === null) continue
    if ('usage' in proof) return malformed('tool_usage_error', proof.usage)
    script ||= proof.script
  }
  return { kind: 'read', calls, script }
}
