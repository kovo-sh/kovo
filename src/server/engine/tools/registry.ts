/**
 * The live turn driver's action contract (C38 W3). The only model-facing tool schema is the coding swarm's `bash`
 * (`coding-swarm/tool-surface.ts` `CODING_SWARM_TOOLS`, offered by `live-turn-tool-surface.ts` `OPTION7_PI_TOOLS`); the
 * driver decodes each provider tool call into an `InvestigatorAction` and synthesizes a `complete` settle action for a
 * text-only reply. Every Option-7 / C17 schema (`http_send`, `verify_finding`, `run_sandbox_script`, `spawn_worker`,
 * `read_source`, `code_graph`, `emit_blueprint`, ...) is retired: no provider turn can offer them.
 */

/**
 * One decoded model tool call: the provider tool name (as streamed: `bash`, or the driver's `complete` settle), its call
 * id, and its JSON arguments spread alongside. A call whose streamed arguments were truncated / malformed keeps its name
 * and carries `argumentsError` instead of `{}`; the swarm dispatcher answers an unoffered name with a structured error.
 */
export type InvestigatorAction = Readonly<
  { tool: string; callId?: string; argumentsError?: string } & Record<string, unknown>
>

/** Per-run tool-mix counters reported on the engine run result. */
export type Option7ToolMixCounts = Readonly<Record<'bash', number>>

/** Fresh run counters: every offered tool slot at zero. */
export const initialToolCounts = (): Option7ToolMixCounts => ({ bash: 0 })
