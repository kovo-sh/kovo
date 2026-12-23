/**
 * The host state one worker rollover hands to its fresh session (pure: no I/O, no clock). `WorkerSession` builds it
 * from host-owned facts (worker counters, the write-once archive paths, the persisted `exchanges/r<N>.js` explore
 * scripts, the closing conversation) and renders it twice:
 *
 *   - the opening header: POINTERS only (zero tail carry-over, Harness Law 1): the ledger, the verbatim conversation
 *     archive, the spill dir, the explore scripts `--from r<N>` replays, where the last reasoning lives, and the archive
 *     line of every tool result no turn has read (it landed after the last assistant turn: a worker report included);
 *   - the write-once ledger `checkpoints/r<N>.md`: the same header plus the closing conversation's last reasoning,
 *     either its verbatim assistant prose (`text`) or, for a prose-less reasoning turn, the archive line holding the
 *     provider's verbatim reasoning blocks (`transcript_pointer`), never a summary.
 */
import type { SwarmLlmMessage } from './swarm-llm-types.ts'

/** The closing conversation's last reasoning, as the host can attest it from the verbatim archive. */
export type LastReasoning =
  /** The last assistant turn's own prose, verbatim. */
  | { readonly kind: 'text'; readonly text: string }
  /** A prose-less assistant turn whose provider reasoning blocks sit at 1-based `line` of the session archive. */
  | { readonly kind: 'transcript_pointer'; readonly line: number; readonly blocks: number }
  /** No assistant turn carried prose or reasoning. */
  | { readonly kind: 'none' }

/** Every rendered path is already the model-visible one (`WorkerScratch.shown`). */
export interface CheckpointHostStateInput {
  readonly reset: number
  readonly workerId: string
  readonly area: string
  readonly turns: number
  readonly toolCalls: number
  readonly spills: number
  readonly ledger: string
  readonly archive: string
  readonly sessionsDir: string
  readonly spillDir: string
  readonly exploreDir: string
  /** Persisted explore script ids (`r<N>`), in round order. */
  readonly exploreScripts: readonly string[]
  readonly closing: { readonly id: string; readonly messages: readonly SwarmLlmMessage[] }
}

/** One tool result that landed after the closing conversation's last assistant turn: 1-based archive `line`. */
export interface UnreadToolResult {
  readonly tool: string
  readonly line: number
}

export interface CheckpointHostState {
  readonly input: CheckpointHostStateInput
  /** The tool results no served turn had in context, in archive order. */
  readonly unread: readonly UnreadToolResult[]
  readonly lastReasoning: LastReasoning
}

/** The newest assistant turn that carried prose (`text`) or only reasoning blocks (`transcript_pointer`). */
function lastReasoningOf(messages: readonly SwarmLlmMessage[]): LastReasoning {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const m = messages[i]!
    if (m.role !== 'assistant') continue
    const text = m.content ?? ''
    if (text.trim() !== '') return { kind: 'text', text }
    const blocks = m.reasoning?.blocks.length ?? 0
    if (blocks > 0) return { kind: 'transcript_pointer', line: i + 1, blocks }
  }
  return { kind: 'none' }
}

/** Every tool result after the last assistant turn, named by the call that turn made. */
function unreadToolResultsOf(messages: readonly SwarmLlmMessage[]): UnreadToolResult[] {
  const last = messages.findLastIndex(m => m.role === 'assistant')
  if (last < 0) return []
  const toolOf = new Map(messages[last]!.tool_calls?.map(c => [c.id, c.function.name]))
  return messages.flatMap((m, i) =>
    i > last && m.role === 'tool'
      ? [{ tool: toolOf.get(m.tool_call_id ?? '') ?? 'tool', line: i + 1 }]
      : [],
  )
}

export function buildCheckpointHostState(input: CheckpointHostStateInput): CheckpointHostState {
  const { messages } = input.closing
  return {
    input,
    unread: unreadToolResultsOf(messages),
    lastReasoning: lastReasoningOf(messages),
  }
}

/** `null` when the last turn's results were all read. */
function unreadPointer(s: CheckpointHostState): string | null {
  const first = s.unread[0]
  if (first === undefined) return null
  const at = s.unread.map(r => `${r.tool} at line ${r.line}`).join(', ')
  return (
    `Unread tool results (they arrived after your last turn; no turn has read them): ${at} of ${s.input.archive};` +
    ` sed -n '${first.line}p' ${s.input.archive} | jq -r .content`
  )
}

function exploreLine(s: CheckpointHostStateInput): string {
  const ids = s.exploreScripts
  if (ids.length === 0)
    return `Explore scripts: none persisted yet (each kovo-run round lands at ${s.exploreDir}/r<N>.js)`
  const latest = ids[ids.length - 1]!
  return (
    `Explore scripts: ${ids.length} persisted at ${s.exploreDir}/r<N>.js (latest ${latest});` +
    ` replay one with kovo-run --prove <oracle> --from ${latest}`
  )
}

function reasoningPointer(s: CheckpointHostState): string {
  const r = s.lastReasoning
  switch (r.kind) {
    case 'text':
      return `Closing reasoning: verbatim in ${s.input.ledger} under "## Last reasoning"`
    case 'transcript_pointer':
      return (
        `Closing reasoning: ${r.blocks} provider reasoning block(s) at line ${r.line} of ${s.input.archive};` +
        ` sed -n '${r.line}p' ${s.input.archive} | jq -r '.reasoning.blocks[].thinking'`
      )
    case 'none':
      return 'Closing reasoning: none recorded in the prior conversation'
    default:
      return assertNever(r)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled LastReasoning: ${JSON.stringify(x)}`)
}

/** The fresh session's resume header: pointers only. */
export function renderCheckpointHeader(s: CheckpointHostState): string {
  const i = s.input
  return [
    `# Resuming from checkpoint ${i.reset} — ${i.workerId} @ ${i.area} (fresh session after context overflow)`,
    `Turns so far: ${i.turns}; tool calls: ${i.toolCalls}; checkpoint ledger: ${i.ledger} (sed -n)`,
    `Prior conversation ${i.closing.id}: ${i.closing.messages.length} message(s), one JSON object per line, at` +
      ` ${i.archive} (earlier ones beside it under ${i.sessionsDir}); read it with jq, e.g.` +
      ` jq -r 'select(.role=="assistant") | .content' ${i.archive} | tail -n 40`,
    `Spilled outputs: ${i.spills} file(s) under ${i.spillDir} (ls it; read ranges with sed -n)`,
    exploreLine(i),
    reasoningPointer(s),
    unreadPointer(s),
  ]
    .filter(line => line !== null)
    .join('\n')
}

/**
 * The resume facts a fresh `wN.rK` session appends right after its opening turn (append-only; the resume header itself
 * is built where the closing session is archived): the latest explore round handle.
 */
export function renderCheckpointResumeFacts(f: {
  readonly reset: number
  /** Latest `r<N>` explore round (`null` = none yet). */
  readonly latestRound: string | null
}): string {
  return `[host progress] checkpoint ${f.reset} · latest_round ${f.latestRound ?? 'none'}`
}

/** The write-once ledger body: the header, own board events, and the verbatim last prose when there was one. */
export function renderCheckpointLedger(
  s: CheckpointHostState,
  ownBoardEvents: readonly string[],
): string {
  const parts = [
    renderCheckpointHeader(s),
    `My board events:\n${ownBoardEvents.join('\n') || 'none'}`,
  ]
  if (s.lastReasoning.kind === 'text') parts.push(`## Last reasoning\n${s.lastReasoning.text}`)
  return `${parts.join('\n\n')}\n`
}
