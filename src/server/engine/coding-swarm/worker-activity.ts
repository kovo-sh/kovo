/**
 * Raw per-worker activity facts of the shared coding worker (`runMinimalCodingWorker`), split by kind (Harness Design
 * Law 3 — raw host facts, never a phase gate):
 *
 *   - `sourceReads` — executed non-`kovo-run` bash commands (source / scratch reads in the workspace or the read-only
 *     host fallback);
 *   - `liveProbes`  — live HTTP exchanges the host recorded for the worker's `kovo-run` explore scripts;
 *   - `proveCalls`  — `kovo-run --prove` attempts handed to the confirmation kernel.
 *
 * The SAME object is the worker's `[host progress]` suffix and the live tally its pool reports through
 * `wait_for_workers` / `wait_workers`, so the worker and its Coordinator never read two diverging counts.
 *
 * Empty-response glitch recovery: a provider turn with zero tool calls AND zero text is not a finish request. The
 * worker appends ONE host notice (append-only: the KV-cached prefix is untouched) and asks again; after
 * {@link EMPTY_RESPONSE_RETRIES} consecutive empty turns it settles as `empty_response`, never `finished`.
 */
import type { MinimalSwarmBoard } from './board.ts'
import { usageError, type CodingSwarmToolOutput } from './tool-surface.ts'

/**
 * Consecutive provider empty-response glitches (0 tool calls, 0 text) re-asked before the worker settles as
 * `empty_response` (operator-specified glitch recovery bound; a non-empty turn resets the streak).
 */
export const EMPTY_RESPONSE_RETRIES = 2

/** What the worker does with a text-only (no tool call) turn. */
export type TextOnlyTurn =
  /** The turn carried prose: a normal finish / yield request. */
  | { readonly kind: 'reply' }
  /** An empty glitch with retries left: append `notice` and ask again. */
  | { readonly kind: 'retry'; readonly notice: string }
  /** The retries are spent: settle as `empty_response` (or yield to the host coverage barrier when bound). */
  | { readonly kind: 'exhausted' }

export class WorkerActivity {
  sourceReads = 0
  liveProbes = 0
  proveCalls = 0
  /** Text of the worker's latest served turn ('' when that turn carried no prose), never an older turn's text. */
  lastText = ''
  private emptyStreak = 0

  /** Record one served turn (its text replaces the previous one, empty or not). */
  noteTurn(res: { readonly text: string; readonly toolCalls: readonly unknown[] }): void {
    this.lastText = res.text.trim()
    if (res.toolCalls.length > 0 || this.lastText !== '') this.emptyStreak = 0
  }

  /** Classify a turn with no tool call (call after {@link noteTurn}). */
  textOnlyTurn(): TextOnlyTurn {
    if (this.lastText !== '') return { kind: 'reply' }
    this.emptyStreak += 1
    if (this.emptyStreak > EMPTY_RESPONSE_RETRIES) return { kind: 'exhausted' }
    const notice =
      `[host notice] Empty response received (0 tool calls, 0 text); live_probes=${this.liveProbes}, ` +
      `prove_calls=${this.proveCalls}. Continue or summarize your conclusion.`
    return { kind: 'retry', notice }
  }

  /** `source_reads N · live_probes N · prove_calls N` for the worker `[host progress]` line. */
  progressFacts(): string {
    const { sourceReads, liveProbes, proveCalls } = this
    return `source_reads ${sourceReads} · live_probes ${liveProbes} · prove_calls ${proveCalls}`
  }

  /** The worker's report summary: its actual final text, else an explicit `empty_exit (...)` fact line. */
  exitSummary(): string {
    if (this.lastText !== '') return this.lastText
    const { sourceReads, liveProbes, proveCalls } = this
    return `empty_exit (source_reads=${sourceReads}, live_probes=${liveProbes}, prove_calls=${proveCalls})`
  }
}

/** `kovo-board fact <text>` / `kovo-board lead <targetArea> <text>` on the shared board (workers + Coordinator). */
export function runKovoBoardCommand(
  board: MinimalSwarmBoard,
  workerId: string,
  area: string,
  argv: readonly string[],
  stdin: string | undefined,
): CodingSwarmToolOutput {
  const [kind, ...rest] = argv
  if (kind === 'fact') {
    const text = rest.join(' ') || stdin || ''
    if (!text.trim()) return usageError('kovo-board fact: empty text')
    return { exitCode: 0, text: `posted fact #${board.postFact(workerId, area, text).seq}` }
  }
  if (kind === 'lead' && rest.length >= 1) {
    const [targetArea, ...words] = rest
    const text = words.join(' ') || stdin || ''
    if (!text.trim()) return usageError('kovo-board lead: empty text')
    const e = board.postLead(workerId, area, targetArea!, text)
    return { exitCode: 0, text: `posted lead #${e.seq} for area ${e.targetArea}` }
  }
  return usageError('usage: kovo-board fact <text...> | kovo-board lead <targetArea> <text...>')
}
