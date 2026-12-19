/**
 * Branch exchange-index primitives + the immutable KV-cache prefix guard.
 *
 * The index helpers extract a bounded `(exchangeId, method, origin+path, status, principalId)` index from EVERY (parallel)
 * tool result of a run of delta messages (incl. `run_sandbox_script` `hostExchangeId(s)`); never bodies, headers, or
 * queries. Verdict-cited and anomaly receipts (5xx, or 2xx on a mutating method) are pinned and evicted last. The single
 * fold engine using them is `context-compactor.ts`. `createKvPrefixGuard` (provider seam, `live-turn-driver.ts`) re-emits
 * the frozen head (`messages[0..1]`: system prompt + dossier) byte-for-byte, moves upstream rewrites into ONE append-only
 * tail delta (`kvPrefixHash` / `kvPrefixMutations`), and tracks WHOLE-conversation prefix reuse between consecutive sent
 * arrays (`conversationPrefixReuseBytes`, `conversationPrefixInvalidations`) so `messages[2..N]` thrash is visible.
 */
import {
  hashContextPrefix,
  type AssistantReasoning,
  type AssistantReasoningBlock,
  type ContextMessage,
} from './engine-contracts.ts'
import { decodeHistoryArguments, type ToolArguments } from './assistant-parts-codec.ts'

/** One tool call inside an assistant turn (`id` pairs it with the `tool` message carrying the same `name`). */
export interface AssistantToolCall {
  readonly id: string
  readonly tool: string
  /** The call's arguments: a JSON object, or the provider's malformed-arguments report (never a fabricated object). */
  readonly args: ToolArguments
}

/** A whole assistant turn: Flash's prose plus every (parallel) tool call it issued, kept together in ONE message. */
export interface AssistantTurn {
  readonly text?: string
  readonly calls: readonly AssistantToolCall[]
  /** The turn's verbatim provider reasoning (grouped turns only), replayed onto the wire that produced it. */
  readonly reasoning?: AssistantReasoning
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

function parseJson(text: string): unknown {
  try { return JSON.parse(text) } catch { return undefined }
}

const isString = (v: unknown): v is string => typeof v === 'string'

/**
 * The grouped turn's `reasoning` field (`{ wire, blocks }`, written by the coding-swarm seam port). Fail closed: a
 * malformed wire or ANY malformed block drops the whole reasoning (a partial signed sequence never replays).
 */
function decodeAssistantReasoning(raw: unknown): AssistantReasoning | undefined {
  if (!isRecord(raw) || !isRecord(raw.wire) || !Array.isArray(raw.blocks) || raw.blocks.length === 0) return undefined
  const { api, provider, model, baseUrl } = raw.wire
  if (!isString(api) || !isString(provider) || !isString(model) || !isString(baseUrl)) return undefined
  const blocks: AssistantReasoningBlock[] = []
  for (const b of raw.blocks) {
    if (!isRecord(b) || !isString(b.thinking) || typeof b.redacted !== 'boolean') return undefined
    if (b.signature !== null && !isString(b.signature)) return undefined
    blocks.push({ thinking: b.thinking, signature: b.signature, redacted: b.redacted })
  }
  return { wire: { api, provider, model, baseUrl }, blocks }
}

/**
 * Decode an assistant history message: the grouped `{ text?, toolCalls }` turn, the legacy one-call `{ tool, arguments }`
 * message (id = `msg.name`), or plain prose. Returns null for non-assistant messages.
 */
export function decodeAssistantTurn(msg: ContextMessage): AssistantTurn | null {
  if (msg.role !== 'assistant') return null
  const parsed = parseJson(msg.content)
  if (isRecord(parsed) && Array.isArray(parsed.toolCalls)) {
    const calls = parsed.toolCalls.flatMap((c, i): AssistantToolCall[] => {
      if (!isRecord(c) || typeof c.tool !== 'string') return []
      const id = typeof c.id === 'string' && c.id ? c.id : `${msg.name ?? 'call'}_${i}`
      return [{ id, tool: c.tool, args: decodeHistoryArguments(c) }]
    })
    const reasoning = decodeAssistantReasoning(parsed.reasoning)
    return {
      ...(typeof parsed.text === 'string' && parsed.text.trim() ? { text: parsed.text } : {}),
      calls,
      ...(reasoning ? { reasoning } : {}),
    }
  }
  if (isRecord(parsed) && typeof parsed.tool === 'string') {
    return { calls: [{ id: msg.name ?? '', tool: parsed.tool, args: decodeHistoryArguments(parsed) }] }
  }
  return msg.content.trim() ? { text: msg.content, calls: [] } : { calls: [] }
}

/** Default frozen head: `messages[0]` (system prompt + static tool rules) and `messages[1]` (immutable branch dossier). */
const KV_FROZEN_HEAD_MESSAGES = 2
const TURN_DELTA_HEADER = '[host] Turn delta (append-only; supersedes the matching lines of the frozen prompt prefix above):'
const PREFIX_LABELS: readonly string[] = ['Updated system-prompt lines', 'Updated branch-dossier lines']

export interface TurnDeltaSection {
  readonly label: string
  readonly lines: readonly string[]
}

/** Render dynamic per-turn host state as ONE compact tail `user` message (never folded back into messages[0..1]). */
export function buildTurnDeltaMessage(sections: readonly TurnDeltaSection[]): ContextMessage | undefined {
  const blocks = sections.filter(s => s.lines.length > 0).map(s => [`${s.label}:`, ...s.lines].join('\n'))
  return blocks.length > 0 ? { role: 'user', content: [TURN_DELTA_HEADER, ...blocks].join('\n') } : undefined
}

/** Contiguous changed line window of `next` vs `frozen` (common leading/trailing lines trimmed; pure removals yield []). */
function changedLineWindow(frozen: string, next: string): string[] {
  const a = frozen.split('\n'), b = next.split('\n')
  let head = 0, tail = 0
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1
  return b.slice(head, b.length - tail)
}

export interface KvPrefixTelemetry {
  /** SHA-256 over the most recently SENT frozen head (`messages[0..prefixMessages-1]`). */
  readonly kvPrefixHash: string | null
  /** True while no guarded turn ever sent a frozen head that differed from its branch's frozen prefix. */
  readonly kvPrefixStable: boolean
  /** Guarded turns whose SENT frozen head differed from the branch's frozen prefix (must stay 0). */
  readonly kvPrefixMutations: number
  /** Turns whose upstream rewrite of the frozen head was healed into an append-only tail delta. */
  readonly kvPrefixDriftAbsorbed: number
  readonly guardedTurns: number
  readonly branches: number
  /** UTF-8 bytes of each sent array's longest common message prefix with the branch's previous sent array (cache reuse). */
  readonly conversationPrefixReuseBytes: number
  /** UTF-8 bytes of every sent array after the branch's first turn (denominator of the reuse ratio). */
  readonly conversationPrefixSentBytes: number
  /** Turns whose sent array did not extend the previous one verbatim (any `messages[k]` rewrite / fold / dropped delta). */
  readonly conversationPrefixInvalidations: number
}

export interface KvPrefixGuardOutcome {
  readonly messages: readonly ContextMessage[]
  readonly kvPrefixHash: string
  /** Frozen-head indexes whose upstream rewrite was moved into the tail delta this turn. */
  readonly driftedIndexes: readonly number[]
  /** True on the first drift-absorbing turn of this branch (one structured event per branch). */
  readonly firstDrift: boolean
  /** Index of the first sent message that differs from the previous sent array (= its length when it was extended). */
  readonly conversationPrefixMessages: number
}

export interface KvPrefixGuard {
  apply(branchKey: string, turn: number, messages: readonly ContextMessage[]): KvPrefixGuardOutcome
  telemetry(): KvPrefixTelemetry
}

export interface KvPrefixGuardOptions {
  /** Frozen head size (default 2: system prompt + branch dossier). */
  readonly prefixMessages?: number
}

const sameRoles = (a: readonly ContextMessage[], b: readonly ContextMessage[]): boolean => a.length === b.length && a.every((m, i) => m.role === b[i]!.role)
const sameMessage = (a: ContextMessage, b: ContextMessage): boolean =>
  a.role === b.role && (a.name ?? '') === (b.name ?? '') && a.content === b.content
const messageBytes = (m: ContextMessage): number =>
  Buffer.byteLength(m.content, 'utf8') + Buffer.byteLength(m.name ?? '', 'utf8') + m.role.length

interface GuardBranchState { hash: string; drifted: boolean; lastSent?: readonly ContextMessage[] }

/**
 * Branch-scoped immutable-prefix guard. Turn 0 (or the first sighting of a branch key) freezes the head; every later
 * turn re-sends that frozen head byte-for-byte and appends the changed line window of any upstream rewrite as a tail delta,
 * so the provider KV prefix cache is never invalidated by host-side state. Frozen prefixes are content-addressed by hash
 * (branches of one asset share one copy), so memory scales with distinct prefixes, not turns. Whole-conversation reuse
 * compares each sent array with the branch's previous one (by reference-held content, O(bytes) per turn).
 */
export function createKvPrefixGuard(options: KvPrefixGuardOptions = {}): KvPrefixGuard {
  const prefixN = Math.max(1, Math.floor(options.prefixMessages ?? KV_FROZEN_HEAD_MESSAGES))
  const frozenByHash = new Map<string, readonly ContextMessage[]>()
  const branches = new Map<string, GuardBranchState>()
  let mutations = 0, absorbed = 0, guardedTurns = 0, lastHash: string | null = null
  let reuseBytes = 0, sentBytes = 0, invalidations = 0
  const freeze = (branchKey: string, head: readonly ContextMessage[], hash: string): GuardBranchState => {
    if (!frozenByHash.has(hash)) frozenByHash.set(hash, Object.freeze(head.map(m => Object.freeze({ ...m }))))
    const state: GuardBranchState = { hash, drifted: false }
    branches.set(branchKey, state)
    return state
  }
  /** Common prefix of consecutive sent arrays: reuse bytes on extension, one invalidation on any earlier rewrite. */
  const trackConversation = (state: GuardBranchState, out: readonly ContextMessage[], continued: boolean): number => {
    const prev = continued ? state.lastSent : undefined
    state.lastSent = out
    if (!prev) return 0
    let common = 0
    while (common < prev.length && common < out.length && sameMessage(prev[common]!, out[common]!)) common += 1
    for (let i = 0; i < out.length; i += 1) {
      const bytes = messageBytes(out[i]!)
      sentBytes += bytes
      if (i < common) reuseBytes += bytes
    }
    if (common < prev.length) invalidations += 1
    return common
  }
  return {
    apply(branchKey, turn, messages) {
      const head = messages.slice(0, prefixN), headHash = hashContextPrefix(head)
      if (head.length < prefixN) {
        return { messages, kvPrefixHash: headHash, driftedIndexes: [], firstDrift: false, conversationPrefixMessages: 0 }
      }
      guardedTurns += 1
      // Turn 0 (0-based sources: the coding-swarm seam) and turn 1 (1-based sources) may each open a branch; any later
      // turn number continues it. A missing branch state always freezes fresh, so only turn 0 is forced to re-freeze.
      const prior = turn > 0 ? branches.get(branchKey) : undefined
      // A structural (role) change under a live branch key is a genuine new prefix: re-freeze and count it honestly.
      const reusable = prior !== undefined && sameRoles(frozenByHash.get(prior.hash)!, head)
      if (prior && !reusable) mutations += 1
      const state = prior && reusable ? prior : freeze(branchKey, head, headHash)
      const frozen = frozenByHash.get(state.hash)!
      const driftedIndexes: number[] = []
      let out = messages
      if (headHash !== state.hash) {
        const sections: TurnDeltaSection[] = []
        frozen.forEach((m, i) => {
          const cur = head[i]!
          if (cur.content === m.content && (cur.name ?? '') === (m.name ?? '')) return
          driftedIndexes.push(i)
          sections.push({ label: PREFIX_LABELS[i] ?? `Updated prefix message ${i}`, lines: changedLineWindow(m.content, cur.content) })
        })
        const delta = buildTurnDeltaMessage(sections)
        out = [...frozen, ...messages.slice(prefixN), ...(delta ? [delta] : [])]
        absorbed += 1
      }
      const sentHash = hashContextPrefix(out.slice(0, prefixN))
      if (sentHash !== state.hash) mutations += 1
      lastHash = sentHash
      const firstDrift = driftedIndexes.length > 0 && !state.drifted
      if (firstDrift) state.drifted = true
      const conversationPrefixMessages = trackConversation(state, out, state === prior)
      return { messages: out, kvPrefixHash: sentHash, driftedIndexes, firstDrift, conversationPrefixMessages }
    },
    telemetry: () => ({
      kvPrefixHash: lastHash, kvPrefixStable: mutations === 0, kvPrefixMutations: mutations, kvPrefixDriftAbsorbed: absorbed, guardedTurns,
      branches: branches.size,
      conversationPrefixReuseBytes: reuseBytes,
      conversationPrefixSentBytes: sentBytes,
      conversationPrefixInvalidations: invalidations,
    }),
  }
}
