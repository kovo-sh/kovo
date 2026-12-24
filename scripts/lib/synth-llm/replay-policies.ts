/**
 * Scripted and cassette-replay Synth-LLM policies: serve pre-recorded turns over the real `/v1/responses` SSE wire
 * (instead of the in-process cassette player short-circuit), so replay exercises Kovo's full provider path.
 */
import {
  CASSETTE_TEXT_KEY_SUFFIX,
  loadCassetteFile,
  sessionKeyHasSegment,
  type CassetteTurnEntry,
} from '../../../src/server/engine/cassette.ts'
import { resolvePlaceholders } from './placeholders.ts'
import { settle, type SynthPolicy } from './policies.ts'
import type { JsonRecord, PlannedSynthReply, PlannedSynthUsage, SynthRequestView } from './types.ts'

export type ScriptedTurn = PlannedSynthReply | ((view: SynthRequestView) => PlannedSynthReply)

/** Serve `turns[conversationTurn]` for every session (optionally keyed per session-key segment), then settle. */
export function scriptedPolicy(
  turns: readonly ScriptedTurn[],
  bySession?: Readonly<Record<string, readonly ScriptedTurn[]>>,
): SynthPolicy {
  return {
    id: 'scripted',
    plan(view) {
      const segments = view.sessionKey.split(':')
      const scoped = bySession
        ? Object.entries(bySession).find(([k]) => segments.includes(k))?.[1]
        : undefined
      const list = scoped ?? turns
      const turn = list[view.conversationTurn]
      if (!turn) return settle(view, 'scripted:exhausted')
      return typeof turn === 'function' ? turn(view) : turn
    },
  }
}

/** Strict-replay divergence counters: any non-zero value means playback did not follow the recording. */
export interface ReplayDivergence {
  /**
   * Requests no unclaimed recorded entry matched: tool-bearing (settled) or tool-less (no `<key>#text` turn), and
   * tool-bearing requests whose claimed entry recorded no tool call (a text-only reply the tool wire cannot replay).
   */
  readonly unmatched: number
  /** Entries served for a different turn index than the one recorded. */
  readonly outOfOrder: number
  /** Recorded tool calls dropped because the request no longer offered that tool. */
  readonly droppedCalls: number
}

export interface ReplayCassettePolicy extends SynthPolicy {
  /** Cassette entries not yet served. */
  remaining(): number
  served(): number
  divergence(): ReplayDivergence
}

/**
 * Replay a committed `kovo-v9-cassette-v1` file over SSE. Entries are claimed by a `:`-delimited session-key run equal
 * to the entry's asset key (`*`: any session) and turn index. A recorded asset key is ONE conversation: the first
 * session that claims it owns its entries, so concurrent workers sharing a segment (`v9:coding-swarm:w<n>`) never
 * interleave one recording. `<origin:k>` / `<exchange:last>` bind to `origins` and the exchanges observed in the
 * conversation. Tool-less requests are served the conversation's recorded `<key>#text` turn (none recorded: a neutral
 * `{}` reply counted as `unmatched`). A recorded usage frame is served as the reply's wire usage, so playback
 * exercises real cost accounting.
 */
export function replayCassettePolicy(
  filePath: string,
  origins: readonly string[],
): ReplayCassettePolicy {
  const { entries } = loadCassetteFile(filePath)
  const consumed = new Array<boolean>(entries.length).fill(false)
  /** Recorded asset key -> the session key replaying it (bounded by the file's distinct asset keys). */
  const owners = new Map<string, string>()
  let unmatched = 0
  let outOfOrder = 0
  let droppedCalls = 0
  const ownedBy = (e: CassetteTurnEntry, sessionKey: string): boolean =>
    (owners.get(e.assetKey) ?? sessionKey) === sessionKey
  const claim = (
    sessionKey: string,
    turnIndex: number,
    pred: (e: CassetteTurnEntry) => boolean,
  ): CassetteTurnEntry | null => {
    for (const exact of [true, false]) {
      for (let i = 0; i < entries.length; i += 1) {
        const e = entries[i]!
        if (consumed[i] || (exact && e.turnIndex !== turnIndex) || !pred(e)) continue
        consumed[i] = true
        if (e.assetKey !== '*' && !owners.has(e.assetKey)) owners.set(e.assetKey, sessionKey)
        if (!exact) outOfOrder += 1
        return e
      }
    }
    return null
  }
  const usageOf = (e: CassetteTurnEntry): { readonly usage?: PlannedSynthUsage } =>
    e.usage
      ? {
          usage: {
            input: e.usage.inputTokens,
            output: e.usage.outputTokens,
            cached: e.usage.cachedInputTokens,
          },
        }
      : {}
  return {
    id: 'replay',
    remaining: () => consumed.filter(c => !c).length,
    served: () => consumed.filter(Boolean).length,
    divergence: () => ({ unmatched, outOfOrder, droppedCalls }),
    plan(view) {
      const { sessionKey } = view
      const turnIndex = view.conversationTurn + 1
      if (view.toolNames.length === 0) {
        // A recorded tool-less turn (`<key>#text`) of this conversation; otherwise the neutral `{}` reply.
        const isText = (e: CassetteTurnEntry): boolean =>
          e.callKind === 'turn' &&
          e.toolCalls.length === 0 &&
          e.assetKey.endsWith(CASSETTE_TEXT_KEY_SUFFIX) &&
          sessionKeyHasSegment(sessionKey, e.assetKey.slice(0, -CASSETTE_TEXT_KEY_SUFFIX.length)) &&
          ownedBy(e, sessionKey)
        const text = claim(sessionKey, turnIndex, isText)
        if (!text) {
          // No recorded tool-less turn: playback diverged (the neutral `{}` keeps the wire well-formed).
          unmatched += 1
          return { kind: 'text', text: '{}', label: 'replay:unmatched-no-tools' }
        }
        return {
          kind: 'text',
          text: String(resolvePlaceholders(text.text, { origins, results: view.results })),
          label: `replay:seq${text.seq}`,
          ...usageOf(text),
        }
      }
      const matchesKey = (e: CassetteTurnEntry): boolean =>
        e.callKind === 'turn' &&
        (e.assetKey === '*' || sessionKeyHasSegment(sessionKey, e.assetKey)) &&
        ownedBy(e, sessionKey)
      const entry = claim(sessionKey, turnIndex, matchesKey)
      if (!entry) {
        unmatched += 1
        return settle(view, 'replay:unmatched')
      }
      const scope = { origins, results: view.results }
      const offered = entry.toolCalls.filter(
        // Recorded wire calls (e.g. the raw `bash` tool of a virtualized shell surface) pass through unchanged.
        tc => view.toolNames.includes(tc.name) || view.wireToolNames.includes(tc.name),
      )
      droppedCalls += entry.toolCalls.length - offered.length
      // A recorded text-only reply to a tool-bearing turn: the scripted settle below is not the recording.
      if (entry.toolCalls.length === 0) unmatched += 1
      const calls = offered.map(tc => ({
        name: tc.name,
        arguments: resolvePlaceholders(tc.arguments, scope) as JsonRecord, // strict parse: always an object
      }))
      if (calls.length === 0) return settle(view, `replay:seq${entry.seq}`)
      return { kind: 'tool_calls', calls, label: `replay:seq${entry.seq}`, ...usageOf(entry) }
    },
  }
}
