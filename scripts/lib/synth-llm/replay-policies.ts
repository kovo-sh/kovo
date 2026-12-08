/**
 * Scripted and cassette-replay Synth-LLM policies: serve pre-recorded turns over the real `/v1/responses` SSE wire
 * (instead of the in-process cassette player short-circuit), so replay exercises Kovo's full provider path.
 */
import { loadCassetteFile, type CassetteTurnEntry } from '../../../src/server/engine/cassette.ts'
import { resolvePlaceholders } from './placeholders.ts'
import { settle, type SynthPolicy } from './policies.ts'
import type { JsonRecord, PlannedSynthReply, SynthRequestView } from './types.ts'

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

export interface ReplayCassettePolicy extends SynthPolicy {
  /** Cassette entries not yet served. */
  remaining(): number
  served(): number
}

/**
 * Replay a committed `kovo-v9-cassette-v1` file over SSE. Entries are claimed by a session-key segment equal to the
 * entry's asset key (`*`: any session) and turn index. A recorded asset key is ONE conversation: the first session
 * that claims it owns its entries, so concurrent workers sharing a segment (`v9:coding-swarm:w<n>`) never interleave
 * one recording. `<origin:k>` / `<exchange:last>` bind to `origins` and the exchanges observed in the conversation.
 */
export function replayCassettePolicy(
  filePath: string,
  origins: readonly string[],
): ReplayCassettePolicy {
  const { entries } = loadCassetteFile(filePath)
  const consumed = new Array<boolean>(entries.length).fill(false)
  /** Recorded asset key -> the session key replaying it (bounded by the file's distinct asset keys). */
  const owners = new Map<string, string>()
  const claim = (
    sessionKey: string,
    pred: (e: CassetteTurnEntry) => boolean,
  ): CassetteTurnEntry | null => {
    for (let i = 0; i < entries.length; i += 1) {
      if (!consumed[i] && pred(entries[i]!)) {
        consumed[i] = true
        return entries[i]!
      }
    }
    return null
  }
  return {
    id: 'replay',
    remaining: () => consumed.filter(c => !c).length,
    served: () => consumed.filter(Boolean).length,
    plan(view) {
      if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'replay:no-tools' }
      const segments = view.sessionKey.split(':')
      const turnIndex = view.conversationTurn + 1
      const matchesKey = (e: CassetteTurnEntry): boolean =>
        e.callKind === 'turn' &&
        (e.assetKey === '*' || segments.includes(e.assetKey)) &&
        (owners.get(e.assetKey) ?? view.sessionKey) === view.sessionKey
      const entry =
        claim(view.sessionKey, e => matchesKey(e) && e.turnIndex === turnIndex) ??
        claim(view.sessionKey, matchesKey)
      if (!entry) return settle(view, 'replay:unmatched')
      const scope = { origins, results: view.results }
      const calls = entry.toolCalls
        .filter(tc => view.toolNames.includes(tc.name))
        .map(tc => ({
          name: tc.name,
          arguments: (resolvePlaceholders(tc.arguments, scope) ?? {}) as JsonRecord,
        }))
      if (calls.length === 0) return settle(view, `replay:seq${entry.seq}`)
      return { kind: 'tool_calls', calls, label: `replay:seq${entry.seq}` }
    },
  }
}
