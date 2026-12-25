/**
 * The ONE v9 session-key compaction primitive, shared by the live turn driver (`prompt_cache_key` / `sessionId`) and
 * the cassette recorder (recorded `assetKey`), so a recorded conversation keys exactly the segment the Synth-LLM
 * replay listener sees on the wire (`replayCassettePolicy`).
 */
import { createHash } from 'node:crypto'

/** Provider prompt-cache / affinity keys stay <= this many chars (OpenAI clamps `prompt_cache_key` at 64). */
const V9_SESSION_KEY_MAX_CHARS = 48 // kovo-cap: physical:PROMPT_CACHE_KEY_CHARS (OpenAI clamps at 64)
const sessionDigest = (value: string, chars: number): string =>
  createHash('sha256').update(value).digest('hex').slice(0, chars)

export interface V9SessionKeyParts {
  /** The wire session key (`kovo:<run>:v9:<asset>:<branch>`, compacted to <= 48 chars). */
  readonly key: string
  /** The run-independent `<asset>:<branch>` tail exactly as it appears in `key`: one per conversation of the run. */
  readonly conversationSegment: string
}

/**
 * Per-conversation session key `kovo:<run>:v9:<asset>:<branch>` bounded to 48 chars so `prompt_cache_key` routing is
 * never truncated (truncation would merge `hunter-1` with `hunter-1x` and miss the cache): short keys pass verbatim
 * (sim servers parse them); otherwise the run id becomes a 12-hex digest, then an over-long branch keeps a readable
 * prefix plus an 8-hex digest of its RAW value, and finally the asset collapses to a digest. Deterministic per input.
 */
export function v9SessionKeyParts(
  runId: string,
  assetId: string,
  branchId: string,
): V9SessionKeyParts {
  const parts = (head: string, conversationSegment: string): V9SessionKeyParts => ({
    key: `${head}${conversationSegment}`,
    conversationSegment,
  })
  const raw = parts(`kovo:${runId}:v9:`, `${assetId}:${branchId}`)
  if (raw.key.length <= V9_SESSION_KEY_MAX_CHARS) return raw
  const head = `kovo:${sessionDigest(runId, 12)}:v9:`
  const fit = (asset: string): V9SessionKeyParts | undefined => {
    const room = V9_SESSION_KEY_MAX_CHARS - head.length - asset.length - 1
    if (branchId.length <= room) return parts(head, `${asset}:${branchId}`)
    if (room < 12) return undefined
    return parts(head, `${asset}:${branchId.slice(0, room - 9)}~${sessionDigest(branchId, 8)}`)
  }
  return fit(assetId) ?? fit(sessionDigest(assetId, 8))!
}

export const v9SessionKey = (runId: string, assetId: string, branchId: string): string =>
  v9SessionKeyParts(runId, assetId, branchId).key

/**
 * Whether `segment` is one `:`-delimited run of `sessionKey` (a colon-bearing asset id spans several raw segments,
 * so a plain `split(':').includes()` would never match it).
 */
export function sessionKeyHasSegment(sessionKey: string, segment: string): boolean {
  return segment.length > 0 && `:${sessionKey}:`.includes(`:${segment}:`)
}
