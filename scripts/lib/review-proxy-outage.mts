/**
 * Recorded reviewer outages, one state file per lane (`OutageLane`):
 *   - `proxy`: quota outage of the non-kernel reviewer's Claude proxy route (scripts/lib/opus-diff-review-remote.mts
 * `proxy`). The proxy is the fallback behind the standard-login routes; a reviewer session on it that answers a typed
 * quota outage (`parseOpusQuotaOutage`: HTTP 429 / 503 API error, never a guess) records it here, and later route
 * plans skip the proxy (noted) until the operator's Opus-outage probe cadence (R305_GEMINI_SPILLOVER_OPUS_RETRY_MS)
 * has passed since the last outage or probe. A probe that reaches a result clears the outage; one that hits the
 * outage again re-stamps it. An unreadable state file never blocks the proxy: the next proxy run is the probe that
 * rewrites it. State: `<gate state>/review-proxy-outage.json`.
 *   - `reviewer`: a post-merge review whose every reviewer route failed with at least one typed outage (HTTP 429 /
 *     503, e.g. a local route's "503 connection capacity reached") records it (post-merge-review.mts); while it stands
 *     the auto-replay pass (post-merge-review-auto-replay.mts) replays nothing and prints one line naming it and the
 *     next probe. Once the probe is due one replay runs as the probe (re-stamping the outage first); any review that
 *     reaches a verdict clears it. State: `<gate state>/reviewer-outage.json`.
 * Same cadence and semantics on both lanes; each file is written tmp + rename under its own file lock.
 */
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { withFileLockSync } from './file-lock.mts'
import { R305_GEMINI_SPILLOVER_OPUS_RETRY_MS } from './opus-quota-outage.mts'

export type OutageLane = 'proxy' | 'reviewer'
const FILE: Readonly<Record<OutageLane, string>> = {
  proxy: 'review-proxy-outage.json',
  reviewer: 'reviewer-outage.json',
}
const SCHEMA = 'kovo.review-proxy-outage.v1'
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'review-proxy-outage',
  busyCode: 'REVIEW_PROXY_OUTAGE_BUSY',
} as const

export type OutageState =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'outage'
      readonly since: string
      readonly checkedAt: string
      readonly detail: string
    }
  | { readonly kind: 'unreadable'; readonly detail: string }

const outagePath = (stateDir: string, lane: OutageLane) => join(stateDir, FILE[lane])

export function readOutage(stateDir: string, lane: OutageLane): OutageState {
  const file = outagePath(stateDir, lane)
  if (!existsSync(file)) return { kind: 'none' }
  let d: Record<string, unknown>
  try {
    d = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
  } catch (err) {
    return { kind: 'unreadable', detail: (err as Error).message }
  }
  const { schema, since, checkedAt, detail } = d ?? {}
  if (schema !== SCHEMA) return { kind: 'unreadable', detail: 'off-schema' }
  if (typeof since !== 'string' || typeof checkedAt !== 'string' || typeof detail !== 'string')
    return { kind: 'unreadable', detail: 'malformed outage' }
  return { kind: 'outage', since, checkedAt, detail }
}

/**
 * Whether the lane may run now: `use` (no outage, unreadable state, or the probe is due) or `skip` with the note
 * naming the recorded outage and the next probe. `probe` is true when `use` runs as the outage's probe.
 */
export function outageGate(
  lane: OutageLane,
  state: OutageState,
  now: number,
):
  | { readonly kind: 'use'; readonly note: string | null; readonly probe: boolean }
  | { readonly kind: 'skip'; readonly note: string } {
  switch (state.kind) {
    case 'none':
      return { kind: 'use', note: null, probe: false }
    case 'unreadable':
      return {
        kind: 'use',
        note: `${lane}: outage state unreadable (${state.detail}); probing`,
        probe: true,
      }
    case 'outage': {
      const due = Date.parse(state.checkedAt) + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
      if (!(now < due))
        return { kind: 'use', note: `${lane}: outage since ${state.since}; probing`, probe: true }
      const next = new Date(due).toISOString()
      return {
        kind: 'skip',
        note: `${lane}: outage since ${state.since} (${state.detail}) next_probe=${next}`,
      }
    }
    default: {
      const never: never = state
      throw new Error(`unknown proxy outage state ${JSON.stringify(never)}`)
    }
  }
}

/** A lane proved a typed outage (or starts its probe): open it (first) or re-stamp it (the cadence restarts). */
export function recordOutage(
  stateDir: string,
  lane: OutageLane,
  detail: string,
  now: number,
): void {
  const at = new Date(now).toISOString()
  withFileLockSync(
    outagePath(stateDir, lane),
    () => {
      const cur = readOutage(stateDir, lane)
      const since = cur.kind === 'outage' ? cur.since : at
      const doc = { schema: SCHEMA, since, checkedAt: at, detail }
      writeFileAtomic(outagePath(stateDir, lane), `${JSON.stringify(doc, null, 2)}\n`)
    },
    LOCK_OPTS,
  )
}

/** The lane reached a result: the outage (if any) is over. Returns whether one was cleared. */
export function clearOutage(stateDir: string, lane: OutageLane): boolean {
  const file = outagePath(stateDir, lane)
  if (!existsSync(file)) return false
  return withFileLockSync(
    file,
    () => {
      const had = existsSync(file)
      rmSync(file, { force: true })
      return had
    },
    LOCK_OPTS,
  )
}
