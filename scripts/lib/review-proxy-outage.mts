/**
 * Recorded quota outage of the non-kernel reviewer's Claude proxy route (scripts/lib/opus-diff-review-remote.mts
 * `proxy`). The proxy is the fallback behind the standard-login routes; a reviewer session on it that answers a typed
 * quota outage (`parseOpusQuotaOutage`: HTTP 429 / 503 API error, never a guess) records it here, and later route
 * plans skip the proxy (noted) until the operator's Opus-outage probe cadence (R305_GEMINI_SPILLOVER_OPUS_RETRY_MS)
 * has passed since the last outage or probe. A probe that reaches a result clears the outage; one that hits the
 * outage again re-stamps it. An unreadable state file never blocks the proxy: the next proxy run is the probe that
 * rewrites it. State: `<gate state>/review-proxy-outage.json`, written tmp + rename under a file lock.
 */
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { withFileLockSync } from './file-lock.mts'
import { R305_GEMINI_SPILLOVER_OPUS_RETRY_MS } from './opus-quota-outage.mts'

const FILE = 'review-proxy-outage.json'
const SCHEMA = 'kovo.review-proxy-outage.v1'
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'review-proxy-outage',
  busyCode: 'REVIEW_PROXY_OUTAGE_BUSY',
} as const

export type ProxyOutageState =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'outage'
      readonly since: string
      readonly checkedAt: string
      readonly detail: string
    }
  | { readonly kind: 'unreadable'; readonly detail: string }

const outagePath = (stateDir: string) => join(stateDir, FILE)

export function readProxyOutage(stateDir: string): ProxyOutageState {
  const file = outagePath(stateDir)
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
 * Whether the route plan may use the proxy now: `use` (no outage, unreadable state, or the probe is due) or `skip`
 * with the plan note naming the recorded outage and the next probe.
 */
export function proxyOutageGate(
  state: ProxyOutageState,
  now: number,
):
  | { readonly kind: 'use'; readonly note: string | null }
  | { readonly kind: 'skip'; readonly note: string } {
  switch (state.kind) {
    case 'none':
      return { kind: 'use', note: null }
    case 'unreadable':
      return { kind: 'use', note: `proxy: outage state unreadable (${state.detail}); probing` }
    case 'outage': {
      const due = Date.parse(state.checkedAt) + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
      if (!(now < due)) return { kind: 'use', note: `proxy: outage since ${state.since}; probing` }
      const next = new Date(due).toISOString()
      return {
        kind: 'skip',
        note: `proxy: outage since ${state.since} (${state.detail}) next_probe=${next}`,
      }
    }
    default: {
      const never: never = state
      throw new Error(`unknown proxy outage state ${JSON.stringify(never)}`)
    }
  }
}

/** A proxy reviewer session proved a quota outage: open it (first) or re-stamp it (the cadence restarts). */
export function recordProxyOutage(stateDir: string, detail: string, now: number): void {
  const at = new Date(now).toISOString()
  withFileLockSync(
    outagePath(stateDir),
    () => {
      const cur = readProxyOutage(stateDir)
      const since = cur.kind === 'outage' ? cur.since : at
      const doc = { schema: SCHEMA, since, checkedAt: at, detail }
      writeFileAtomic(outagePath(stateDir), `${JSON.stringify(doc, null, 2)}\n`)
    },
    LOCK_OPTS,
  )
}

/** A proxy reviewer session reached a result: the outage (if any) is over. Returns whether one was cleared. */
export function clearProxyOutage(stateDir: string): boolean {
  if (!existsSync(outagePath(stateDir))) return false
  return withFileLockSync(
    outagePath(stateDir),
    () => {
      const had = existsSync(outagePath(stateDir))
      rmSync(outagePath(stateDir), { force: true })
      return had
    },
    LOCK_OPTS,
  )
}
