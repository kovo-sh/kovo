/**
 * Read-only inspect dev-mode actions over `kovo inspect serve`'s `/api/inspect/*` routes (the `SessionQuery` core in
 * `src/server/session-query/`): unclipped session turns, run timeline, counterfactual `why`, and the in-memory overlay.
 *
 * Every action takes an `InspectDevMode` and refuses (`kind: 'disabled'`) unless it is `on`. `on` is only ever built by
 * `parseInspectCapabilities` from a `/api/inspect/capabilities` body that `kovo inspect serve` serves; normal
 * `kovo serve` has no such route (404), so dev mode stays off there with no env flag or toggle to flip it.
 * Requests are plain standard `fetch` GETs; nothing here writes.
 */

/** The only probe that can turn inspect dev mode on. */
const INSPECT_CAPABILITIES_PATH = '/api/inspect/capabilities'
const INSPECT_API_PREFIX = '/api/inspect/'

export type InspectOverlayInfo =
  | { readonly kind: 'none' }
  | { readonly kind: 'overlay'; readonly path: string; readonly keys: readonly string[] }

export interface InspectCapabilities {
  readonly mode: 'inspect-serve'
  readonly readOnly: true
  readonly host: string
  readonly overlay: InspectOverlayInfo
  readonly routes: readonly string[]
}

/** Why dev mode is off: still probing, route absent (normal `kovo serve`), probe failed, or a malformed body. */
export type InspectDevModeOffReason = 'pending' | 'absent' | 'error' | 'invalid'

export type InspectDevMode =
  | { readonly kind: 'off'; readonly reason: InspectDevModeOffReason; readonly detail: string }
  | { readonly kind: 'on'; readonly origin: string; readonly capabilities: InspectCapabilities }

export type InspectRead =
  | { readonly kind: 'ok'; readonly path: string; readonly body: unknown }
  | { readonly kind: 'disabled'; readonly reason: InspectDevModeOffReason }
  | {
      readonly kind: 'missing'
      readonly path: string
      readonly status: number
      readonly body: unknown
    }
  | {
      readonly kind: 'error'
      readonly path: string
      readonly status: number | null
      readonly message: string
    }

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

function parseOverlay(v: unknown): InspectOverlayInfo | null {
  if (!isObject(v)) return null
  if (v.kind === 'none') return { kind: 'none' }
  if (v.kind === 'overlay' && typeof v.path === 'string' && isStringArray(v.keys)) {
    return { kind: 'overlay', path: v.path, keys: v.keys }
  }
  return null
}

/** Accept only the exact `kovo inspect serve` capabilities contract: enabled, read-only, `inspect-serve` mode. */
function parseInspectCapabilities(body: unknown): InspectCapabilities | null {
  if (!isObject(body)) return null
  if (body.enabled !== true || body.mode !== 'inspect-serve' || body.readOnly !== true) return null
  if (typeof body.host !== 'string' || !isStringArray(body.routes)) return null
  const overlay = parseOverlay(body.overlay)
  if (overlay === null) return null
  return { mode: 'inspect-serve', readOnly: true, host: body.host, overlay, routes: body.routes }
}

/**
 * Probe `<origin>/api/inspect/capabilities` once; the sole way to reach `on`. Fails closed: a 404 (normal
 * `kovo serve`), any other status, a network error, or a body that is not the exact capabilities contract stays `off`.
 */
export async function probeInspectDevMode(origin: string): Promise<InspectDevMode> {
  let res: Response
  try {
    res = await fetch(origin + INSPECT_CAPABILITIES_PATH, {
      method: 'GET',
      headers: { accept: 'application/json' },
    })
  } catch (error) {
    return {
      kind: 'off',
      reason: 'error',
      detail: error instanceof Error ? error.message : String(error),
    }
  }
  if (res.status === 404)
    return { kind: 'off', reason: 'absent', detail: `${INSPECT_CAPABILITIES_PATH} returned 404` }
  if (!res.ok)
    return {
      kind: 'off',
      reason: 'error',
      detail: `${INSPECT_CAPABILITIES_PATH} returned ${res.status}`,
    }
  let body: unknown
  try {
    body = await res.json()
  } catch (error) {
    return {
      kind: 'off',
      reason: 'invalid',
      detail: error instanceof Error ? error.message : String(error),
    }
  }
  const capabilities = parseInspectCapabilities(body)
  if (capabilities === null) {
    return {
      kind: 'off',
      reason: 'invalid',
      detail: `${INSPECT_CAPABILITIES_PATH} is not a kovo inspect serve contract`,
    }
  }
  return { kind: 'on', origin, capabilities }
}

/** Canonical inspect path (same encoding as `scripts/lib/inspect-serve.ts` `inspectPath`). */
const pathOf = (...segments: readonly string[]): string =>
  INSPECT_API_PREFIX + segments.map(s => encodeURIComponent(s)).join('/')

async function getInspect(mode: InspectDevMode, path: string): Promise<InspectRead> {
  if (mode.kind === 'off') return { kind: 'disabled', reason: mode.reason }
  let res: Response
  try {
    res = await fetch(mode.origin + path, {
      method: 'GET',
      headers: { accept: 'application/json' },
    })
  } catch (error) {
    return {
      kind: 'error',
      path,
      status: null,
      message: error instanceof Error ? error.message : String(error),
    }
  }
  let body: unknown
  try {
    body = await res.json()
  } catch (error) {
    const message = `non-JSON response: ${error instanceof Error ? error.message : String(error)}`
    return { kind: 'error', path, status: res.status, message }
  }
  if (res.ok) return { kind: 'ok', path, body }
  if (res.status === 404) return { kind: 'missing', path, status: res.status, body }
  return { kind: 'error', path, status: res.status, message: JSON.stringify(body) }
}

/** One durable session turn, verbatim (unclipped thinking, text and tool calls). */
export const inspectSessionTurn = (
  mode: InspectDevMode,
  sessionId: string,
  turn: number,
): Promise<InspectRead> => getInspect(mode, pathOf('sessions', sessionId, 'turns', String(turn)))

/** The run's full event timeline. */
export const inspectRunTimeline = (mode: InspectDevMode, runId: string): Promise<InspectRead> =>
  getInspect(mode, pathOf('runs', runId, 'timeline'))

/** Counterfactual `why` over the run's kernel input snapshots. */
export const inspectRunWhy = (mode: InspectDevMode, runId: string): Promise<InspectRead> =>
  getInspect(mode, pathOf('runs', runId, 'why'))

/** The server's in-memory `--overlay` (never persisted); `disabled` when dev mode is off. */
export function inspectOverlay(
  mode: InspectDevMode,
):
  | { readonly kind: 'ok'; readonly overlay: InspectOverlayInfo }
  | { readonly kind: 'disabled'; readonly reason: InspectDevModeOffReason } {
  return mode.kind === 'on'
    ? { kind: 'ok', overlay: mode.capabilities.overlay }
    : { kind: 'disabled', reason: mode.reason }
}
