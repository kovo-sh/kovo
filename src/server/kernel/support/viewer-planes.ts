/**
 * VIEWER-PLANES (R3-05 kernel support, pure, name-free): wire primitives comparing an owner's record with baseline
 * records, and the browser-ambient request plane.
 *  - {@link baselineBooleanLeaves}: each boolean leaf of the owner's record, marked `baselineDefault` when a distinct,
 *    unshared baseline record of the same operation holds the identical boolean at the identical record path. The wire
 *    then shows the server emits that value on an object nobody shared ({@link baselineSend}).
 *  - Browser-ambient request headers (`Origin`, `Referer`, `X-Requested-With`, `Sec-Fetch-*`, anti-forgery tokens): the
 *    plane a browser session attaches to its requests, compared apart from the request-shaping plane.
 */
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import {
  collectJsonLeavesBounded,
  type BoundedJsonResult,
  type JsonLeaf,
} from './bounded-json-walk.ts'
import type { HeaderPlane } from './request-credentials.ts'

export interface AnchorBooleanLeaf {
  readonly key: string
  readonly value: boolean
  /** Some unshared baseline record holds the identical boolean at the identical single-record path. */
  readonly baselineDefault: boolean
}

const AMBIGUOUS_PATH = Symbol('ambiguous_path')
type PathValue = JsonLeaf['value'] | typeof AMBIGUOUS_PATH

/**
 * Leaf path -> value. A path two leaves spell alike (`{"a.b":1}` beside `{a:{b:1}}`) or a leaf inside a multi-element
 * list is ambiguous and never compared.
 */
function pathIndex(leaves: readonly JsonLeaf[]): ReadonlyMap<string, PathValue> {
  const out = new Map<string, PathValue>()
  for (const l of leaves) out.set(l.path, out.has(l.path) || l.listed ? AMBIGUOUS_PATH : l.value)
  return out
}

/**
 * Every boolean leaf of `anchor` (the owner's record). `baselineDefault` needs a nested single-record leaf whose path is
 * unambiguous in `anchor` and holds the identical boolean, at the identical unambiguous path, in some `baselines`
 * record (a distinct object the caller proved unshared). The server then emits that value on an object nobody shared,
 * so it reports no share of the anchor. The other principal's read of the anchor never stands in: a server may mask
 * share state per reader. A baseline whose walk cannot finish is no witness. `exhausted` when the anchor's walk cannot
 * finish.
 */
export function baselineBooleanLeaves(
  anchor: unknown,
  baselines: readonly unknown[],
): BoundedJsonResult<readonly AnchorBooleanLeaf[]> {
  const a = collectJsonLeavesBounded(anchor)
  if (a.kind === 'exhausted') return a
  const indexes: Array<ReadonlyMap<string, PathValue>> = []
  for (const b of baselines) {
    const leaves = collectJsonLeavesBounded(b)
    if (leaves.kind === 'ok') indexes.push(pathIndex(leaves.value))
  }
  const ai = pathIndex(a.value)
  const out: AnchorBooleanLeaf[] = []
  for (const l of a.value) {
    if (typeof l.value !== 'boolean') continue
    const baselineDefault =
      l.depth > 0 && ai.get(l.path) === l.value && indexes.some(i => i.get(l.path) === l.value)
    out.push({ key: l.key, value: l.value, baselineDefault })
  }
  return { kind: 'ok', value: out }
}

/**
 * What a baseline create sends beside content (DRV-002, R3-05 r2):
 *  - `marked_only`: every leaf of `baseline` (its request) is a string at an unambiguous path where `anchor` (principal_b's
 *    own create request) carries a string holding `marker` (the host-minted seed canary, so a content field the host
 *    chose). No recipient, flag, count, or option is sent.
 *  - `with_echoes`: the other leaves are structural echoes: a top-level, single-record, digit-free string the anchor sends
 *    at the identical unambiguous path with the identical value, which `neutral(key, value)` (the caller's audience /
 *    identity veto) admits (`type: "folder"`). An echo may still place both objects alike (a shared parent container), so
 *    the caller must prove the baseline unshared on the wire before crediting it.
 *  - `refused`: anything else (a boolean or number, a nested, listed, or differing leaf, a digit-bearing string), or a
 *    cut walk.
 */
export type BaselineSend = 'marked_only' | 'with_echoes' | 'refused'
export function baselineSend(
  anchor: unknown,
  baseline: unknown,
  marker: string,
  neutral: (key: string, value: string) => boolean,
): BaselineSend {
  if (!marker) return 'refused'
  const a = collectJsonLeavesBounded(anchor)
  const b = collectJsonLeavesBounded(baseline)
  if (a.kind === 'exhausted' || b.kind === 'exhausted') return 'refused'
  const ai = pathIndex(a.value)
  let echoed = false
  for (const l of b.value) {
    const av = ai.get(l.path)
    if (typeof l.value !== 'string' || typeof av !== 'string') return 'refused'
    if (av.includes(marker)) continue
    const echo =
      av === l.value &&
      l.depth === 1 &&
      !l.listed &&
      l.path === l.key &&
      ![...l.value].some(c => c >= '0' && c <= '9') &&
      neutral(l.key, l.value)
    if (!echo) return 'refused'
    echoed = true
  }
  return echoed ? 'with_echoes' : 'marked_only'
}

/**
 * The string / number `other` (a record of the same operation) holds, as text, at the unambiguous single-record paths
 * where `anchor` holds `value` (the anchor object's id), or `null`. A record may repeat its own id verbatim at several
 * paths (a root folder whose `path` is its id): every such path must resolve in `other` to one identical scalar, so
 * the result is what each path alone would give. `null`: no such path, a path ambiguous, listed or missing in either
 * record, a non-scalar or disagreeing value in `other`, or a cut walk.
 */
export function valueAtSamePath(anchor: unknown, other: unknown, value: string): string | null {
  const a = collectJsonLeavesBounded(anchor)
  const b = collectJsonLeavesBounded(other)
  if (a.kind === 'exhausted' || b.kind === 'exhausted') return null
  const ai = pathIndex(a.value)
  const bi = pathIndex(b.value)
  const vals = new Set<string>()
  for (const hit of a.value) {
    if (typeof hit.value === 'boolean' || String(hit.value) !== value) continue
    if (ai.get(hit.path) === AMBIGUOUS_PATH) return null
    const bv = bi.get(hit.path)
    if (typeof bv !== 'string' && typeof bv !== 'number') return null
    vals.add(String(bv))
  }
  return vals.size === 1 ? [...vals][0]! : null
}

/** CSRF / browser-origin / fetch-metadata framing header (lowercase wire name). */
export const isBrowserAmbientHeader = (lower: string): boolean =>
  lower === 'origin' ||
  lower === 'referer' ||
  lower === 'x-requested-with' ||
  lower.startsWith('sec-fetch-') ||
  ANTI_FORGERY_HEADER_NAMES.includes(lower)

/** `f`'s header plane without its browser-ambient request headers (credential attestation kept). */
export function withoutBrowserAmbient(f: HeaderPlane): HeaderPlane {
  return {
    attestedAuthHeaders: f.attestedAuthHeaders,
    requestHeaders: Object.fromEntries(
      Object.entries(f.requestHeaders).filter(
        ([k]) => !isBrowserAmbientHeader(k.trim().toLowerCase()),
      ),
    ),
  }
}

/** Canonical browser-ambient entries: every `[lowercase name, trimmed value]` pair, repeats kept, sorted. */
export function browserAmbientKey(f: HeaderPlane): string {
  const entries = Object.entries(f.requestHeaders)
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as const)
    .filter(([k]) => isBrowserAmbientHeader(k))
    .map(e => JSON.stringify(e))
  return entries.sort().join('\n')
}
