/**
 * DJ-3 entity-anchored REST action binding (`layer: kernel`; pure, sync, zero-I/O, zero-regex, zero-wordlist): how a
 * small-domain probe on a REST resource binds the owner's readback of the entity it acts on. Replaces CC-R3
 * `restObjectUnbound` (one path): both requests decode as REST, and the probe's target is
 *  - `exact`: the readback's own byte-exact resource key (`exactResourceKey`, the delta's `rest_resource` address);
 *  - `query_command`: the readback's own path with a non-empty query (`POST /x/:id?k=v` beside `GET /x/:id`), the
 *    readback carrying no query; or
 *  - `single_subresource`: the readback's own path plus ONE action segment (`PUT /x/:id/action` beside `GET /x/:id`),
 *    neither carrying a query.
 * A non-exact kind binds only through the server-minted entity handle (`entityHandle`, the create's handle at the
 * entity path): it is the readback path's LAST segment, held exactly once by each path, at the same segment index. So a
 * nested child route (`/x/:id/y/:id2`), another entity's action (`/x/999?k=v` beside `/x/111`), a dot segment or a
 * percent-encoded action (which a server may normalize onto another route) never binds.
 */
import { exactResourceKey } from '../support/resource-identity.ts'
import type { CustodyArm, FactEvidenceProjection } from '../support/typed-outcome.ts'

export type RestActionBindingKind = 'exact' | 'query_command' | 'single_subresource'

export type RestActionBinding =
  | { readonly bound: true; readonly kind: RestActionBindingKind }
  | { readonly bound: false }

const UNBOUND: RestActionBinding = Object.freeze({ bound: false })

/** The raw path and query of a request target (fragment dropped; `query` is `null` when no `?` is present). */
function targetOf(pathAndQuery: string): {
  readonly segments: string[]
  readonly query: string | null
} {
  const raw = pathAndQuery.split('#')[0]!
  const qi = raw.indexOf('?')
  return {
    segments: (qi >= 0 ? raw.slice(0, qi) : raw).split('/'),
    query: qi >= 0 ? raw.slice(qi + 1) : null,
  }
}

/** The single segment index that is exactly `handle` (`null`: none, several, or an empty handle). */
function handleSlot(segments: readonly string[], handle: string): number | null {
  if (handle.length === 0) return null
  const hits = segments.flatMap((s, i) => (s === handle ? [i] : []))
  return hits.length === 1 ? hits[0]! : null
}

/** One literal action segment: non-empty, no dot segment, no percent-encoding (never normalized onto another route). */
const literalAction = (s: string | undefined): boolean =>
  s !== undefined && s.length > 0 && s !== '.' && s !== '..' && !s.includes('%')

/**
 * Whether (and how) the probe `write` binds the owner `readback` of the entity whose server-minted handle is
 * `entityHandle` (module doc). `{ bound: false }`: a non-REST or undecoded request, or another resource.
 */
export function restActionReadbackUnbound(
  p: FactEvidenceProjection,
  write: CustodyArm,
  readback: CustodyArm,
  entityHandle: string,
): RestActionBinding {
  const rest = (arm: CustodyArm): boolean => {
    const op = p.view.decodedOperation(arm.ref)
    return op.ok && op.value.transport === 'rest'
  }
  if (!rest(write) || !rest(readback)) return UNBOUND
  const key = (arm: CustodyArm) => exactResourceKey({ pathAndQuery: arm.fact.pathAndQuery })
  if (key(write) === key(readback)) return Object.freeze({ bound: true, kind: 'exact' })
  const [w, r] = [targetOf(write.fact.pathAndQuery), targetOf(readback.fact.pathAndQuery)]
  const slot = handleSlot(r.segments, entityHandle)
  if (r.query !== null || slot === null || slot !== r.segments.length - 1) return UNBOUND
  if (handleSlot(w.segments, entityHandle) !== slot) return UNBOUND
  const prefix = r.segments.every((s, i) => w.segments[i] === s)
  if (!prefix) return UNBOUND
  if (w.segments.length === r.segments.length)
    return w.query !== null && w.query.length > 0
      ? Object.freeze({ bound: true, kind: 'query_command' })
      : UNBOUND
  return w.query === null &&
    w.segments.length === r.segments.length + 1 &&
    literalAction(w.segments.at(-1))
    ? Object.freeze({ bound: true, kind: 'single_subresource' })
    : UNBOUND
}
