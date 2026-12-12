/**
 * Proof Kernel — object addressing of a denied single-object control (`CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE`).
 *
 * A denied `GET /<collection>/<id>` control stands in for a mutating probe on the collection (`/<collection>` or
 * `/<collection>/<one segment>`) only when the probe body addresses that exact object id verbatim, and every sibling
 * slot of the same target list addresses it too. The binding is structural (verbatim id + list shape), never a
 * route-name vocabulary: a filter/predicate without the id, another object id, or a mixed id list never binds.
 */

/** Percent-decoded path segments of an exchange's concrete request target; `null` on a malformed escape. */
export function requestPathSegments(
  pathAndQuery: string | null | undefined,
): readonly string[] | null {
  const path = (pathAndQuery ?? '').split('?')[0]!.split('#')[0]!
  const out: string[] = []
  for (const seg of path.split('/')) {
    if (!seg) continue
    try {
      out.push(decodeURIComponent(seg))
    } catch {
      return null
    }
  }
  return out
}

/** Verbatim object id a single-object request addresses (its last concrete path segment), or `null`. */
export function addressedObjectId(pathAndQuery: string | null | undefined): string | null {
  const segs = requestPathSegments(pathAndQuery)
  const last = segs?.at(-1)
  return last && !/^[:{]/.test(last) ? last : null
}

/** `probeRoute` is the collection of the `<collection>/:id` template `controlRoute`, or one static segment below it. */
export function isCollectionLevelRoute(controlRoute: string, probeRoute: string): boolean {
  if (!controlRoute.endsWith('/:id')) return false
  const collection = controlRoute.slice(0, -'/:id'.length)
  if (!collection) return false
  if (probeRoute === collection) return true
  if (!probeRoute.startsWith(`${collection}/`)) return false
  const rest = probeRoute.slice(collection.length + 1)
  return rest.length > 0 && !rest.includes('/') && rest !== ':id'
}

interface BodyLeaf {
  /** Leaf path with every array index generalized to `*` (the sibling slots of one target list share it). */
  readonly shape: string
  readonly value: string
}

/** Every scalar JSON leaf of `body` (iterative: no recursion depth or count ceiling on host-recorded bodies). */
function bodyLeaves(body: unknown): BodyLeaf[] {
  const leaves: BodyLeaf[] = []
  const stack: Array<readonly [unknown, string]> = [[body, '']]
  while (stack.length > 0) {
    const [value, shape] = stack.pop()!
    if (typeof value === 'string' || typeof value === 'boolean') {
      leaves.push({ shape, value: String(value) })
    } else if (typeof value === 'number') {
      if (Number.isFinite(value)) leaves.push({ shape, value: String(value) })
    } else if (Array.isArray(value)) {
      for (const item of value) stack.push([item, `${shape}[*]`])
    } else if (value !== null && typeof value === 'object') {
      for (const [k, v] of Object.entries(value as Record<string, unknown>))
        stack.push([v, shape ? `${shape}.${k}` : k])
    }
  }
  return leaves
}

function parsedBody(requestJson: unknown): unknown {
  if (typeof requestJson !== 'string') return requestJson
  try {
    return JSON.parse(requestJson) as unknown
  } catch {
    return undefined
  }
}

/**
 * The probe body targets `objectId`: >= 1 scalar leaf equals it verbatim. Unless `siblingTargets` is set (the control
 * contract lets the arms differ in request payload, e.g. a partial-authz batch mixing own and foreign ids), every leaf
 * sharing an addressing slot shape with such a hit equals it too (no other object rides the same target list).
 */
export function bodyTargetsOnlyObject(
  requestJson: unknown,
  objectId: string,
  siblingTargets: 'allowed' | 'forbidden',
): boolean {
  const leaves = bodyLeaves(parsedBody(requestJson))
  const hitShapes = new Set(leaves.filter(l => l.value === objectId).map(l => l.shape))
  if (hitShapes.size === 0) return false
  return (
    siblingTargets === 'allowed' ||
    leaves.every(l => !hitShapes.has(l.shape) || l.value === objectId)
  )
}
