/**
 * Host-internal `kovo.seed` birth custody (`layer: verify`): WHERE a seed create's own response named the id it
 * minted (its custodied `Location` path segment, else a fresh JSON leaf pointer), read by the fresh-object re-anchor
 * (`prove-fresh-object-reanchor.ts`). Never script-visible; zero key-name guessing (the response position alone).
 */
import { createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { requestTargetsOf } from './prove-request-targets.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'

/**
 * Host-internal custody of a `kovo.seed` create's allocated id: the create exchange (the re-anchor window's anchor),
 * the minted id the owner reads address, and where the create's own response named it: its custodied `Location` path
 * segment, else the RFC 6901 pointer of a JSON leaf holding it whose value no earlier round exchange and not the create
 * request itself carried (zero key-name guessing: the response position alone).
 */
export interface FreshSeedBirth {
  readonly createExchangeId: string
  readonly mintedId: string
  readonly locator:
    | { readonly kind: 'fresh_json_leaf'; readonly pointer: string }
    | { readonly kind: 'location_segment'; readonly index: number }
}

/** One JSON scalar leaf (booleans excluded): its RFC 6901 pointer, its object-key path (array indices dropped), text. */
interface SeedJsonLeaf {
  readonly pointer: string
  readonly keys: readonly string[]
  readonly value: string
}

const pointerOf = (path: readonly string[]): string =>
  path.map(k => '/' + k.replaceAll('~', '~0').replaceAll('/', '~1')).join('')

/** The object keys of `path` into `doc` (array indices dropped, so a listing row's `/3/key` reads as `key`). */
function objectKeysOf(doc: unknown, path: readonly string[]): string[] {
  const keys: string[] = []
  let node = doc
  for (const k of path) {
    if (!Array.isArray(node)) keys.push(k)
    node = (node as Record<string, unknown>)[k]
  }
  return keys
}

/** A JSON body's scalar leaves (none for a non-JSON body or one past the registered leaf-depth ceiling). */
export function seedJsonLeavesOf(raw: string | null | undefined): readonly SeedJsonLeaf[] {
  const doc = tryParseJson(raw ?? undefined)
  let leaves: ReturnType<typeof scalarLeaves>
  try {
    leaves = scalarLeaves(doc)
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    return []
  }
  return leaves.flatMap(([path, v]) =>
    typeof v === 'boolean'
      ? []
      : [{ pointer: pointerOf(path), keys: objectKeysOf(doc, path), value: String(v) }],
  )
}

/** Every pointer of a JSON body holding exactly `id` (document order). */
export const seedLeafPointersOf = (raw: string | null | undefined, id: string): string[] =>
  seedJsonLeavesOf(raw).flatMap(l => (l.value === id ? [l.pointer] : []))

/**
 * The create's {@link FreshSeedBirth}, or `null` when it names `id` in no unique custodied place: the ONE custodied
 * `Location` segment equal to `id` (two or more: `null`), else the first JSON leaf pointer holding `id` provided the
 * value is fresh (absent from the create request's targets and from every earlier round exchange's request targets
 * and JSON response leaves). Several fresh pointers are kept as one birth: the re-anchor requires ALL of them to
 * agree on the replay (else it fails closed).
 */
export function freshSeedBirthOf(
  create: RecordedProveExchange,
  earlier: readonly RecordedProveExchange[],
  id: string,
): FreshSeedBirth | null {
  const born = (locator: FreshSeedBirth['locator']): FreshSeedBirth =>
    Object.freeze({ createExchangeId: create.exchangeId, mintedId: id, locator })
  const located = createdLocationDocument(create)
  const at = located?.location.path.flatMap((s, index) => (s === id ? [index] : [])) ?? []
  if (at.length > 1) return null
  if (at.length === 1) return born({ kind: 'location_segment', index: at[0]! })
  const seen = (e: RecordedProveExchange): boolean =>
    requestTargetsOf(e).includes(id) || seedJsonLeavesOf(e.responseBody).some(l => l.value === id)
  if (requestTargetsOf(create).includes(id) || earlier.some(seen)) return null
  const [pointer] = seedLeafPointersOf(create.responseBody, id)
  return pointer === undefined ? null : born({ kind: 'fresh_json_leaf', pointer })
}
