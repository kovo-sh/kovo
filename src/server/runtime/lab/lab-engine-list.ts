/**
 * One reader for the list members of an engine inspect document (`layer: runtime`): `.Mounts`, `.Config.Env`, a network
 * endpoint's `Aliases` / `DNSNames`, a port's bindings. Go renders a nil slice as `null` and an omitted one as nothing: both
 * declare none. Anything else that is no array is `malformed`, never "none": an unread mount or name would let a fork share
 * a live volume, or answer for a peer it never cloned.
 */

export type EngineListRead<T> =
  | { readonly kind: 'read'; readonly items: readonly T[] }
  | { readonly kind: 'malformed'; readonly detail: string }

/** The list member `field` of an inspect document, entries as the engine spelled them. */
export function readEngineList(raw: unknown, field: string): EngineListRead<unknown> {
  if (raw === null || raw === undefined) return { kind: 'read', items: [] }
  return Array.isArray(raw)
    ? { kind: 'read', items: raw as readonly unknown[] }
    : { kind: 'malformed', detail: `container engine: ${field} is not an array` }
}

/** The non-empty strings of the string-list member `field`; an entry of another type is `malformed`. */
export function readEngineStrings(raw: unknown, field: string): EngineListRead<string> {
  const list = readEngineList(raw, field)
  if (list.kind === 'malformed') return list
  const items = list.items.filter((s): s is string => typeof s === 'string')
  return items.length === list.items.length
    ? { kind: 'read', items: items.filter(s => s !== '') }
    : { kind: 'malformed', detail: `container engine: ${field} has an entry that is not a string` }
}

/** The items of `read`, for a caller whose contract is to reject on an engine answer it cannot read. */
export function engineItems<T>(read: EngineListRead<T>): readonly T[] {
  if (read.kind === 'malformed') throw new Error(read.detail)
  return read.items
}
