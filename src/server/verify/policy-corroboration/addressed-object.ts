/**
 * How a request addresses its object, and whether a served body is that object. A non-path argument may be a selector the
 * route ignores, and an id-shaped path segment may be a period or a report number: each caller then gets its own, possibly
 * empty, view, and two empty views match. Only an object the body itself identifies tells the two apart. Pure.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { jsonPathLeaves } from '../../kernel/support/response-leaves.ts'
import { tryParseJson } from '../coding-prove/support/json-leaves.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { readOwnExactId } from './exact-id.ts'
import { decodedRequestOf } from './wire-facts.ts'

/**
 *   - `no_free_argument`: no argument outside the path, so nothing the route may ignore;
 *   - `argument_only`: nothing but such arguments names an object;
 *   - `path_record`: they ride along a path ending in an id (`/records/42?format=full`);
 *   - `path_parent`: they ride along a path that goes on after its last id (`/users/42/invoices?page=1`).
 */
type ObjectAddress =
  | { readonly kind: 'no_free_argument' }
  | { readonly kind: 'argument_only' }
  | { readonly kind: 'path_record'; readonly id: string }
  | { readonly kind: 'path_parent'; readonly id: string }

function objectAddressOf(f: KisFact): ObjectAddress {
  const { argSlots } = decodedRequestOf(f)
  if (argSlots.every(({ location }) => location === 'path')) return { kind: 'no_free_argument' }
  const segments = f.path.split('?')[0]!.split('/').filter(Boolean)
  const slot = argSlots.findLast(({ location }) => location === 'path')
  const at = segments.findIndex((_, i) => slot?.name === `path[${i}]`)
  if (at < 0) return { kind: 'argument_only' }
  // Folded like a response leaf.
  const id = segments[at]!.toLowerCase()
  return { kind: at === segments.length - 1 ? 'path_record' : 'path_parent', id }
}

interface IdentifiedRecord {
  readonly id: string
  readonly value: object
}

/**
 * The records under `members` that state their own primary id. An empty member of a record is a side field of it (no
 * tags); one beside a record may be the very list the caller asked for, with the record a mere label of that empty view
 * (`{ period: { id, name }, rows: [] }`), so it voids every record of its level.
 */
function identifiedRecordsOf(members: readonly unknown[]): readonly IdentifiedRecord[] {
  const records: IdentifiedRecord[] = []
  let holdsEmpty = false
  const visit = (node: unknown): void => {
    if (node === null || typeof node !== 'object') return
    const inner = Object.values(node)
    if (inner.length === 0) holdsEmpty = true
    const id = Array.isArray(node) ? null : readOwnExactId(node as Record<string, unknown>)
    if (id === null) inner.forEach(visit)
    else records.push({ id, value: node })
  }
  members.forEach(visit)
  if (holdsEmpty) return []
  return records.flatMap(record => [record, ...identifiedRecordsOf(Object.values(record.value))])
}

const holdsEmptyCollection = (json: unknown): boolean => {
  if (json === null || typeof json !== 'object') return false
  const members = Object.values(json)
  return members.length === 0 || members.some(holdsEmptyCollection)
}

/** A bucket or a column is keyed by a word (`open`, `title`); a row id of any generated kind holds a digit. */
const isRowId = (id: string): boolean => [...id].some(c => c >= '0' && c <= '9')

/**
 * The served body identifies the object the request addresses, so an equal answer to another principal is that object and
 * not a second empty view. `leaves` are the body's folded leaves; `isNovelText` holds for a text only this body shows.
 */
export function servesAddressedObject(
  probe: KisFact,
  leaves: ReadonlyMap<string, string>,
  isNovelText: (value: string) => boolean,
): boolean {
  const address = objectAddressOf(probe)
  const json = probe.responseJson ?? tryParseJson(probe.responseBody)
  const describesRecord = (isAddressed: (id: string) => boolean): boolean =>
    identifiedRecordsOf([json]).some(({ id, value }) => {
      const texts = [...(jsonPathLeaves(value)?.values() ?? [])]
      return isAddressed(id) && texts.some(text => text !== id && isNovelText(text))
    })
  // The body states the path id under another name: nothing says which empty member would be that record's own.
  const statesPathId = (id: string): boolean => {
    const values = [...leaves.values()]
    return values.includes(id) && values.some(isNovelText) && !holdsEmptyCollection(json)
  }
  switch (address.kind) {
    case 'no_free_argument':
      return true
    case 'argument_only':
      return false
    case 'path_record':
      return describesRecord(id => id === address.id) || statesPathId(address.id)
    case 'path_parent':
      return describesRecord(id => id === address.id || isRowId(id)) || statesPathId(address.id)
    default:
      return assertNever(address, 'ObjectAddress')
  }
}
