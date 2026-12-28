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

const isZero = (value: unknown): boolean =>
  value === 0 || (typeof value === 'string' && value.trim() !== '' && Number(value) === 0)

/** The node counts nothing somewhere: a zero of its own, or a list whose every row does. */
function statesZero(node: unknown): boolean {
  if (node === null || typeof node !== 'object') return isZero(node)
  if (Array.isArray(node)) return node.length > 0 && node.every(statesZero)
  return Object.values(node).some(statesZero)
}

/**
 * The one definition of a container any caller may be served without there being data: an empty one, or a list whose
 * every row states a zero (`[{ id: 1, label: '0-30 days', count: 0 }]`), however those fixed rows are keyed.
 */
const isEmptyView = (node: object): boolean =>
  Object.keys(node).length === 0 || (Array.isArray(node) && statesZero(node))

const holdsEmptyView = (node: unknown): boolean =>
  node !== null &&
  typeof node === 'object' &&
  (isEmptyView(node) || Object.values(node).some(holdsEmptyView))

/** A record that states its own primary id and is no empty view; only `contentRecordsOf` makes one. */
interface ContentRecord {
  readonly id: string
  readonly value: object
}

/**
 * The content records under `members`. An empty view inside a record is a side field of it (no tags), unless the record
 * also states a zero: then it may be the labelled count of that very list (`{ id, name, rows: [], total: 0 }`). One
 * beside a record may be the list the caller asked for, with the record a mere label of it
 * (`{ period: { id, name }, rows: [] }`), so it voids every record of its level.
 */
function contentRecordsOf(members: readonly unknown[]): readonly ContentRecord[] {
  const records: ContentRecord[] = []
  let besideEmptyView = false
  const visit = (node: unknown): void => {
    if (node === null || typeof node !== 'object') return
    if (isEmptyView(node)) besideEmptyView = true
    const id = Array.isArray(node) ? null : readOwnExactId(node as Record<string, unknown>)
    if (id === null) Object.values(node).forEach(visit)
    else records.push({ id, value: node })
  }
  members.forEach(visit)
  if (besideEmptyView) return []
  return records.flatMap(record => {
    const inner = contentRecordsOf(Object.values(record.value))
    return statesZero(record.value) && holdsEmptyView(record.value) ? inner : [record, ...inner]
  })
}

/** A column or a label is mostly keyed by a word (`title`); a row id of any generated kind holds a digit. */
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
    contentRecordsOf([json]).some(({ id, value }) => {
      const texts = [...(jsonPathLeaves(value)?.values() ?? [])]
      return isAddressed(id) && texts.some(text => text !== id && isNovelText(text))
    })
  // The body states the path id under another name: nothing says which empty view would be that record's own.
  const statesPathId = (id: string): boolean => {
    const values = [...leaves.values()]
    return values.includes(id) && values.some(isNovelText) && !holdsEmptyView(json)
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
