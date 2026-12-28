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
import { decodedRequestOf, requestTextOf } from './wire-facts.ts'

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

/**
 * What the numbers of a node say:
 *   - `counted`: at least one is a quantity of its own, so the node is data whatever else in it is zero;
 *   - `zero`: it counts something (a list: every row does), and all of it is zero;
 *   - `uncounted`: neither, so its numbers say nothing about whether it is empty.
 */
type Tally = 'counted' | 'zero' | 'uncounted'

/**
 * A number a label restates (`30` in `0-30 days`, the record's own id, a page size the request sent) is no quantity, and
 * a `1` may be a flag or a first page.
 */
function scalarTallyOf(value: unknown, labels: readonly string[]): Tally {
  const text = typeof value === 'number' || typeof value === 'string' ? String(value).trim() : ''
  const amount = text === '' ? Number.NaN : Math.abs(Number(text))
  if (amount === 0) return 'zero'
  const isLabel = labels.some(label => label.includes(String(amount)))
  return Number.isFinite(amount) && amount !== 1 && !isLabel ? 'counted' : 'uncounted'
}

function tallyOf(node: unknown, labels: readonly string[]): Tally {
  if (node === null || typeof node !== 'object') return scalarTallyOf(node, labels)
  const members: readonly unknown[] = Object.values(node)
  const id = Array.isArray(node) ? null : readOwnExactId(node as Record<string, unknown>)
  const own = members.filter(v => typeof v === 'string' && Number.isNaN(Number(v))) as string[]
  const within = [...labels, ...own, ...(id === null ? [] : [id])]
  const tallies = members.map(member => tallyOf(member, within))
  if (tallies.includes('counted')) return 'counted'
  const isZero = Array.isArray(node)
    ? tallies.length > 0 && tallies.every(tally => tally === 'zero')
    : tallies.includes('zero')
  return isZero ? 'zero' : 'uncounted'
}

/**
 * The one definition of a container any caller may be served without there being data: an empty one, or a list whose
 * rows count only zeros (`[{ id: 1, label: '0-30 days', count: 0 }]`), however those fixed rows are keyed. An ordinary
 * zero column beside a quantity (`{ id, title, amount: 4800, discount: 0 }`) leaves a row data.
 */
const isEmptyView = (node: object, labels: readonly string[]): boolean =>
  Object.keys(node).length === 0 || (Array.isArray(node) && tallyOf(node, labels) === 'zero')

const holdsEmptyView = (node: unknown, labels: readonly string[]): boolean =>
  node !== null &&
  typeof node === 'object' &&
  (isEmptyView(node, labels) || Object.values(node).some(member => holdsEmptyView(member, labels)))

/** A record that states its own primary id and is no empty view; only `contentRecordsOf` makes one. */
interface ContentRecord {
  readonly id: string
  readonly value: object
}

/**
 * The content records under `members`. An empty view inside a record is a side field of it (no tags), unless all
 * the record counts is zero: then it may be the labelled count of that very list (`{ id, name, rows: [], total: 0 }`). One
 * beside a record may be the list the caller asked for, with the record a mere label of it
 * (`{ period: { id, name }, rows: [] }`), so it voids every record of its level.
 */
function contentRecordsOf(
  members: readonly unknown[],
  labels: readonly string[],
): readonly ContentRecord[] {
  const records: ContentRecord[] = []
  let besideEmptyView = false
  const visit = (node: unknown): void => {
    if (node === null || typeof node !== 'object') return
    if (isEmptyView(node, labels)) besideEmptyView = true
    const id = Array.isArray(node) ? null : readOwnExactId(node as Record<string, unknown>)
    if (id === null) Object.values(node).forEach(visit)
    else records.push({ id, value: node })
  }
  members.forEach(visit)
  if (besideEmptyView) return []
  return records.flatMap(record => {
    const inner = contentRecordsOf(Object.values(record.value), labels)
    const isLabel = tallyOf(record.value, labels) === 'zero' && holdsEmptyView(record.value, labels)
    return isLabel ? inner : [record, ...inner]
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
  const labels = [requestTextOf(probe)]
  const describesRecord = (isAddressed: (id: string) => boolean): boolean =>
    contentRecordsOf([json], labels).some(({ id, value }) => {
      const texts = [...(jsonPathLeaves(value)?.values() ?? [])]
      return isAddressed(id) && texts.some(text => text !== id && isNovelText(text))
    })
  // The body states the path id under another name: nothing says which empty view would be that record's own.
  const statesPathId = (id: string): boolean => {
    const values = [...leaves.values()]
    return values.includes(id) && values.some(isNovelText) && !holdsEmptyView(json, labels)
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
