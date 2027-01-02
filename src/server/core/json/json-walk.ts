/**
 * The one walk over a JSON tree whose text the app under test chose. It keeps its own stack, so an answer nested many
 * thousand levels deep costs memory in proportion to its length and never overflows the call stack.
 */

export const isContainer = (value: unknown): value is object =>
  value !== null && typeof value === 'object'

/** One open container; `next` indexes its entries. */
interface Frame<At> {
  readonly source: object
  /** `null`: an array, whose keys are its indexes. */
  readonly keys: readonly string[] | null
  readonly length: number
  readonly at: At
  next: number
}

function openFrame<At>(source: object, at: At): Frame<At> {
  const keys = Array.isArray(source) ? null : Object.keys(source)
  return { source, keys, length: keys?.length ?? (source as unknown[]).length, at, next: 0 }
}

/**
 * Visits every entry below `root` in the order of the document. `at` is what the caller holds for the container around an
 * entry; `visit` returns what to hold for the entry's own entries, or `null` to go past them. `leave` runs after the last
 * entry of a container. A cycle throws: it has no end.
 */
export function walkJson<At extends object>(
  root: object,
  at: At,
  visit: (key: string, value: unknown, at: At) => At | null,
  leave: (at: At) => void = () => {},
): void {
  const stack = [openFrame(root, at)]
  const ancestors = new Set([root])
  for (let frame = stack.at(-1); frame; frame = stack.at(-1)) {
    if (frame.next === frame.length) {
      leave(frame.at)
      ancestors.delete(frame.source)
      stack.pop()
      continue
    }
    const index = frame.next++
    // A hole of an array is no entry.
    if (frame.keys === null && !(index in frame.source)) continue
    const key = frame.keys === null ? String(index) : frame.keys[index]!
    const value = (frame.source as Record<string, unknown>)[key]
    const inside = visit(key, value, frame.at)
    if (inside === null || !isContainer(value)) continue
    if (ancestors.has(value)) throw new TypeError('cannot walk a cyclic value')
    ancestors.add(value)
    stack.push(openFrame(value, inside))
  }
}

/** The text of a parsed JSON document, as `JSON.stringify` writes it. That one calls itself once per level. */
export function jsonText(document: unknown): string {
  if (!isContainer(document)) return JSON.stringify(document)
  const parts: string[] = []
  const open = (container: object): { readonly isArray: boolean; isEmpty: boolean } => {
    const isArray = Array.isArray(container)
    parts.push(isArray ? '[' : '{')
    return { isArray, isEmpty: true }
  }
  walkJson(
    document,
    open(document),
    (key, value, around) => {
      if (!around.isEmpty) parts.push(',')
      around.isEmpty = false
      if (!around.isArray) parts.push(JSON.stringify(key), ':')
      if (isContainer(value)) return open(value)
      parts.push(JSON.stringify(value))
      return null
    },
    ({ isArray }) => parts.push(isArray ? ']' : '}'),
  )
  return parts.join('')
}

/**
 * Where a value stands in a document: its key and a link to the place around it. The names of all values, spelled out, can be
 * longer than the document by as much as it is deep, so a name is spelled out only where it is printed.
 */
export interface JsonPlace {
  readonly around: JsonPlace | null
  readonly key: string
}

export const WHOLE_DOCUMENT: JsonPlace = { around: null, key: '' }

/** `items.0.name` */
export function jsonPathOf(place: JsonPlace): string {
  const keys: string[] = []
  for (let at = place; at.around !== null; at = at.around) keys.push(at.key)
  while (keys.at(-1) === '') keys.pop()
  return keys.reverse().join('.')
}

/** Something every place has from its key and from the place around it, worked out once for each place. */
export function forPlaces<T>(
  whole: T,
  inside: (around: T, key: string) => T,
): (place: JsonPlace) => T {
  const known = new WeakMap<JsonPlace, { readonly it: T }>()
  return place => {
    const unknown: JsonPlace[] = []
    let found = whole
    for (let at: JsonPlace | null = place; at !== null && at.around !== null; at = at.around) {
      const before = known.get(at)
      if (before !== undefined) {
        found = before.it
        break
      }
      unknown.push(at)
    }
    for (const at of unknown.reverse()) {
      found = inside(found, at.key)
      known.set(at, { it: found })
    }
    return found
  }
}

/** A number for each place, the same for the same path in any document. */
export function placeNumbers(): (place: JsonPlace) => number {
  const numbers = new Map<string, number>()
  return forPlaces(0, (around, key) => {
    const name = `${around} ${key}`
    const number = numbers.get(name) ?? numbers.size + 1
    numbers.set(name, number)
    return number
  })
}
