/**
 * Walks over recorded JSON by an explicit stack, never by call recursion: a body nests as deep as its sender made it, and a
 * `RangeError` on one of them would end the review of every lead.
 */

/** The key of a child: `name` is its member name, or `null` for an array position, which most readings drop. */
type ChildKey<K> = (parent: K, name: string | null, at: number) => K

interface Visit<K> {
  readonly key: K
  readonly value: unknown
}

/** Every scalar (`null` included) under `root` with its key, in document order. */
export function jsonScalarsIn<K>(
  root: unknown,
  rootKey: K,
  childKey: ChildKey<K>,
): readonly (readonly [key: K, scalar: unknown])[] {
  const scalars: [K, unknown][] = []
  const stack: Visit<K>[] = [{ key: rootKey, value: root }]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const { key, value } = next
    if (value === null || typeof value !== 'object') {
      scalars.push([key, value])
      continue
    }
    const isList = Array.isArray(value)
    const children = Object.entries(value).map(([name, child], i) => ({
      key: childKey(key, isList ? null : name, i),
      value: child as unknown,
    }))
    for (const child of children.reverse()) stack.push(child)
  }
  return scalars
}

/** A copy of `root` with every scalar replaced by what `map` returns for it and its key. */
export function mapJsonScalars<K>(
  root: unknown,
  rootKey: K,
  childKey: ChildKey<K>,
  map: (scalar: unknown, key: K) => unknown,
): unknown {
  const top: unknown[] = [root]
  const stack: (Visit<K> & { readonly holder: object; readonly name: string })[] = [
    { holder: top, name: '0', key: rootKey, value: root },
  ]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const { holder, name, key, value } = next
    if (value === null || typeof value !== 'object') {
      Reflect.set(holder, name, map(value, key))
      continue
    }
    const isList = Array.isArray(value)
    // A whole copy first: it fixes the member order, and makes even `__proto__` an own member to set.
    const copy: object = isList
      ? [...(value as unknown[])]
      : Object.fromEntries(Object.entries(value))
    Reflect.set(holder, name, copy)
    const children = Object.entries(value).map(([childName, child], i) => ({
      ...{ holder: copy, name: childName, value: child as unknown },
      key: childKey(key, isList ? null : childName, i),
    }))
    for (const child of children.reverse()) stack.push(child)
  }
  return top[0]
}
