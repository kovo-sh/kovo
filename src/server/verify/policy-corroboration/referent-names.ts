/**
 * What a recorded field name or path segment refers to: a structural reading of names, never a field wordlist. Pure leaf: it
 * imports nothing.
 */
/** A name without its case or word marks (`projectId` / `project-id` / `project_id`). */
export const foldedName = (name: string): string =>
  name.toLowerCase().replaceAll('_', '').replaceAll('-', '')

/** The segments of a recorded path, empty ones kept. It can be the whole request line, and a query names no segment. */
export const pathSegmentsOf = (path: string): readonly string[] => path.split('?', 1)[0]!.split('/')

/** What the key of a JSON or form leaf says about its value. Every name is folded (`foldedName`). */
export type LeafKeyKind =
  /** `id`, `_id`, `ids[]`: an id of the object holding it (`enclosing`), `null` at the root. */
  | { readonly kind: 'bare_id'; readonly enclosing: string | null }
  /** `projectId`, `project_ids`: an id of what the key names. */
  | { readonly kind: 'suffixed_id'; readonly referent: string }
  /** Any other key; `null`: it has no name. */
  | { readonly kind: 'plain'; readonly name: string | null }

const idSuffixLengthOf = (lower: string): number => {
  if (lower.endsWith('ids')) return 3
  return lower.endsWith('id') ? 2 : 0
}

/** Reads the last key of `leafPath`, past an array index (`ids#0`) and the array mark of a form field (`ids[]`). */
export function leafKeyOf(leafPath: string): LeafKeyKind {
  const keys = leafPath.split('.').map(key => {
    const name = key.split('#', 1)[0]!
    return name.endsWith('[]') ? name.slice(0, -2) : name
  })
  const last = keys.at(-1) ?? ''
  const folded = foldedName(last)
  if (folded === 'id' || folded === 'ids')
    return { kind: 'bare_id', enclosing: foldedName(keys.at(-2) ?? '') || null }
  const suffixLength = idSuffixLengthOf(last.toLowerCase())
  if (suffixLength > 0) {
    // The key must mark the suffix as its own word (`projectId`, `project_ids`), so `paid` and `grids` state no reference.
    const stem = last.slice(0, -suffixLength)
    const before = stem.at(-1)
    const isOwnWord = last.at(-suffixLength) === 'I' || before === '_' || before === '-'
    const referent = foldedName(stem)
    if (isOwnWord && referent !== '') return { kind: 'suffixed_id', referent }
  }
  return { kind: 'plain', name: folded || null }
}

/**
 * What an id-keyed JSON leaf refers to, by its own key or by the object holding it: `.data.projectId` and `.project.id`
 * both name `project`. `null`: the key states no reference.
 */
export function referentOf(leafPath: string): string | null {
  const key = leafKeyOf(leafPath)
  if (key.kind === 'bare_id') return key.enclosing
  return key.kind === 'suffixed_id' ? key.referent : null
}

/** The key of `leafPath` holds a list of ids (`tagIds#0`, `label_ids`, `tag_id[]`), not the one id of a single reference. */
export function isIdListKey(leafPath: string): boolean {
  const last = leafPath.split('.').at(-1)!.split('#', 1)[0]!.toLowerCase()
  return leafKeyOf(leafPath).kind !== 'plain' && (last.endsWith('[]') || last.endsWith('ids'))
}
