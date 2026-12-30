/**
 * What a recorded field name or path segment refers to: a structural reading of names, never a field wordlist. Pure leaf: it
 * imports nothing.
 */
/** A name without its case or word marks (`projectId` / `project-id` / `project_id`). */
export const foldedName = (name: string): string =>
  name.toLowerCase().replaceAll('_', '').replaceAll('-', '')

/**
 * What an id-keyed JSON leaf refers to, by its own key or by the object holding it: `.data.projectId` and `.project.id`
 * both name `project`. `null`: the key states no reference.
 */
export function referentOf(leafPath: string): string | null {
  const keys = leafPath.split('.').map(key => key.split('#', 1)[0]!)
  const last = keys.at(-1) ?? ''
  if (last.toLowerCase() === 'id' || last.toLowerCase() === '_id')
    return foldedName(keys.at(-2) ?? '') || null
  if (!last.toLowerCase().endsWith('id')) return null
  // The key must mark `id` as its own word (`projectId`, `project_id`), so `paid` and `valid` state no reference.
  const before = last.at(-3)
  const isOwnWord = last.at(-2) === 'I' || before === '_' || before === '-'
  return isOwnWord ? foldedName(last.slice(0, -2)) || null : null
}
