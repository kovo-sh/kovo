/**
 * Auto-discovered part files of one split test suite (no registry): `<stem>.test.ts` is part 1 and
 * `<stem>-part-<n>.test.ts` part n. Each part runs the round-robin slice `item index % of === index` of the suite's one
 * fixed item list, so every item still runs exactly once across the parts; a missing, duplicate or non-contiguous part
 * fails the suite at load, so a slice can never silently drop.
 */
import { readdirSync } from 'node:fs'
import { basename, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

/** The slice of a split suite one part file owns (0-based `index` of `of` parts). */
export interface FilePart {
  readonly index: number
  readonly of: number
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** The part the calling test file (`import.meta.url`) owns among its sibling `<stem>[-part-<n>].test.ts` files. */
export function discoverFilePart(stem: string, fileUrl: string): FilePart {
  const file = fileURLToPath(fileUrl)
  const re = new RegExp(`^${escapeRe(stem)}(?:-part-(\\d+))?\\.test\\.ts$`)
  const partOf = (name: string): number | null => {
    const m = re.exec(name)
    return m === null ? null : m[1] === undefined ? 1 : Number(m[1])
  }
  const own = partOf(basename(file))
  if (own === null) throw new Error(`${basename(file)} is not a part file of ${stem}`)
  const parts = readdirSync(dirname(file))
    .map(partOf)
    .filter((n): n is number => n !== null)
    .sort((a, b) => a - b)
  if (parts.some((n, i) => n !== i + 1))
    throw new Error(`${stem}: parts must be exactly 1..${parts.length}, found ${parts.join(',')}`)
  return { index: own - 1, of: parts.length }
}

/** The items `part` runs: the round-robin `index % of` subset, in the list's own order. */
export const partItems = <T,>(items: readonly T[], part: FilePart): T[] =>
  items.filter((_, i) => i % part.of === part.index)

/** Suite-name suffix: empty for an unsplit suite, ` (part i/n)` otherwise. */
export const partLabel = (part: FilePart): string =>
  part.of === 1 ? '' : ` (part ${part.index + 1}/${part.of})`
