/**
 * Programs a test names without their path, as in `script('fill-workers.mts')` or `` `${dir}/fill-workers.mts` ``. Any code
 * may put the folder in front, so the name alone is the link, to every file of the tree that has it. A name that comes with
 * folders (`lib/fill-workers.mts`) means the files below these folders.
 */
import { readdirSync } from 'node:fs'
import { posix, resolve } from 'node:path'

/** A text that ends in the file name of a program. */
const PROGRAM_RE = /(?:^|\/)[\w@-][\w.@-]*\.(?:[mc]?[jt]s|sh|bash|py)$/
/** The fixed end of a template that starts with something computed: `` `${dir}/lib/x.mts` ``. */
const TEMPLATE_END_RE = /\}\/([\w.@/-]+)`/g

type FilesByName = ReadonlyMap<string, readonly string[]>

/** Every file of the tree at `root` below no `ignoredTop` folder, and the `deleted` ones, by its file name. */
export function filesByName(
  root: string,
  ignoredTop: ReadonlySet<string>,
  deleted: Iterable<string> = [],
): { readonly files: readonly string[]; readonly byName: FilesByName } {
  const files: string[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
      const rel = posix.join(dir, e.name)
      if (e.isFile()) files.push(rel)
      else if (e.isDirectory() && e.name !== 'node_modules' && !ignoredTop.has(rel)) walk(rel)
    }
  }
  walk('')
  return { files, byName: Map.groupBy([...files, ...deleted], f => posix.basename(f)) }
}

/** The ends of the templates in `src` that may name a program. */
export const templateEnds = (src: string): string[] =>
  [...src.matchAll(TEMPLATE_END_RE)].map(m => m[1]!)

/** The files that `text` names: none when it does not end like a program. */
export function programsNamed(byName: FilesByName, text: string): readonly string[] {
  if (!PROGRAM_RE.test(text)) return []
  const path = text.replace(/^(?:\.{0,2}\/)+/, '')
  const files = byName.get(posix.basename(path)) ?? []
  return path.includes('/') ? files.filter(f => `/${f}`.endsWith(`/${path}`)) : files
}
