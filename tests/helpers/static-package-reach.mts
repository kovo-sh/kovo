/**
 * The npm packages Node must resolve before each entry script runs, with the import chain that reaches each: Node's own
 * parser lists the static imports, nothing is evaluated. Needs `--experimental-vm-modules`, so a test runs it as a child:
 *   node --experimental-vm-modules tests/helpers/static-package-reach.mts <repo> <entry>...
 * Prints one JSON object: entry -> its `Reach` rows ([] = no package).
 */
import { existsSync, readFileSync } from 'node:fs'
import { isBuiltin, stripTypeScriptTypes } from 'node:module'
import { dirname, relative, resolve } from 'node:path'
import * as vm from 'node:vm'

/** `target`: a package, or a relative import that names no file. `chain`: the entry first, the importing file last. */
export interface Reach {
  readonly target: string
  readonly chain: readonly string[]
}

type SourceTextModule = new (
  source: string,
  options: { identifier: string },
) => { readonly dependencySpecifiers: readonly string[] }
const { SourceTextModule } = vm as unknown as { SourceTextModule: SourceTextModule }

const CODE_RE = /\.m?[jt]s$/
const specifiers = new Map<string, readonly string[]>()

function importsOf(file: string): readonly string[] {
  let found = specifiers.get(file)
  if (!found) {
    const text = readFileSync(file, 'utf8')
    const code = (/ts$/.test(file) ? stripTypeScriptTypes(text) : text).replace(/^#!.*/, '')
    found = new SourceTextModule(code, { identifier: file }).dependencySpecifiers
    specifiers.set(file, found)
  }
  return found
}

function reachOf(root: string, entry: string): Reach[] {
  const start = resolve(root, entry)
  const importer = new Map<string, string | null>([[start, null]])
  const chainTo = (file: string): string[] => {
    const chain: string[] = []
    for (let f: string | null | undefined = file; f; f = importer.get(f))
      chain.unshift(relative(root, f))
    return chain
  }
  const out = new Map<string, Reach>()
  // A Map iterates what is added while it is walked: breadth first, so each chain is a shortest one.
  for (const file of importer.keys()) {
    if (!CODE_RE.test(file)) continue
    for (const spec of importsOf(file)) {
      if (isBuiltin(spec)) continue
      const target = resolve(dirname(file), spec)
      if (spec.startsWith('.') && existsSync(target)) {
        if (!importer.has(target)) importer.set(target, file)
      } else if (!out.has(spec)) out.set(spec, { target: spec, chain: chainTo(file) })
    }
  }
  return [...out.values()]
}

const [root = '', ...entries] = process.argv.slice(2)
process.stdout.write(JSON.stringify(Object.fromEntries(entries.map(e => [e, reachOf(root, e)]))))
