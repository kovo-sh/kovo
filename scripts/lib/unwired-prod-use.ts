/**
 * Syntactic production-use set for the unwired-export ratchet (`scripts/check-unwired.ts`).
 */
import type { ParsedFileInfo } from './unwired-parse-cache.ts'

/**
 * Syntactic production-use set (`<file>::<export>`): named / namespace imports actually used by non-test files
 * outside `deadImporters`, plus entrypoint re-exports, propagated backward across re-export chains.
 */
function computeProdUsed(
  files: Map<string, ParsedFileInfo>,
  deadImporters: ReadonlySet<string>,
): Set<string> {
  const prodUsed = new Set<string>() // key: `${file}::${exportName}`
  const queue: Array<{ file: string; name: string }> = []

  const markProdUsed = (file: string, name: string) => {
    const key = `${file}::${name}`
    if (prodUsed.has(key)) return
    prodUsed.add(key)
    queue.push({ file, name })
  }

  const markAllExportsProdUsed = (file: string) => {
    const info = files.get(file)
    if (!info) return
    for (const exp of info.declaredValueExports) markProdUsed(file, exp)
    for (const exp of info.reexports.keys()) markProdUsed(file, exp)
    for (const starTarget of info.starReexports) markAllExportsProdUsed(starTarget)
  }

  // Seed prodUsed from every live non-test file's real usages (and entrypoint exports).
  for (const info of files.values()) {
    if (info.isTest || deadImporters.has(info.relPath)) continue
    for (const [localName, imp] of info.namedImports) {
      if (info.usedIdentifiers.has(localName)) {
        markProdUsed(imp.from, imp.importedName)
      }
    }
    for (const [nsLocal, target] of info.namespaceImports) {
      if (info.wholeNamespacesUsed.has(nsLocal)) {
        markAllExportsProdUsed(target)
      } else {
        for (const prop of info.namespaceProps.get(nsLocal) ?? []) {
          markProdUsed(target, prop)
        }
      }
    }
    if (info.isEntrypoint) {
      for (const [exp, target] of info.reexports) {
        markProdUsed(info.relPath, exp)
        markProdUsed(target.from, target.importedName)
      }
      for (const starTarget of info.starReexports) {
        markAllExportsProdUsed(starTarget)
      }
    }
  }

  // Propagate backward across re-export chains.
  while (queue.length > 0) {
    const { file, name } = queue.shift()!
    const info = files.get(file)
    if (!info) continue
    const reexp = info.reexports.get(name)
    if (reexp) {
      markProdUsed(reexp.from, reexp.importedName)
    }
    if (!info.declaredValueExports.has(name) && !reexp && info.starReexports.size > 0) {
      for (const starTarget of info.starReexports) {
        markProdUsed(starTarget, name)
      }
    }
  }
  return prodUsed
}

/**
 * `<file>::<export>` keys used by production code. Every non-test file's real usages count, except those made by a
 * `scopePrefix` module that exports values, has no production consumer of its own, and is not loaded for side effects
 * or via dynamic `import()`: such a module is itself unwired, so its imports do not make their targets live. Iterated
 * to a fixpoint so a whole orphan chain (an unwired CLI entry and every primitive reachable only through it) stays
 * visible instead of the baseline being pruned down to the chain's head.
 */
export function computeLiveProdUsed(
  files: Map<string, ParsedFileInfo>,
  scopePrefix: string,
): Set<string> {
  const loadedByNonTest = new Set<string>()
  for (const info of files.values()) {
    if (info.isTest) continue
    for (const dep of info.sideEffectImports) loadedByNonTest.add(dep)
    for (const dep of info.dynamicImportDeps) loadedByNonTest.add(dep)
  }
  const exportsSomething = (info: ParsedFileInfo): boolean =>
    info.declaredValueExports.size > 0 || info.reexports.size > 0 || info.starReexports.size > 0
  const deadCandidate = (info: ParsedFileInfo): boolean =>
    !info.isTest &&
    !info.isEntrypoint &&
    info.relPath.startsWith(scopePrefix) &&
    exportsSomething(info) &&
    !loadedByNonTest.has(info.relPath)
  // Monotone: the dead set only grows as `prodUsed` shrinks, so the loop terminates.
  let deadImporters = new Set<string>()
  let prodUsed = computeProdUsed(files, deadImporters)
  for (;;) {
    const next = new Set<string>()
    for (const info of files.values()) {
      if (!deadCandidate(info)) continue
      const exported = [...info.declaredValueExports, ...info.reexports.keys()]
      if (!exported.some(exp => prodUsed.has(`${info.relPath}::${exp}`))) next.add(info.relPath)
    }
    if (next.size === deadImporters.size) return prodUsed
    deadImporters = next
    prodUsed = computeProdUsed(files, deadImporters)
  }
}
