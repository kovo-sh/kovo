/**
 * Reachability analyses of the unwired-export ratchet (`scripts/check-unwired.ts`): syntactic unwired exports, the
 * production-entrypoint symbol walk (R3-09), and the active-engine module walk (T2).
 */
import { EMPTY_MOVE_LEDGER, expandPathAliases, type PathMoveLedger } from './path-aliases.ts'
import {
  ACTIVE_ENGINE_PRODUCT_SCRIPTS,
  ACTIVE_ENGINE_UNREACHABLE_BASELINE,
  ACTIVE_ENGINE_ZONES,
  aliasSetOf,
  isReachabilityEntrypoint,
  LEGACY_ENGINE_MODULES,
  PRODUCTION_ENTRYPOINT_FILES,
  REACHABILITY_ENTRYPOINT_FILES,
  REACHABILITY_ROOT_SYMBOLS,
  TEST_FILE_RE,
  type ActiveEngineReachabilitySummary,
  type ActiveEngineUnreachableModule,
  type ActiveEngineUnreachableReason,
  type ReachabilitySummary,
  type UnwiredExportFinding,
} from './unwired-model.ts'
import type { ParsedFileInfo } from './unwired-parse-cache.ts'
import { computeLiveProdUsed } from './unwired-prod-use.ts'

export function analyzeUnwiredExports(
  files: Map<string, ParsedFileInfo>,
  scopePrefix = 'src/server/',
): {
  totalServerValueExports: number
  wiredKeys: Set<string>
  ownModuleUsedKeys: Set<string>
  unwired: UnwiredExportFinding[]
  testImportersByKey: Map<string, Set<string>>
} {
  const prodUsed = computeLiveProdUsed(files, scopePrefix)

  // Collect test importers (also resolving through re-exports).
  const testImportersByKey = new Map<string, Set<string>>()
  const recordTestUse = (
    file: string,
    name: string,
    testFile: string,
    seen = new Set<string>(),
  ) => {
    const key = `${file}::${name}`
    if (seen.has(key)) return
    seen.add(key)
    let set = testImportersByKey.get(key)
    if (!set) {
      set = new Set()
      testImportersByKey.set(key, set)
    }
    set.add(testFile)
    const info = files.get(file)
    if (!info) return
    const reexp = info.reexports.get(name)
    if (reexp) recordTestUse(reexp.from, reexp.importedName, testFile, seen)
    if (!info.declaredValueExports.has(name) && !reexp) {
      for (const starTarget of info.starReexports) {
        recordTestUse(starTarget, name, testFile, seen)
      }
    }
  }

  for (const info of files.values()) {
    if (!info.isTest) continue
    for (const [, imp] of info.namedImports) {
      recordTestUse(imp.from, imp.importedName, info.relPath)
    }
    for (const [nsLocal, target] of info.namespaceImports) {
      const targetInfo = files.get(target)
      if (!targetInfo) continue
      if (info.wholeNamespacesUsed.has(nsLocal)) {
        for (const exp of targetInfo.declaredValueExports) recordTestUse(target, exp, info.relPath)
      } else {
        for (const prop of info.namespaceProps.get(nsLocal) ?? [])
          recordTestUse(target, prop, info.relPath)
      }
    }
  }

  const wiredKeys = new Set<string>()
  const ownModuleUsedKeys = new Set<string>()
  const unwired: UnwiredExportFinding[] = []
  let totalServerValueExports = 0

  const serverFiles = [...files.values()]
    .filter(f => f.relPath.startsWith(scopePrefix) && !f.isTest)
    .sort((a, b) => a.relPath.localeCompare(b.relPath))

  for (const info of serverFiles) {
    const moduleHasProdConsumer =
      [...info.declaredValueExports].some(exp => prodUsed.has(`${info.relPath}::${exp}`)) ||
      [...info.reexports.keys()].some(exp => prodUsed.has(`${info.relPath}::${exp}`))
    for (const sym of [...info.declaredValueExports].sort()) {
      totalServerValueExports += 1
      const key = `${info.relPath}::${sym}`

      const usedInternallyInModule = moduleHasProdConsumer && info.sameFileCallers.has(sym)
      if (prodUsed.has(key)) {
        wiredKeys.add(key)
      } else if (usedInternallyInModule) {
        // Own-module-only noise filter (R2-03): exported symbol is called internally inside a
        // production-consumed module, so it is live code rather than a cross-module dead primitive.
        ownModuleUsedKeys.add(key)
      } else {
        const testImporters = [...(testImportersByKey.get(key) ?? [])].sort()
        unwired.push({
          key,
          file: info.relPath,
          symbol: sym,
          kind: testImporters.length > 0 ? 'test_only' : 'unreferenced',
          usedInternallyInModule: false,
          testImporters,
        })
      }
    }
  }

  return { totalServerValueExports, wiredKeys, ownModuleUsedKeys, unwired, testImportersByKey }
}

/**
 * Production-entrypoint value-reference reachability walk (R3-09).
 *
 * Unlike syntactic `prodUsed` (which counts imports from any non-test file, even dead modules,
 * and filters out `usedInternallyInModule` even when the caller itself is dead), this performs
 * a symbol-level BFS rooted strictly at declared production entrypoints (`src/server.ts`,
 * `src/actions.ts`, `src/routes/**`, `src/router.tsx`, `src/client.tsx`, `worker/**`,
 * `scripts/**`, `tools/**`, plus `REACHABILITY_ROOT_SYMBOLS` such as `src/server/execution.ts::Execution`; every
 * hard-coded root resolves through move-ledger aliases).
 *
 * Classifies every declared value export in `src/server/**` into exactly one of:
 *   - `reachable`: reached via value references / module-init edges from a production entrypoint
 *   - `testOnly`: NOT reachable from production entrypoints, imported by >=1 test file
 *   - `unreachable`: NOT reachable from production entrypoints and NOT imported by any test
 */
export function analyzeProductionReachability(
  files: Map<string, ParsedFileInfo>,
  testImportersByKey: Map<string, Set<string>>,
  ledger: PathMoveLedger = EMPTY_MOVE_LEDGER,
): ReachabilitySummary {
  const entryFiles = aliasSetOf(PRODUCTION_ENTRYPOINT_FILES, ledger)
  const extraEntryFiles = aliasSetOf(REACHABILITY_ENTRYPOINT_FILES, ledger)
  const loadedModules = new Set<string>()
  const reachedSymbols = new Set<string>() // key: `${file}::${symbolName}`
  const symQueue: Array<{ file: string; sym: string }> = []

  const markSymbol = (file: string, sym: string): void => {
    const key = `${file}::${sym}`
    if (reachedSymbols.has(key)) return
    reachedSymbols.add(key)
    symQueue.push({ file, sym })
  }

  const loadModule = (file: string): void => {
    if (loadedModules.has(file)) return
    const info = files.get(file)
    if (!info || info.isTest) return
    loadedModules.add(file)
    for (const ref of info.moduleInitRefs) {
      markSymbol(file, ref)
    }
    for (const sideTarget of info.sideEffectImports) {
      loadModule(sideTarget)
    }
  }

  const markAllExports = (file: string, seen = new Set<string>()): void => {
    if (seen.has(file)) return
    seen.add(file)
    const info = files.get(file)
    if (!info || info.isTest) return
    loadModule(file)
    for (const exp of info.declaredValueExports) markSymbol(file, exp)
    for (const exp of info.reexports.keys()) markSymbol(file, exp)
    for (const starTarget of info.starReexports) markAllExports(starTarget, seen)
  }

  let entrypoints = 0
  for (const info of files.values()) {
    if (!isReachabilityEntrypoint(info.relPath, entryFiles, extraEntryFiles)) continue
    entrypoints += 1
    loadModule(info.relPath)
    for (const exp of info.declaredValueExports) markSymbol(info.relPath, exp)
    for (const exp of info.reexports.keys()) markSymbol(info.relPath, exp)
    for (const starTarget of info.starReexports) markAllExports(starTarget)
  }
  for (const rootKey of REACHABILITY_ROOT_SYMBOLS) {
    const sep = rootKey.indexOf('::')
    const sym = rootKey.slice(sep + 2)
    for (const alias of expandPathAliases(rootKey.slice(0, sep), ledger)) {
      if (!files.has(alias)) continue
      loadModule(alias)
      markSymbol(alias, sym)
    }
  }

  while (symQueue.length > 0) {
    const { file, sym } = symQueue.shift()!
    const info = files.get(file)
    if (!info || info.isTest) continue
    loadModule(file)

    // 1. Named import in `file` -> target module export
    const namedImp = info.namedImports.get(sym)
    if (namedImp) {
      loadModule(namedImp.from)
      markSymbol(namedImp.from, namedImp.importedName)
    }

    // 2. Namespace import in `file` -> accessed props or all exports
    const nsTarget = info.namespaceImports.get(sym)
    if (nsTarget) {
      loadModule(nsTarget)
      if (info.wholeNamespacesUsed.has(sym)) {
        markAllExports(nsTarget)
      } else {
        for (const prop of info.namespaceProps.get(sym) ?? []) {
          markSymbol(nsTarget, prop)
        }
      }
    }

    // 3. Exported local alias (`export { local as exported }`)
    const localAlias = info.localExportAliases.get(sym)
    if (localAlias) {
      markSymbol(file, localAlias)
    }

    // 4. Direct re-export (`export { a as b } from './x'`)
    const reexp = info.reexports.get(sym)
    if (reexp) {
      loadModule(reexp.from)
      markSymbol(reexp.from, reexp.importedName)
    }

    // 5. Namespace re-export (`export * as ns from './x'`)
    const nsReexpTarget = info.namespaceReexports.get(sym)
    if (nsReexpTarget) {
      markAllExports(nsReexpTarget)
    }

    // 6. Star re-export passthrough (`export * from './x'`)
    if (
      !info.declaredValueExports.has(sym) &&
      !reexp &&
      !localAlias &&
      info.starReexports.size > 0
    ) {
      for (const starTarget of info.starReexports) {
        loadModule(starTarget)
        markSymbol(starTarget, sym)
      }
    }

    // 7. Local declaration body references -> follow intra-module call/value edges
    const internalRefs = info.symbolInternalRefs.get(sym)
    if (internalRefs) {
      for (const ref of internalRefs) {
        markSymbol(file, ref)
      }
    }
  }

  let reachable = 0
  const testOnlyKeys: string[] = []
  const unreachableKeys: string[] = []

  const serverFiles = [...files.values()]
    .filter(f => f.relPath.startsWith('src/server/') && !f.isTest)
    .sort((a, b) => a.relPath.localeCompare(b.relPath))

  for (const info of serverFiles) {
    for (const sym of [...info.declaredValueExports].sort()) {
      const key = `${info.relPath}::${sym}`
      if (reachedSymbols.has(key)) {
        reachable += 1
      } else if ((testImportersByKey.get(key)?.size ?? 0) > 0) {
        testOnlyKeys.push(key)
      } else {
        unreachableKeys.push(key)
      }
    }
  }

  return {
    entrypoints,
    reachable,
    testOnly: testOnlyKeys.length,
    unreachable: unreachableKeys.length,
    testOnlyKeys,
    unreachableKeys,
  }
}

const inActiveZone = (relPath: string, zones: readonly string[]): boolean =>
  zones.some(z => (z.endsWith('/') ? relPath.startsWith(z) : relPath === z))

/**
 * T2 active-engine reachability: file-level walk over runtime value imports, re-exports, side-effect imports, and
 * string-literal dynamic imports from PRODUCT entrypoints, never following edges out of a legacy module or a test.
 * Every value-bearing active-zone module the walk misses is classified (`legacy_only` when only a legacy transit
 * reaches it, else by its importers: tests / scripts / none) and compared against the shrink-only baseline.
 */
export function analyzeActiveEngineReachability(
  files: Map<string, ParsedFileInfo>,
  opts: {
    ledger?: PathMoveLedger
    zones?: readonly string[]
    legacyModules?: readonly string[]
    baseline?: readonly string[]
  } = {},
): ActiveEngineReachabilitySummary {
  const ledger = opts.ledger ?? EMPTY_MOVE_LEDGER
  const zones = [...(opts.zones ?? ACTIVE_ENGINE_ZONES)]
  const legacy = aliasSetOf(opts.legacyModules ?? LEGACY_ENGINE_MODULES, ledger)
  const entryFiles = aliasSetOf(PRODUCTION_ENTRYPOINT_FILES, ledger)
  const extraEntryFiles = aliasSetOf(REACHABILITY_ENTRYPOINT_FILES, ledger)
  const productScripts = aliasSetOf(ACTIVE_ENGINE_PRODUCT_SCRIPTS, ledger)
  const isProductRoot = (rel: string): boolean => {
    if (TEST_FILE_RE.test(rel)) return false
    return (
      entryFiles.has(rel) ||
      extraEntryFiles.has(rel) ||
      productScripts.has(rel) ||
      rel.startsWith('src/routes/') ||
      rel.startsWith('worker/')
    )
  }
  const edgesOf = (info: ParsedFileInfo): Iterable<string> => [
    ...info.runtimeDeps,
    ...info.dynamicImportDeps,
  ]

  const walk = (followLegacy: boolean, roots: readonly string[]): Set<string> => {
    const seen = new Set<string>()
    const queue = [...roots]
    while (queue.length > 0) {
      const file = queue.pop()!
      if (seen.has(file)) continue
      const info = files.get(file)
      if (!info || info.isTest) continue
      seen.add(file)
      if (!followLegacy && legacy.has(file)) continue
      for (const dep of edgesOf(info)) if (!seen.has(dep)) queue.push(dep)
    }
    return seen
  }

  const roots = [...files.keys()].filter(isProductRoot).sort()
  const active = walk(false, roots)
  const withLegacy = walk(true, roots)

  const importersOf = new Map<string, Set<string>>()
  for (const info of files.values()) {
    for (const dep of edgesOf(info)) {
      if (!inActiveZone(dep, zones)) continue
      let set = importersOf.get(dep)
      if (!set) importersOf.set(dep, (set = new Set()))
      set.add(info.relPath)
    }
  }

  const candidates = [...files.values()]
    .filter(f => !f.isTest && inActiveZone(f.relPath, zones))
    // Type-only modules carry no runtime value; nothing to wire.
    .filter(
      f =>
        f.declaredValueExports.size > 0 ||
        f.reexports.size > 0 ||
        f.starReexports.size > 0 ||
        f.sideEffectImports.size > 0 ||
        f.moduleInitRefs.size > 0,
    )
    .map(f => f.relPath)
    .sort()
  const unreachable: ActiveEngineUnreachableModule[] = []
  for (const file of candidates) {
    if (active.has(file)) continue
    const importers = [...(importersOf.get(file) ?? [])].sort()
    const reason: ActiveEngineUnreachableReason = withLegacy.has(file)
      ? 'legacy_only'
      : importers.some(i => TEST_FILE_RE.test(i))
        ? 'test_only'
        : importers.some(i => i.startsWith('scripts/'))
          ? 'scripts_only'
          : 'orphan'
    unreachable.push({ file, reason, importers: importers.slice(0, 5) })
  }

  const baselineSet = new Set<string>()
  for (const b of opts.baseline ?? ACTIVE_ENGINE_UNREACHABLE_BASELINE)
    for (const a of expandPathAliases(b, ledger)) baselineSet.add(a)
  const unreachableSet = new Set(unreachable.map(u => u.file))
  const newUnreachable = unreachable.filter(u => !baselineSet.has(u.file))
  const staleBaseline = (opts.baseline ?? ACTIVE_ENGINE_UNREACHABLE_BASELINE)
    .filter(b => !expandPathAliases(b, ledger).some(a => unreachableSet.has(a)))
    .sort()

  return {
    zones,
    legacyModules: [...legacy].sort(),
    entrypoints: roots.length,
    activeModules: candidates.length,
    reachable: candidates.length - unreachable.length,
    unreachable,
    newUnreachable,
    staleBaseline,
  }
}
