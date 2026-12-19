/**
 * Content-hash parse cache + memoized local specifier resolution for `scripts/check-unwired.ts` (TS-3).
 *
 * `extractFileFacts` is the AST walk that used to live in check-unwired; it records module targets as raw
 * specifier strings, so its output depends only on (file basename, text, which relative specifiers resolve).
 * Entries are content-addressed under `${XDG_CACHE_HOME:-~/.cache}/kovo/check-unwired-parse/<version>/` and
 * shared by every worktree on the host:
 *   - key = SHA-256(basename, script kind, text); version = schema + TypeScript version + SHA-256 of this file,
 *     so any extractor edit or TS upgrade invalidates every entry;
 *   - each entry stores the resolvedness vector of its relative specifiers; a mismatch on load (a sibling file was
 *     added/removed) is a miss, never a stale hit;
 *   - writes are atomic (tmp + rename); unreadable / malformed / key-mismatched entries are discarded and re-parsed
 *     (fail closed), with one aggregated stderr line per run;
 *   - the cache root is bounded by {@link UNWIRED_PARSE_CACHE_MAX_BYTES} (physical disk ceiling) via O(1) tracked
 *     per-version byte counters (`unwired-parse-cache-ceiling.ts`, no per-run directory walk): over the ceiling,
 *     stale cache-version directories go first, then the running version; every removal is reported on stderr.
 * Cold and warm runs share one hydrate path, so `check-unwired --json` output is identical either way.
 */
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, posix, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { enforceParseCacheCeiling } from './unwired-parse-cache-ceiling.ts'

/** Physical disk ceiling for the shared host parse cache (all versions); exceeded => stale, then current, reset. */
export const UNWIRED_PARSE_CACHE_MAX_BYTES = 512 * 1024 * 1024

const CACHE_SCHEMA = 's1'

export function toRelPosix(rootDir: string, absPath: string): string {
  const rel = relative(rootDir, absPath)
  return sep === '/' ? rel : rel.split(sep).join(posix.sep)
}

function resolveLocalSpecifier(rootDir: string, fromRel: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null
  const baseAbs = resolve(rootDir, dirname(fromRel), spec)
  const candidates = [
    baseAbs,
    `${baseAbs}.ts`,
    `${baseAbs}.tsx`,
    `${baseAbs}.mts`,
    join(baseAbs, 'index.ts'),
    join(baseAbs, 'index.tsx'),
  ]
  if (spec.endsWith('.js') || spec.endsWith('.jsx')) {
    const stem = baseAbs.slice(0, -3)
    candidates.unshift(`${stem}.ts`, `${stem}.tsx`)
  }
  for (const cand of candidates) {
    if (existsSync(cand) && statSync(cand).isFile()) {
      return toRelPosix(rootDir, cand)
    }
  }
  return null
}

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
}

function hasDefaultModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword))
}

export interface ParsedFileInfo {
  relPath: string
  isTest: boolean
  isEntrypoint: boolean
  /** Runtime (value-level) module dependencies (for cycle detection). */
  runtimeDeps: Set<string>
  /** Value symbols declared and exported directly by this file. */
  declaredValueExports: Set<string>
  /** Local value identifiers declared in this file (used to distinguish local exports vs re-exports). */
  localValueDecls: Set<string>
  /** Named imports: localName -> { from, importedName } (non-type-only). */
  namedImports: Map<string, { from: string; importedName: string }>
  /** Namespace imports: localName -> from (non-type-only). */
  namespaceImports: Map<string, string>
  /** Direct re-exports: exportedName -> { from, importedName }. */
  reexports: Map<string, { from: string; importedName: string }>
  /** Star re-exports: target files. */
  starReexports: Set<string>
  /** Side-effect imports (`import './x.ts'`). */
  sideEffectImports: Set<string>
  /** Exported local aliases (`export { local as exported }` without `from`). */
  localExportAliases: Map<string, string>
  /** Identifiers referenced in non-import / non-export-specifier executable code. */
  usedIdentifiers: Set<string>
  /** Declared value exports referenced by a DIFFERENT top-level statement in the same file. */
  sameFileCallers: Set<string>
  /** Property accesses on namespace imports: nsLocalName -> Set<propName>. */
  namespaceProps: Map<string, Set<string>>
  /** Namespace imports used as whole values (e.g. passed to a function, spread, etc.). */
  wholeNamespacesUsed: Set<string>
  /** Per-symbol value references inside its declaring top-level statement (for reachability BFS). */
  symbolInternalRefs: Map<string, Set<string>>
  /** Identifiers referenced by eager top-level module-init statements (run on module load). */
  moduleInitRefs: Set<string>
  /** Namespace re-exports (`export * as ns from './x'`): exportedNsName -> targetFile. */
  namespaceReexports: Map<string, string>
  /** Local modules loaded via string-literal dynamic `import('./x')` (lazy RPC / worker entries; not cycle edges). */
  dynamicImportDeps: Set<string>
  /** Local modules referenced only via type-only imports/re-exports (erased at runtime; prod-only file liveness). */
  typeOnlyDeps: Set<string>
}

/** Exact-path production entrypoint files (resolved through move-ledger aliases). */

function collectBindingNames(name: ts.BindingName, out: Set<string>): void {
  if (ts.isIdentifier(name)) {
    out.add(name.text)
    return
  }
  for (const el of name.elements) {
    if (ts.isBindingElement(el)) collectBindingNames(el.name, out)
  }
}

/**
 * Pure AST fact extraction. Module targets are recorded as the raw specifier text (`resolveSpec` only decides
 * whether a specifier resolves); {@link hydrate} maps them onto repo-relative paths, so the result is a function of
 * (basename, text, resolvedness vector) and safe to cache by content hash.
 */
function extractFileFacts(
  relPath: string,
  text: string,
  resolveSpec: (spec: string) => string | null,
): ParsedFileInfo {
  const kind = relPath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const sf = ts.createSourceFile(relPath, text, ts.ScriptTarget.Latest, true, kind)

  const info: ParsedFileInfo = {
    relPath,
    isTest: false,
    isEntrypoint: false,
    runtimeDeps: new Set(),
    declaredValueExports: new Set(),
    localValueDecls: new Set(),
    namedImports: new Map(),
    namespaceImports: new Map(),
    reexports: new Map(),
    starReexports: new Set(),
    sideEffectImports: new Set(),
    localExportAliases: new Map(),
    usedIdentifiers: new Set(),
    sameFileCallers: new Set(),
    namespaceProps: new Map(),
    wholeNamespacesUsed: new Set(),
    symbolInternalRefs: new Map(),
    moduleInitRefs: new Set(),
    namespaceReexports: new Map(),
    dynamicImportDeps: new Set(),
    typeOnlyDeps: new Set(),
  }

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const target = resolveSpec(stmt.moduleSpecifier.text)
      if (!target) continue
      const ic = stmt.importClause
      if (!ic) {
        info.runtimeDeps.add(target)
        info.sideEffectImports.add(target)
        continue
      }
      if (ic.isTypeOnly) {
        info.typeOnlyDeps.add(target)
        continue
      }
      let hasRuntime = false
      if (ic.name) {
        hasRuntime = true
        info.namedImports.set(ic.name.text, { from: target, importedName: 'default' })
      }
      if (ic.namedBindings) {
        if (ts.isNamespaceImport(ic.namedBindings)) {
          hasRuntime = true
          info.namespaceImports.set(ic.namedBindings.name.text, target)
        } else {
          for (const el of ic.namedBindings.elements) {
            if (el.isTypeOnly) continue
            hasRuntime = true
            const importedName = el.propertyName ? el.propertyName.text : el.name.text
            info.namedImports.set(el.name.text, { from: target, importedName })
          }
        }
      }
      if (hasRuntime) info.runtimeDeps.add(target)
      else info.typeOnlyDeps.add(target)
      continue
    }

    if (ts.isExportDeclaration(stmt)) {
      if (stmt.isTypeOnly) {
        const spec =
          stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
            ? stmt.moduleSpecifier.text
            : ''
        const target = spec ? resolveSpec(spec) : null
        if (target) info.typeOnlyDeps.add(target)
        continue
      }
      if (stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const target = resolveSpec(stmt.moduleSpecifier.text)
        if (!target) continue
        if (!stmt.exportClause) {
          info.runtimeDeps.add(target)
          info.starReexports.add(target)
        } else if (ts.isNamespaceExport(stmt.exportClause)) {
          info.runtimeDeps.add(target)
          info.declaredValueExports.add(stmt.exportClause.name.text)
          info.namespaceReexports.set(stmt.exportClause.name.text, target)
          info.starReexports.add(target)
        } else {
          let hasRuntime = false
          for (const el of stmt.exportClause.elements) {
            if (el.isTypeOnly) continue
            hasRuntime = true
            const importedName = el.propertyName ? el.propertyName.text : el.name.text
            info.reexports.set(el.name.text, { from: target, importedName })
          }
          if (hasRuntime) info.runtimeDeps.add(target)
          else info.typeOnlyDeps.add(target)
        }
      } else if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue
          const localName = el.propertyName ? el.propertyName.text : el.name.text
          const exportedName = el.name.text
          info.localExportAliases.set(exportedName, localName)
        }
      }
      continue
    }

    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      info.declaredValueExports.add('default')
      continue
    }

    const exported = hasExportModifier(stmt)
    const isDefault = hasDefaultModifier(stmt)
    if (ts.isFunctionDeclaration(stmt) && stmt.body) {
      if (stmt.name) {
        info.localValueDecls.add(stmt.name.text)
        if (exported) info.declaredValueExports.add(isDefault ? 'default' : stmt.name.text)
      } else if (exported && isDefault) {
        info.declaredValueExports.add('default')
      }
    } else if (ts.isClassDeclaration(stmt)) {
      if (stmt.name) {
        info.localValueDecls.add(stmt.name.text)
        if (exported) info.declaredValueExports.add(isDefault ? 'default' : stmt.name.text)
      } else if (exported && isDefault) {
        info.declaredValueExports.add('default')
      }
    } else if (ts.isEnumDeclaration(stmt)) {
      info.localValueDecls.add(stmt.name.text)
      if (exported) info.declaredValueExports.add(stmt.name.text)
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        const names = new Set<string>()
        collectBindingNames(decl.name, names)
        for (const n of names) {
          info.localValueDecls.add(n)
          if (exported) info.declaredValueExports.add(n)
        }
      }
    }
  }

  // Resolve `export { local as exported }` (without `from`):
  // if `local` was imported from another module, treat as a re-export; otherwise if declared locally, a declared value export.
  for (const [exportedName, localName] of info.localExportAliases) {
    const imp = info.namedImports.get(localName)
    if (imp) {
      info.reexports.set(exportedName, imp)
    } else if (info.localValueDecls.has(localName)) {
      info.declaredValueExports.add(exportedName)
    }
  }

  // Collect identifier references outside import/export declarations so we distinguish
  // real runtime usages from pure barrel re-exports, and track cross-statement same-file callers.
  const stmtDeclaredNames = (stmt: ts.Statement): Set<string> => {
    const names = new Set<string>()
    if (
      (ts.isFunctionDeclaration(stmt) ||
        ts.isClassDeclaration(stmt) ||
        ts.isEnumDeclaration(stmt)) &&
      stmt.name
    ) {
      names.add(stmt.name.text)
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) collectBindingNames(decl.name, names)
    }
    return names
  }

  for (const stmt of sf.statements) {
    const ownNames = stmtDeclaredNames(stmt)
    const stmtRefs = new Set<string>()
    const walkUsage = (node: ts.Node) => {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return
      if (ts.isHeritageClause(node)) {
        if (node.token === ts.SyntaxKind.ExtendsKeyword) {
          for (const t of node.types) walkUsage(t.expression)
        }
        return
      }
      if (ts.isTypeNode(node) && !ts.isTypeQueryNode(node)) return
      if (ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) return
      // Recognize destructured dynamic imports (`const { foo } = await import('./mod.ts')`) as
      // wired consumers without adding static module-load cycle edges to `info.runtimeDeps`.
      if (
        ts.isVariableDeclaration(node) &&
        ts.isObjectBindingPattern(node.name) &&
        node.initializer &&
        ts.isAwaitExpression(node.initializer) &&
        ts.isCallExpression(node.initializer.expression) &&
        node.initializer.expression.expression.kind === ts.SyntaxKind.ImportKeyword &&
        node.initializer.expression.arguments.length === 1 &&
        ts.isStringLiteral(node.initializer.expression.arguments[0]!)
      ) {
        const target = resolveSpec(node.initializer.expression.arguments[0]!.text)
        if (target) {
          for (const el of node.name.elements) {
            if (!ts.isIdentifier(el.name)) continue
            const localName = el.name.text
            const importedName =
              el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : localName
            if (!info.namedImports.has(localName)) {
              info.namedImports.set(localName, { from: target, importedName })
            }
          }
        }
      }
      if (
        ts.isPropertyAccessExpression(node) &&
        ts.isIdentifier(node.expression) &&
        info.namespaceImports.has(node.expression.text)
      ) {
        const ns = node.expression.text
        let set = info.namespaceProps.get(ns)
        if (!set) {
          set = new Set()
          info.namespaceProps.set(ns, set)
        }
        set.add(node.name.text)
        return
      }
      if (ts.isIdentifier(node)) {
        const parent = node.parent
        // Skip property names in `{ foo: 1 }` and `obj.foo`
        if (ts.isPropertyAccessExpression(parent) && parent.name === node) return
        if (ts.isPropertyAssignment(parent) && parent.name === node) return
        if (ts.isMethodDeclaration(parent) && parent.name === node) return
        if (ts.isParameter(parent) && parent.name === node) return
        if (ts.isVariableDeclaration(parent) && parent.name === node) return
        if (
          (ts.isFunctionDeclaration(parent) ||
            ts.isClassDeclaration(parent) ||
            ts.isEnumDeclaration(parent)) &&
          parent.name === node
        )
          return
        info.usedIdentifiers.add(node.text)
        stmtRefs.add(node.text)
        if (info.namespaceImports.has(node.text)) {
          info.wholeNamespacesUsed.add(node.text)
        }
      }
      ts.forEachChild(node, walkUsage)
    }
    walkUsage(stmt)
    for (const ref of stmtRefs) {
      if (!ownNames.has(ref) && info.declaredValueExports.has(ref)) {
        info.sameFileCallers.add(ref)
      }
    }

    // Record per-symbol internal references & eager module-init references for reachability walk.
    const recordSymbolRefs = (symName: string, refs: ReadonlySet<string>) => {
      let set = info.symbolInternalRefs.get(symName)
      if (!set) {
        set = new Set()
        info.symbolInternalRefs.set(symName, set)
      }
      for (const r of refs) {
        if (r !== symName) set.add(r)
      }
    }
    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      recordSymbolRefs('default', stmtRefs)
    } else if (ownNames.size > 0) {
      const isDefaultExport = hasExportModifier(stmt) && hasDefaultModifier(stmt)
      for (const symName of ownNames) {
        recordSymbolRefs(symName, stmtRefs)
      }
      if (isDefaultExport) {
        recordSymbolRefs('default', stmtRefs)
      }
      // Variable statements whose initializers execute eagerly (not pure function/arrow defs)
      // also contribute to moduleInitRefs when the module is loaded.
      if (ts.isVariableStatement(stmt)) {
        const allLazyFns = stmt.declarationList.declarations.every(
          d =>
            d.initializer &&
            (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)),
        )
        if (!allLazyFns) {
          for (const ref of stmtRefs) info.moduleInitRefs.add(ref)
        }
      }
    } else if (
      !ts.isImportDeclaration(stmt) &&
      !ts.isExportDeclaration(stmt) &&
      !ts.isInterfaceDeclaration(stmt) &&
      !ts.isTypeAliasDeclaration(stmt) &&
      !(ts.isFunctionDeclaration(stmt) && !stmt.body)
    ) {
      for (const ref of stmtRefs) info.moduleInitRefs.add(ref)
    }
  }

  if (text.includes('import(')) {
    const visitDynamicImports = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const arg = node.arguments[0]
        if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
          const target = resolveSpec(arg.text)
          if (target) info.dynamicImportDeps.add(target)
        }
      }
      ts.forEachChild(node, visitDynamicImports)
    }
    visitDynamicImports(sf)
  }

  return info
}

type Pair = [string, string]
type Triple = [string, string, string]
type Group = [string, string[]]

/** JSON-serializable form of {@link ParsedFileInfo} with module targets left as raw specifiers. */
interface FactsRecord {
  version: string
  key: string
  resolved: string[]
  unresolved: string[]
  runtimeDeps: string[]
  declaredValueExports: string[]
  localValueDecls: string[]
  namedImports: Triple[]
  namespaceImports: Pair[]
  reexports: Triple[]
  starReexports: string[]
  sideEffectImports: string[]
  localExportAliases: Pair[]
  usedIdentifiers: string[]
  sameFileCallers: string[]
  namespaceProps: Group[]
  wholeNamespacesUsed: string[]
  symbolInternalRefs: Group[]
  moduleInitRefs: string[]
  namespaceReexports: Pair[]
  dynamicImportDeps: string[]
  typeOnlyDeps: string[]
}

const STRING_FIELDS = [
  'resolved',
  'unresolved',
  'runtimeDeps',
  'declaredValueExports',
  'localValueDecls',
  'starReexports',
  'sideEffectImports',
  'usedIdentifiers',
  'sameFileCallers',
  'wholeNamespacesUsed',
  'moduleInitRefs',
  'dynamicImportDeps',
  'typeOnlyDeps',
] as const
const TUPLE_FIELDS: ReadonlyArray<readonly [keyof FactsRecord, number]> = [
  ['namedImports', 3],
  ['reexports', 3],
  ['namespaceImports', 2],
  ['localExportAliases', 2],
  ['namespaceReexports', 2],
]
const GROUP_FIELDS = ['namespaceProps', 'symbolInternalRefs'] as const

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string')

function isFactsRecord(v: unknown, version: string, key: string): v is FactsRecord {
  if (!v || typeof v !== 'object') return false
  const r = v as Record<string, unknown>
  if (r.version !== version || r.key !== key) return false
  if (!STRING_FIELDS.every(f => isStrings(r[f]))) return false
  if (
    !TUPLE_FIELDS.every(
      ([f, n]) =>
        Array.isArray(r[f]) && (r[f] as unknown[]).every(t => isStrings(t) && t.length === n),
    )
  ) {
    return false
  }
  return GROUP_FIELDS.every(
    f =>
      Array.isArray(r[f]) &&
      (r[f] as unknown[]).every(
        g => Array.isArray(g) && g.length === 2 && typeof g[0] === 'string' && isStrings(g[1]),
      ),
  )
}

function toRecord(
  info: ParsedFileInfo,
  version: string,
  key: string,
  resolved: string[],
  unresolved: string[],
): FactsRecord {
  return {
    version,
    key,
    resolved,
    unresolved,
    runtimeDeps: [...info.runtimeDeps],
    declaredValueExports: [...info.declaredValueExports],
    localValueDecls: [...info.localValueDecls],
    namedImports: [...info.namedImports].map(([l, i]) => [l, i.from, i.importedName]),
    namespaceImports: [...info.namespaceImports],
    reexports: [...info.reexports].map(([l, i]) => [l, i.from, i.importedName]),
    starReexports: [...info.starReexports],
    sideEffectImports: [...info.sideEffectImports],
    localExportAliases: [...info.localExportAliases],
    usedIdentifiers: [...info.usedIdentifiers],
    sameFileCallers: [...info.sameFileCallers],
    namespaceProps: [...info.namespaceProps].map(([ns, props]) => [ns, [...props]]),
    wholeNamespacesUsed: [...info.wholeNamespacesUsed],
    symbolInternalRefs: [...info.symbolInternalRefs].map(([s, refs]) => [s, [...refs]]),
    moduleInitRefs: [...info.moduleInitRefs],
    namespaceReexports: [...info.namespaceReexports],
    dynamicImportDeps: [...info.dynamicImportDeps],
    typeOnlyDeps: [...info.typeOnlyDeps],
  }
}

/** Single load path for cold and warm runs: maps raw specifiers onto repo-relative targets (order-preserving). */
function hydrate(
  r: FactsRecord,
  relPath: string,
  isTest: boolean,
  isEntrypoint: boolean,
  target: (spec: string) => string,
): ParsedFileInfo {
  const targets = (specs: string[]) => new Set(specs.map(target))
  const imports = (rows: Triple[]) =>
    new Map(
      rows.map(([l, from, importedName]) => [l, { from: target(from), importedName }] as const),
    )
  return {
    relPath,
    isTest,
    isEntrypoint,
    runtimeDeps: targets(r.runtimeDeps),
    declaredValueExports: new Set(r.declaredValueExports),
    localValueDecls: new Set(r.localValueDecls),
    namedImports: imports(r.namedImports),
    namespaceImports: new Map(r.namespaceImports.map(([ns, spec]) => [ns, target(spec)] as const)),
    reexports: imports(r.reexports),
    starReexports: targets(r.starReexports),
    sideEffectImports: targets(r.sideEffectImports),
    localExportAliases: new Map(r.localExportAliases),
    usedIdentifiers: new Set(r.usedIdentifiers),
    sameFileCallers: new Set(r.sameFileCallers),
    namespaceProps: new Map(r.namespaceProps.map(([ns, props]) => [ns, new Set(props)] as const)),
    wholeNamespacesUsed: new Set(r.wholeNamespacesUsed),
    symbolInternalRefs: new Map(
      r.symbolInternalRefs.map(([s, refs]) => [s, new Set(refs)] as const),
    ),
    moduleInitRefs: new Set(r.moduleInitRefs),
    namespaceReexports: new Map(
      r.namespaceReexports.map(([ns, spec]) => [ns, target(spec)] as const),
    ),
    dynamicImportDeps: targets(r.dynamicImportDeps),
    typeOnlyDeps: targets(r.typeOnlyDeps),
  }
}

export interface UnwiredParseCacheStats {
  hits: number
  misses: number
  writes: number
  /** Entries that existed but were unreadable / malformed / key-mismatched (re-parsed, then overwritten). */
  discarded: number
  writeErrors: number
  firstError: string | null
  /** Tracked cache-root bytes when the running version was reset for exceeding the ceiling (null = no reset). */
  resetAtBytes: number | null
  /** Stale cache-version directories removed because the root exceeded the ceiling. */
  staleVersionsRemoved: number
}

export interface UnwiredParser {
  parse(relPath: string, isTest: boolean, isEntrypoint: boolean): ParsedFileInfo
  /** Enforce the disk ceiling, report anomalies on stderr, and return run stats. */
  finish(): UnwiredParseCacheStats
}

export function defaultUnwiredParseCacheDir(): string {
  return join(
    process.env.XDG_CACHE_HOME || join(homedir(), '.cache'),
    'kovo',
    'check-unwired-parse',
  )
}

function sha256(...parts: string[]): string {
  const h = createHash('sha256')
  for (const p of parts) h.update(p).update('\0')
  return h.digest('hex')
}

/**
 * Per-run parser: memoized `resolveLocalSpecifier` (keyed by importing directory + specifier) in front of the
 * content-hash facts cache. All state is scoped to the returned object.
 */
export function createUnwiredParser(
  rootDir: string,
  cacheRoot: string = defaultUnwiredParseCacheDir(),
): UnwiredParser {
  const version = `${CACHE_SCHEMA}-ts${ts.version}-x${sha256(readFileSync(fileURLToPath(import.meta.url), 'utf8')).slice(0, 16)}`
  const versionDir = join(cacheRoot, version)
  const stats: UnwiredParseCacheStats = {
    hits: 0,
    misses: 0,
    writes: 0,
    discarded: 0,
    writeErrors: 0,
    firstError: null,
    resetAtBytes: null,
    staleVersionsRemoved: 0,
  }
  /** Bytes this run wrote into `versionDir` (fed to the O(1) ceiling counter). */
  let bytesWritten = 0
  const noteError = (what: string, err: unknown) => {
    stats.firstError ??= `${what}: ${(err as Error).message}`
  }
  const resolveMemo = new Map<string, string | null>()
  const resolveFrom = (fromRel: string, spec: string): string | null => {
    const memoKey = `${dirname(fromRel)}\0${spec}`
    let hit = resolveMemo.get(memoKey)
    if (hit === undefined) {
      hit = resolveLocalSpecifier(rootDir, fromRel, spec)
      resolveMemo.set(memoKey, hit)
    }
    return hit
  }

  const readEntry = (path: string, key: string): FactsRecord | null => {
    let raw: string
    try {
      raw = readFileSync(path, 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
      stats.discarded += 1
      noteError(`read ${path}`, err)
      return null
    }
    try {
      const parsed: unknown = JSON.parse(raw)
      if (isFactsRecord(parsed, version, key)) return parsed
      stats.discarded += 1
      noteError(`malformed ${path}`, new Error('schema/key mismatch'))
    } catch (err) {
      stats.discarded += 1
      noteError(`parse ${path}`, err)
    }
    return null
  }

  const writeEntry = (path: string, record: FactsRecord) => {
    const tmp = `${path}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`
    try {
      mkdirSync(dirname(path), { recursive: true })
      const body = JSON.stringify(record)
      writeFileSync(tmp, body)
      renameSync(tmp, path)
      stats.writes += 1
      bytesWritten += Buffer.byteLength(body)
    } catch (err) {
      stats.writeErrors += 1
      noteError(`write ${path}`, err)
      rmSync(tmp, { force: true })
    }
  }

  return {
    parse(relPath, isTest, isEntrypoint) {
      const text = readFileSync(join(rootDir, relPath), 'utf8')
      const name = basename(relPath)
      const key = sha256(name, text)
      const entryPath = join(versionDir, key.slice(0, 2), `${key}.json`)
      const target = (spec: string): string => {
        const t = resolveFrom(relPath, spec)
        if (t === null)
          throw new Error(
            `check-unwired parse cache: specifier '${spec}' in ${relPath} no longer resolves`,
          )
        return t
      }
      const cached = readEntry(entryPath, key)
      if (
        cached &&
        cached.resolved.every(s => resolveFrom(relPath, s) !== null) &&
        cached.unresolved.every(s => resolveFrom(relPath, s) === null)
      ) {
        stats.hits += 1
        return hydrate(cached, relPath, isTest, isEntrypoint, target)
      }
      stats.misses += 1
      const resolved = new Set<string>()
      const unresolved = new Set<string>()
      const facts = extractFileFacts(relPath, text, spec => {
        if (!spec.startsWith('.')) return null
        const ok = resolveFrom(relPath, spec) !== null
        ;(ok ? resolved : unresolved).add(spec)
        return ok ? spec : null
      })
      const record = toRecord(facts, version, key, [...resolved], [...unresolved])
      writeEntry(entryPath, record)
      return hydrate(record, relPath, isTest, isEntrypoint, target)
    },
    finish() {
      if (stats.writes > 0) {
        try {
          const ceiling = enforceParseCacheCeiling(
            cacheRoot,
            version,
            bytesWritten,
            UNWIRED_PARSE_CACHE_MAX_BYTES,
          )
          stats.resetAtBytes = ceiling.resetAtBytes
          stats.staleVersionsRemoved = ceiling.staleVersionsRemoved
        } catch (err) {
          stats.writeErrors += 1
          noteError(`ceiling check ${cacheRoot}`, err)
        }
      }
      const removed = stats.resetAtBytes !== null || stats.staleVersionsRemoved > 0
      if (stats.discarded > 0 || stats.writeErrors > 0 || removed) {
        console.error(
          `check-unwired: parse cache ${cacheRoot}: discarded=${stats.discarded} writeErrors=${stats.writeErrors}` +
            (stats.staleVersionsRemoved > 0
              ? ` staleVersionsRemoved=${stats.staleVersionsRemoved}`
              : '') +
            (stats.resetAtBytes !== null
              ? ` reset=${stats.resetAtBytes}B>${UNWIRED_PARSE_CACHE_MAX_BYTES}B`
              : '') +
            (stats.firstError ? ` first=${stats.firstError}` : ''),
        )
      }
      return { ...stats }
    },
  }
}
