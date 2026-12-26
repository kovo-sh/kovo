import { registerHooks } from 'node:module'
import { extname, resolve } from 'node:path'
import ts from 'typescript-v6'

export type CreateSourceFile = typeof ts.createSourceFile

export interface ParseCacheStats {
  requests: number
  parses: number
  hits: number
  /** Parses outside every cache (a script kind its file extension does not imply). */
  bypassed: number
  /** Source bytes (UTF-16 code units) whose trees are currently retained. */
  retainedChars: number
  retainedFiles: number
}

export interface ParseCacheOptions {
  /** Retained-source budget in UTF-16 code units (~bytes); 0 disables retention. Default 16M. */
  maxRetainedChars?: number
  /**
   * Doorkeeper: retain a tree only on the SECOND request for its path, so single-consumer scans
   * (e.g. test-shape over tests/**) never occupy the budget. Default true.
   */
  admitOnRepeat?: boolean
}

interface CacheEntry {
  text: string
  setParentNodes: boolean
  sf: ts.SourceFile
}

export function inferScriptKind(fileName: string, kind: ts.ScriptKind | undefined): ts.ScriptKind {
  if (kind !== undefined && kind !== ts.ScriptKind.Unknown) return kind
  switch (extname(fileName).toLowerCase()) {
    case '.tsx':
      return ts.ScriptKind.TSX
    case '.js':
    case '.mjs':
    case '.cjs':
      return ts.ScriptKind.JS
    case '.jsx':
      return ts.ScriptKind.JSX
    case '.json':
      return ts.ScriptKind.JSON
    default:
      return ts.ScriptKind.TS
  }
}

/**
 * Memoize `ts.createSourceFile` by (resolved path, parse options, script kind), verified by exact
 * text equality. On a hit the shared tree's `fileName` is set to the caller's label so every
 * caller observes exactly the label it asked for (checks run sequentially and synchronously).
 * A numeric target and the TS 6 object form (`CreateSourceFileOptions`) key identically on
 * (`languageVersion`, `impliedNodeFormat`, `jsDocParsingMode`), as the per-tree cache does. Retention is bounded:
 * a tree is admitted only on a repeat request (doorkeeper) and while the retained-source budget
 * lasts; nothing is evicted, so a sequential re-scan of the same set never thrashes.
 */
export function createSourceFileCache(
  realCreate: CreateSourceFile,
  cwd: string,
  options: ParseCacheOptions & { maxRetainedChars: number },
): { createSourceFile: CreateSourceFile; stats: ParseCacheStats; clear: () => void } {
  const maxChars = Math.max(0, options.maxRetainedChars)
  const admitOnRepeat = options.admitOnRepeat ?? true
  const entries = new Map<string, CacheEntry>()
  const seen = new Set<string>()
  const stats: ParseCacheStats = {
    requests: 0,
    parses: 0,
    hits: 0,
    bypassed: 0,
    retainedChars: 0,
    retainedFiles: 0,
  }
  const createSourceFile = ((
    fileName: string,
    sourceText: string,
    languageVersionOrOptions: ts.ScriptTarget | ts.CreateSourceFileOptions,
    setParentNodes?: boolean,
    scriptKind?: ts.ScriptKind,
  ): ts.SourceFile => {
    stats.requests += 1
    const o =
      typeof languageVersionOrOptions === 'number'
        ? { languageVersion: languageVersionOrOptions }
        : languageVersionOrOptions
    const kind = inferScriptKind(fileName, scriptKind)
    const parse = [o.languageVersion, o.impliedNodeFormat ?? '', o.jsDocParsingMode ?? ''].join('/')
    const key = `${resolve(cwd, fileName)}\0${parse}\0${kind}`
    const wantParents = setParentNodes === true
    const hit = entries.get(key)
    if (hit && hit.text === sourceText && (hit.setParentNodes || !wantParents)) {
      stats.hits += 1
      if (hit.sf.fileName !== fileName) hit.sf.fileName = fileName
      return hit.sf
    }
    stats.parses += 1
    const sf = realCreate(fileName, sourceText, languageVersionOrOptions, setParentNodes, kind)
    const firstSeen = !seen.has(key)
    seen.add(key)
    if (hit) {
      // Stale (text changed) or parent-less tree: replace in place within the same budget slot.
      stats.retainedChars += sourceText.length - hit.text.length
      entries.set(key, { text: sourceText, setParentNodes: wantParents, sf })
    } else if (
      !(admitOnRepeat && firstSeen) &&
      stats.retainedChars + sourceText.length <= maxChars
    ) {
      stats.retainedChars += sourceText.length
      stats.retainedFiles += 1
      entries.set(key, { text: sourceText, setParentNodes: wantParents, sf })
    }
    return sf
  }) as CreateSourceFile
  const clear = () => {
    entries.clear()
    seen.clear()
    stats.retainedChars = 0
    stats.retainedFiles = 0
  }
  return { createSourceFile, stats, clear }
}

const SHARED_TS_KEY = Symbol.for('kovo.run-static-checks.typescript')
const SHIM_URL = 'kovo-run-static-checks:typescript'
let hooksInstalled = false

/**
 * Route every subsequent `import ... from 'typescript-v6'` in this process to a shim exposing the real
 * TypeScript API with the supplied cache overrides. Install before loading the consumers of the shim.
 */
export function installSharedTypescript(
  overrides: Partial<Pick<typeof ts, 'createSourceFile' | 'createProgram'>>,
): void {
  const shared = Object.create(Object.getPrototypeOf(ts), {
    ...Object.getOwnPropertyDescriptors(ts),
    ...Object.getOwnPropertyDescriptors(overrides),
  }) as typeof ts
  ;(globalThis as Record<symbol, unknown>)[SHARED_TS_KEY] = shared
  if (hooksInstalled) return
  hooksInstalled = true
  const names = Object.keys(ts).filter(k => k !== 'default' && /^[A-Za-z_$][\w$]*$/.test(k))
  const source =
    `const t = globalThis[Symbol.for(${JSON.stringify(SHARED_TS_KEY.description)})];\n` +
    `export default t;\n` +
    `export { t as 'module.exports' };\n` + // `require()` hands out the same object as `import`, as for the real CJS package
    `export const { ${names.join(', ')} } = t;\n`
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === 'typescript-v6')
        return { url: SHIM_URL, format: 'module', shortCircuit: true }
      return nextResolve(specifier, context)
    },
    load(url, context, nextLoad) {
      if (url === SHIM_URL) return { format: 'module', source, shortCircuit: true }
      return nextLoad(url, context)
    },
  })
}
