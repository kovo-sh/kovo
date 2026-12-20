/**
 * Per-tree static-analysis program cache (c89 W0-S4a, Move M2 / Edge E5) for in-process static checks.
 *
 * - Content-addressed `ts.SourceFile` cache: key = (git blob oid of the text, path, script kind, checker tree oid,
 *   lockfile sha, compiler version) plus the parse options that change the tree (`languageVersion`,
 *   `impliedNodeFormat`, `jsDocParsingMode`). Numeric `ScriptTarget` and object `CreateSourceFileOptions` (what TS 6
 *   compiler hosts pass) key identically, so neither form circumvents the cache. The path is the absolute file name:
 *   a program writes `fileName` / `path` onto every SourceFile it includes, so two checkouts never share one node.
 *   `checkerTreeOid` names the tsconfig/checker inputs, which also decide binding (`setExternalModuleIndicator`).
 * - One `ts.Program` (hence one `TypeChecker`) per tree: trees share immutable parsed files, never a checker.
 * - LRU over trees, bounded by an estimated-bytes ceiling ({@link STATIC_PROGRAM_CACHE_MAX_BYTES} by default):
 *   past it the least recently used other tree is evicted (its program, then every file no live tree holds), and
 *   each eviction is reported through `onEvict`. A single tree over the ceiling fails closed (throws).
 */
import { createHash } from 'node:crypto'
import { extname, relative, resolve } from 'node:path'
import ts from 'typescript-v6'
import type { PerFileFindingsCache } from './static-check-file-cache.mts'

/** Physical memory ceiling (estimated retained bytes, all trees) for one process on a 60.5 GiB `w3` host. */
export const STATIC_PROGRAM_CACHE_MAX_BYTES = 12 * 1024 * 1024 * 1024

/** Retained heap per UTF-8 source byte, for a parsed+bound AST and again for a program's checker over it. */
const ESTIMATED_HEAP_BYTES_PER_SOURCE_BYTE = 12

/** One checkout: `root` holds the files of git tree `treeOid`; `checkerTreeOid` names its tsconfig/checker inputs. */
export type StaticTree = {
  readonly root: string
  readonly treeOid: string
  readonly checkerTreeOid: string
}

export type ParseTarget = ts.ScriptTarget | ts.CreateSourceFileOptions

export type ProgramCacheEviction = {
  treeOid: string
  root: string
  freedBytes: number
  totalBytes: number
  maxBytes: number
}

export type ProgramCacheStats = {
  /** `bypassed`: parses outside the cache (only when the compiler demands a fresh SourceFile). */
  parse: { hits: number; misses: number; bypassed: number }
  programs: { created: number; reused: number; live: number }
  lru: { bytes: number; maxBytes: number; evictedTrees: number; evictedBytes: number }
}

type ProgramRecipe = {
  readonly reuse: (program: ts.Program) => boolean
  readonly build: () => ts.Program
}

export interface PerTreeProgramCache {
  /** Parsed (parent-linked) SourceFile for `relPath` under `tree.root` with the given text. */
  sourceFile(
    tree: StaticTree,
    relPath: string,
    text: string,
    target: ParseTarget,
    parseStyle?: { readonly label: string; readonly parents: boolean },
  ): ts.SourceFile
  /** The tree's own program over `rootNames` (relative to `tree.root` or absolute); reused while unchanged. */
  program(
    tree: StaticTree,
    rootNames: readonly string[],
    options: ts.CompilerOptions,
    recipe?: ProgramRecipe,
  ): ts.Program
  stats(): ProgramCacheStats
}

/** Shared per-tree context handed to in-process static checks (`main(args, ctx)`); standalone CLIs run without one. */
export type StaticCheckContext = {
  readonly tree: StaticTree
  readonly programs: PerTreeProgramCache
  /**
   * The content-addressed per-file findings store (`static-check-file-cache.mts`) of the rule module at
   * `ruleModuleUrl` (pass `import.meta.url`): a check routes its pure per-file scan through `.findings(..)`.
   */
  readonly findings: (ruleModuleUrl: string) => PerFileFindingsCache
}

/** Git's blob object id (SHA-1 object format) of `text`, so cache keys need no `git` process. */
export function gitBlobOid(text: string): string {
  const body = Buffer.from(text, 'utf8')
  return createHash('sha1').update(`blob ${body.byteLength}\0`).update(body).digest('hex')
}

type AstEntry = { sf: ts.SourceFile; bytes: number; trees: Set<string> }
type ProgramEntry = { value: ts.Program; key: string; bytes: number }
type TreeEntry = { tree: StaticTree; asts: Set<string>; program: ProgramEntry | null }

const estimate = (text: string) =>
  Buffer.byteLength(text, 'utf8') * ESTIMATED_HEAP_BYTES_PER_SOURCE_BYTE

const SCRIPT_KIND_BY_EXTENSION: Readonly<Record<string, ts.ScriptKind>> = {
  '.ts': ts.ScriptKind.TS,
  '.mts': ts.ScriptKind.TS,
  '.cts': ts.ScriptKind.TS,
  '.tsx': ts.ScriptKind.TSX,
  '.js': ts.ScriptKind.JS,
  '.mjs': ts.ScriptKind.JS,
  '.cjs': ts.ScriptKind.JS,
  '.jsx': ts.ScriptKind.JSX,
  '.json': ts.ScriptKind.JSON,
}

/** The compiler's extension -> ScriptKind mapping (unknown extensions parse as TS, as `ts.createSourceFile` does). */
function scriptKindOf(fileName: string): ts.ScriptKind {
  return SCRIPT_KIND_BY_EXTENSION[extname(fileName).toLowerCase()] ?? ts.ScriptKind.TS
}

function parseOptions(target: ParseTarget): ts.CreateSourceFileOptions {
  return typeof target === 'number' ? { languageVersion: target } : target
}

function stableJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  )
}

export function createPerTreeProgramCache(opts: {
  lockfileSha: string
  maxBytes: number
  onEvict: (eviction: ProgramCacheEviction) => void
}): PerTreeProgramCache {
  const { lockfileSha, maxBytes, onEvict } = opts
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1)
    throw new Error(`static-program-cache: maxBytes must be a positive integer (got ${maxBytes})`)
  const asts = new Map<string, AstEntry>()
  /** Insertion order is recency: `touch` re-inserts. */
  const trees = new Map<string, TreeEntry>()
  const stats: ProgramCacheStats = {
    parse: { hits: 0, misses: 0, bypassed: 0 },
    programs: { created: 0, reused: 0, live: 0 },
    lru: { bytes: 0, maxBytes, evictedTrees: 0, evictedBytes: 0 },
  }
  const treeKey = (tree: StaticTree) => `${tree.treeOid}\0${resolve(tree.root)}`

  const touch = (tree: StaticTree): [string, TreeEntry] => {
    const key = treeKey(tree)
    const entry = trees.get(key) ?? { tree, asts: new Set(), program: null }
    if (entry.tree.checkerTreeOid !== tree.checkerTreeOid)
      throw new Error(
        `static-program-cache: tree ${tree.treeOid} at ${tree.root} seen with checker trees ` +
          `${entry.tree.checkerTreeOid} and ${tree.checkerTreeOid}`,
      )
    trees.delete(key)
    trees.set(key, entry)
    return [key, entry]
  }

  const parse = (
    key: string,
    entry: TreeEntry,
    fileName: string,
    text: string,
    target: ParseTarget,
    { label, parents } = { label: fileName, parents: true },
  ): ts.SourceFile => {
    const options = parseOptions(target)
    const scriptKind = scriptKindOf(fileName)
    const astKey = createHash('sha256')
      .update(
        JSON.stringify([
          gitBlobOid(text),
          fileName,
          label,
          parents,
          scriptKind,
          entry.tree.checkerTreeOid,
          lockfileSha,
          ts.version,
          options.languageVersion,
          options.impliedNodeFormat ?? null,
          options.jsDocParsingMode ?? null,
        ]),
      )
      .digest('hex')
    let ast = asts.get(astKey)
    if (ast) stats.parse.hits += 1
    else {
      stats.parse.misses += 1
      ast = {
        sf: ts.createSourceFile(label, text, options, parents, scriptKind),
        bytes: estimate(text),
        trees: new Set(),
      }
      asts.set(astKey, ast)
      stats.lru.bytes += ast.bytes
    }
    ast.trees.add(key)
    entry.asts.add(astKey)
    return ast.sf
  }

  const evict = (key: string) => {
    const entry = trees.get(key)
    if (!entry) return
    trees.delete(key)
    let freed = entry.program?.bytes ?? 0
    if (entry.program) stats.programs.live -= 1
    for (const astKey of entry.asts) {
      const ast = asts.get(astKey)
      if (!ast) continue
      ast.trees.delete(key)
      if (ast.trees.size === 0) {
        asts.delete(astKey)
        freed += ast.bytes
      }
    }
    stats.lru.bytes -= freed
    stats.lru.evictedTrees += 1
    stats.lru.evictedBytes += freed
    onEvict({
      treeOid: entry.tree.treeOid,
      root: entry.tree.root,
      freedBytes: freed,
      totalBytes: stats.lru.bytes,
      maxBytes,
    })
  }

  const enforceCeiling = (current: string) => {
    while (stats.lru.bytes > maxBytes) {
      const oldest = [...trees.keys()].find(key => key !== current)
      if (oldest === undefined) {
        const over = stats.lru.bytes
        evict(current)
        throw new Error(
          `static-program-cache: one tree needs ~${over}B > ${maxBytes}B (STATIC_PROGRAM_CACHE_MAX_BYTES)`,
        )
      }
      evict(oldest)
    }
  }

  const buildProgram = (
    key: string,
    entry: TreeEntry,
    root: string,
    names: string[],
    options: ts.CompilerOptions,
  ): ts.Program => {
    const host = ts.createCompilerHost(options, true)
    const getSourceFile = host.getSourceFile.bind(host)
    host.getCurrentDirectory = () => root
    host.getSourceFile = (fileName, target, onError, shouldCreateNewSourceFile) => {
      if (shouldCreateNewSourceFile) {
        stats.parse.bypassed += 1
        return getSourceFile(fileName, target, onError, true)
      }
      const absolute = resolve(root, fileName)
      const text = host.readFile(absolute)
      if (text === undefined) {
        onError?.(`static-program-cache: cannot read ${relative(root, absolute)}`)
        return undefined
      }
      return parse(key, entry, absolute, text, target)
    }
    return ts.createProgram({ rootNames: names, options, host, oldProgram: entry.program?.value })
  }

  return {
    sourceFile(tree, relPath, text, target, parseStyle) {
      const [key, entry] = touch(tree)
      const sf = parse(key, entry, resolve(tree.root, relPath), text, target, parseStyle)
      enforceCeiling(key)
      return sf
    },
    program(tree, rootNames, options, recipe) {
      const [key, entry] = touch(tree)
      const root = resolve(tree.root)
      const names = rootNames.map(name => resolve(root, name))
      const programKey = stableJson([names, options])
      const previous = entry.program
      if (previous?.key === programKey && (!recipe || recipe.reuse(previous.value))) {
        stats.programs.reused += 1
        return previous.value
      }
      const value = recipe ? recipe.build() : buildProgram(key, entry, root, names, options)
      const bytes = value.getSourceFiles().reduce((sum, sf) => sum + estimate(sf.text), 0)
      if (previous) {
        stats.lru.bytes -= previous.bytes
        stats.programs.live -= 1
      }
      entry.program = { value, key: programKey, bytes }
      stats.lru.bytes += bytes
      stats.programs.created += 1
      stats.programs.live += 1
      enforceCeiling(key)
      return value
    },
    stats() {
      return structuredClone(stats)
    },
  }
}
