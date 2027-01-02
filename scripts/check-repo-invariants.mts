#!/usr/bin/env node
/**
 * Single-pass repo invariants runner (Test-Suite 10x Wave 2A, C4).
 *
 * Repo-wide static guards used to be one `node --test` file each: every one booted Node and walked `src/` /
 * `scripts/` / `tests/` / `worker/` again on every PR. Each such guard is now one auto-discovered module
 * `scripts/static-invariants/<rule>.mts` (zero-contention: `readdirSync` discovery, never a hand-edited import or
 * switch registry) exporting `invariant: RepoInvariant`. This runner loads them all and checks them over ONE
 * shared `RepoInvariantContext`: each top-level root is walked once, each file read once and parsed at most once
 * (`typescript-v6`, which `scripts/run-static-checks.ts` memoizes across every static check of its run), and the
 * resolver config, layer map and move ledger are loaded once. A rule about what a change ADDS compares with
 * `ctx.base()`, the gate's base tree (`scripts/lib/gate-base-tree.mts`), read once for all rules. The part of a rule
 * that reads one file only goes through `ctx.scan()`: a file unchanged since the last run on this machine is not
 * scanned (nor parsed) again.
 *
 * A rule returns violation messages; a throw is a violation too (fail closed), as is a discovery that finds no
 * rule or a module without a well-formed `invariant` export. Every rule carries its own negative control
 * (`fixtures.violating` must fail, `fixtures.clean` must pass), exercised by `tests/check-repo-invariants.test.ts`.
 *
 * Usage:
 *   node scripts/check-repo-invariants.mts                 # every rule over this checkout, exit 0 / 1
 *   node scripts/check-repo-invariants.mts --root <dir>    # another tree (fixture repos)
 *   node scripts/check-repo-invariants.mts --only a,b      # a subset of rule ids (unknown id: exit 2)
 *   node scripts/check-repo-invariants.mts --shard 1/2     # every 2nd discovered rule, from the 1st: parts 1/n .. n/n
 *                                                          # hold every rule once (a part without a rule: exit 1)
 *   node scripts/check-repo-invariants.mts --json          # machine-readable report on stdout
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { createLayerResolver } from './check-layer-boundaries.ts'
import { type BaseTreeLoad, loadBaseTree } from './lib/gate-base-tree.mts'
import { DEFAULT_LAYER_MAP, loadLayerMap, type LayerMap } from './lib/layer-map.ts'
import {
  loadRepoMoveLedger,
  resolveCanonicalPath,
  type PathMoveLedger,
} from './lib/path-aliases.ts'
import {
  type FileCacheMode,
  fileCacheMode,
  type PerFileFindingsCache,
  perFileFindingsCache,
} from './lib/static-check-file-cache.mts'
import { parseStaticCheckShard, type StaticCheckShard } from './lib/static-check-lanes.mts'
import {
  extractSourceFileImports,
  loadResolverConfig,
  resolveImportEdges,
  type ResolvedImportEdge,
  type ResolverConfig,
} from './lib/ts-imports.ts'

const TAG = 'check-repo-invariants'
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const TS_IMPORTS_URL = new URL('./lib/ts-imports.ts', import.meta.url).href
/** The auto-discovered rule directory (one `<rule>.mts` per invariant). */
export const INVARIANTS_DIR = fileURLToPath(new URL('./static-invariants/', import.meta.url))
/** Directory names no walk descends into (dependency trees and VCS metadata are never repo source). */
const UNWALKED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git'])
/** The files `ctx.base()` compares. */
const CODE_FILE = /\.[cm]?[jt]sx?$/

/** A repo tree written file by file (repo-relative posix path -> text): a rule's negative-control fixture. */
export type FixtureFiles = Readonly<Record<string, string>>

export interface LayerView {
  readonly map: LayerMap
  layerOf(rel: string): string | null
}

/**
 * The part of a rule that reads one file. Its JSON-safe result MUST depend only on `rel`, `text` and the code of the
 * rule module; `sourceFile()` is the shared AST of `text`, parsed on the first call.
 */
export type FileScan<T> = (rel: string, text: string, sourceFile: () => ts.SourceFile) => T

/** The one shared, memoized view of a checkout every rule reads through. */
export interface RepoInvariantContext {
  readonly root: string
  /** Text of a repo-relative file; throws when it is absent (a guarded file that vanished fails closed). */
  read(rel: string): string
  exists(rel: string): boolean
  /** Entry names of one directory, sorted (throws when absent). */
  list(dirRel: string): readonly string[]
  /** Every regular file under `dirRel` (repo-relative posix, sorted; throws when absent); one walk per top-level root. */
  files(dirRel: string): readonly string[]
  sourceFile(rel: string): ts.SourceFile
  /**
   * `scan` of one file, served from the per-file store (`scripts/lib/static-check-file-cache.mts`) while the file and the
   * rule's code are unchanged. `ruleModuleUrl` is the `import.meta.url` of the module that holds `scan`; `scanId` names
   * the scan and spells out every fact of another file it reads.
   */
  scan<T>(ruleModuleUrl: string, scanId: string, rel: string, scan: FileScan<T>): T
  /** Move-ledger canonical path of `rel` (`scripts/path-moves.json`; identity for a foreign tree without one). */
  canonical(rel: string): string
  /** Import edges of `rel` resolved against the tree's tsconfig paths. */
  imports(rel: string): readonly ResolvedImportEdge[]
  layers(): LayerView
  /**
   * The gate's base tree over every code file of the repo ({@link CODE_FILE}). `no_base` means the base cannot be read,
   * never that nothing changed: a rule that needs it must report that it could not judge.
   */
  base(): BaseTreeLoad
}

/** Where `ctx.base()` comes from: the checkout's git history, or a fixture's base given as files. */
export type BaseSource =
  | { readonly kind: 'git' }
  | { readonly kind: 'files'; readonly files: FixtureFiles }

export interface RepoInvariant {
  /** Stable id: the module basename. */
  readonly id: string
  /** What the rule pins (printed with its violations). */
  readonly description: string
  /** Violation messages (empty = holds). */
  check(ctx: RepoInvariantContext): readonly string[]
  /**
   * Negative control: `violating` must yield >= 1 violation, `clean` none (`tests/check-repo-invariants.test.ts`).
   * `base` is the base tree both are compared with; without it every file is new.
   */
  readonly fixtures: {
    readonly clean: FixtureFiles
    readonly violating: FixtureFiles
    readonly base?: FixtureFiles
  }
}

export interface RuleResult {
  readonly id: string
  readonly violations: readonly string[]
  readonly ms: number
}

export interface InvariantsReport {
  readonly ok: boolean
  readonly root: string
  readonly rules: readonly RuleResult[]
  readonly ms: number
}

function once<T>(make: () => T): () => T {
  let value: { readonly v: T } | null = null
  return () => (value ??= { v: make() }).v
}

/** The one parse of a repo file. Its source text is part of every scan's key, so an edit here drops the stored scans. */
function parseRepoFile(path: string, text: string): ts.SourceFile {
  const kind = path.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  return ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, kind)
}

/** `scans`: this checkout's files go through the per-file store; those of another (fixture) tree are simply scanned. */
export function createRepoContext(
  rootDir: string,
  baseSource: BaseSource = { kind: 'git' },
  scans: FileCacheMode = resolve(rootDir) === REPO_ROOT ? fileCacheMode() : { kind: 'off' },
): RepoInvariantContext {
  const root = resolve(rootDir)
  const stores = new Map<string, PerFileFindingsCache>()
  const texts = new Map<string, string>()
  const parsed = new Map<string, ts.SourceFile>()
  const edges = new Map<string, readonly ResolvedImportEdge[]>()
  const walks = new Map<string, readonly string[]>()
  const ledger = once((): PathMoveLedger => loadRepoMoveLedger(root))
  const resolver = once((): ResolverConfig => loadResolverConfig(root))
  const layers = once((): LayerView => {
    const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
    const { layerOf } = createLayerResolver(map)
    return { map, layerOf }
  })

  const read = (rel: string): string => {
    let text = texts.get(rel)
    if (text === undefined) texts.set(rel, (text = readFileSync(join(root, rel), 'utf8')))
    return text
  }

  const walk = (top: string): readonly string[] => {
    let out = walks.get(top)
    if (out !== undefined) return out
    const acc: string[] = []
    const visit = (dirRel: string): void => {
      for (const e of readdirSync(join(root, dirRel), { withFileTypes: true })) {
        if (UNWALKED_DIRS.has(e.name)) continue
        const rel = `${dirRel}/${e.name}`
        if (e.isDirectory()) visit(rel)
        else if (e.isFile() || (e.isSymbolicLink() && statSync(join(root, rel)).isFile()))
          acc.push(rel)
      }
    }
    visit(top)
    walks.set(top, (out = acc.sort()))
    return out
  }

  const sourceFile = (rel: string): ts.SourceFile => {
    let sf = parsed.get(rel)
    if (sf === undefined) parsed.set(rel, (sf = parseRepoFile(join(root, rel), read(rel))))
    return sf
  }

  const scan = <T,>(url: string, scanId: string, rel: string, run: FileScan<T>): T => {
    let store = stores.get(url)
    if (store === undefined) stores.set(url, (store = perFileFindingsCache(url, scans)))
    return store.findings(`${scanId}\0${parseRepoFile}`, rel, read(rel), (file, text) =>
      run(file, text, () => sourceFile(file)),
    )
  }

  const now = (rel: string): string | null =>
    statSync(join(root, rel), { throwIfNoEntry: false })?.isFile() ? read(rel) : null
  const base = once((): BaseTreeLoad => {
    if (baseSource.kind === 'git')
      return loadBaseTree({
        ...{ cwd: root, dir: '.', env: process.env, now },
        keep: file => CODE_FILE.test(file),
      })
    const files = Object.entries(baseSource.files)
    const old = new Map(files.filter(([rel, text]) => now(rel) !== text))
    const paths = new Set(files.map(([rel]) => rel))
    return { kind: 'ok', base: { commit: 'fixture', why: 'fixture base files', paths, old } }
  })

  return {
    root,
    read,
    exists: rel => existsSync(join(root, rel)),
    list: dirRel => readdirSync(join(root, dirRel)).sort(),
    files: dirRel => {
      if (!existsSync(join(root, dirRel))) throw new Error(`walk root ${dirRel} is absent`)
      const top = dirRel.split('/')[0]!
      const all = walk(top)
      return top === dirRel ? all : all.filter(rel => rel.startsWith(`${dirRel}/`))
    },
    sourceFile,
    scan,
    canonical: rel => resolveCanonicalPath(rel, ledger()),
    imports: rel => {
      let out = edges.get(rel)
      if (out === undefined) {
        // Only the specifiers as written are stored: what they resolve to depends on the other files.
        const raw = scan(TS_IMPORTS_URL, 'imports', rel, (_rel, _text, sf) =>
          extractSourceFileImports(sf()),
        )
        edges.set(rel, (out = resolveImportEdges(raw, rel, resolver())))
      }
      return out
    },
    layers,
    base,
  }
}

function isRepoInvariant(value: unknown, id: string): value is RepoInvariant {
  if (typeof value !== 'object' || value === null) return false
  const v = value as Record<string, unknown>
  const fx = v.fixtures as Record<string, unknown> | undefined
  return (
    v.id === id &&
    typeof v.description === 'string' &&
    typeof v.check === 'function' &&
    typeof fx === 'object' &&
    fx !== null &&
    typeof fx.clean === 'object' &&
    typeof fx.violating === 'object'
  )
}

/** Rule module file names (`*.mts`) in `dir`, sorted by id; an empty directory throws (fail closed). */
export function ruleModuleNames(dir: string): string[] {
  const names = readdirSync(dir)
    .filter(n => n.endsWith('.mts'))
    .sort()
  if (names.length === 0) throw new Error(`${TAG}: no rule modules in ${dir}`)
  return names
}

/** Part `k` of `n` of the sorted rule modules: every n-th name from the k-th; an empty part throws (fail closed). */
export function shardRuleModules(
  names: readonly string[],
  { k, n }: StaticCheckShard,
): readonly string[] {
  const part = names.filter((_, i) => i % n === k - 1)
  if (part.length === 0)
    throw new Error(`${TAG}: part ${k}/${n} holds none of the ${names.length} rule modules`)
  return part
}

/** The well-formed `invariant` export of rule module `name`; a malformed module throws (fail closed). */
export function invariantOf(name: string, mod: { invariant?: unknown }): RepoInvariant {
  const id = name.slice(0, -'.mts'.length)
  if (!isRepoInvariant(mod.invariant, id))
    throw new Error(`${TAG}: ${name} must export \`invariant: RepoInvariant\` with id '${id}'`)
  return mod.invariant
}

/**
 * Every `static-invariants/*.mts` rule (or one part of them), sorted by id. The import site names INVARIANTS_DIR itself (never a
 * caller-supplied directory), so the test-impact graph scopes it to `scripts/static-invariants/` instead of
 * marking this runner opaque for every test that reaches it.
 */
export async function loadInvariants(
  shard: StaticCheckShard = { k: 1, n: 1 },
): Promise<RepoInvariant[]> {
  const out: RepoInvariant[] = []
  for (const name of shardRuleModules(ruleModuleNames(INVARIANTS_DIR), shard))
    out.push(
      invariantOf(
        name,
        (await import(pathToFileURL(join(INVARIANTS_DIR, name)).href)) as { invariant?: unknown },
      ),
    )
  return out
}

export function runInvariants(
  rules: readonly RepoInvariant[],
  ctx: RepoInvariantContext,
): InvariantsReport {
  const started = performance.now()
  const results = rules.map((rule): RuleResult => {
    const t0 = performance.now()
    let violations: readonly string[]
    try {
      violations = rule.check(ctx)
    } catch (err) {
      violations = [`threw: ${err instanceof Error ? err.message : String(err)}`]
    }
    return { id: rule.id, violations, ms: Math.round(performance.now() - t0) }
  })
  return {
    ok: results.every(r => r.violations.length === 0),
    root: ctx.root,
    rules: results,
    ms: Math.round(performance.now() - started),
  }
}

interface CliOptions {
  readonly root: string
  readonly only: ReadonlySet<string> | null
  readonly shard: StaticCheckShard | undefined
  readonly json: boolean
}

function parseCli(argv: readonly string[]): CliOptions {
  let root = REPO_ROOT
  let only: Set<string> | null = null
  let shard: StaticCheckShard | undefined
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    const value = (): string => {
      const next = argv[(i += 1)]
      if (next === undefined) throw new Error(`${arg} requires a value`)
      return next
    }
    if (arg === '--root') root = resolve(value())
    else if (arg === '--only') only = new Set(value().split(',').filter(Boolean))
    else if (arg === '--shard') shard = parseStaticCheckShard(value())
    else if (arg === '--json') json = true
    else throw new Error(`unknown argument '${arg}'`)
  }
  if (only !== null && shard !== undefined)
    throw new Error('--only and --shard are mutually exclusive')
  return { root, only, shard, json }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let opts: CliOptions
  try {
    opts = parseCli(argv)
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts [--root <dir>] [--only id,id | --shard k/n] [--json]\n`,
    )
    return 2
  }
  let rules = await loadInvariants(opts.shard)
  if (opts.only !== null) {
    const known = new Set(rules.map(r => r.id))
    const unknown = [...opts.only].filter(id => !known.has(id))
    if (unknown.length > 0) {
      process.stderr.write(`${TAG}: unknown rule id(s): ${unknown.join(', ')}\n`)
      return 2
    }
    rules = rules.filter(r => opts.only!.has(r.id))
  }
  const report = runInvariants(rules, createRepoContext(opts.root))
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    const byId = new Map(rules.map(r => [r.id, r]))
    for (const r of report.rules)
      for (const v of r.violations)
        process.stderr.write(`FAIL [${r.id}] ${v}\n  (${byId.get(r.id)!.description})\n`)
    const failed = report.rules.filter(r => r.violations.length > 0).length
    process.stdout.write(
      report.ok
        ? `${TAG}: OK ${report.rules.length} invariant(s) in ${report.ms}ms\n`
        : `${TAG}: FAIL ${failed}/${report.rules.length} invariant(s) violated\n`,
    )
  }
  return report.ok ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  void main().then(code => {
    process.exitCode = code
  })
