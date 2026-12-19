/**
 * Repo-wide guard tests, derived from what each fast test reads (DECISION: GUARD-SET: a).
 *
 * The AST scan folds paths over a symbolic repo root with the shared SpecifierFolder. Exact file reads, fixture
 * directories and concrete subprocess entrypoints supply edges to the selector. Repository walks and unresolved
 * effects rooted in the repository keep a test always-on. Imported test helpers are analyzed at module load and
 * at their reachable calls with folded arguments. Runtime fixture paths that have no repo anchor do not
 * count. Results are cached per test in ONE per-host file, `${KOVO_CACHE_DIR:-~/.cache/kovo}/test-impact-repo-guards.json`
 * (the host cache dir the test-slot / bundle / burst-gate caches share), shared by every worktree and gate scratch tree:
 * an entry is keyed by the root-relative content hash of every file the analysis read, so it is valid in any tree
 * where those bytes match. The whole file is versioned by the analysis inputs (this module, the specifier folder, the
 * TypeScript parser version); writes merge into the latest file and publish by same-directory rename, so concurrent
 * gates never see a torn file (a lost race only costs the loser's entries a later re-derive). Stale tests derive in a
 * fault-isolated child (`test-impact-repo-guards-derive.mts`) fanned out over at most the gate's fast-test job count
 * (`resolveFastTestJobs`: `KOVO_FAST_TEST_JOBS`, else the runner's adaptive default), never one thread per core. A
 * test whose analysis throws or kills its worker stays a repo-wide guard with the failure logged, and is not cached.
 *
 * CLI: `node scripts/lib/test-impact-repo-guards.mts` (cwd = repo root) prints one summary line: the guard count and
 * their total recorded time from `scripts/fast-test-timings.json`.
 */
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { isBuiltin } from 'node:module'
import { homedir } from 'node:os'
import { join, posix, resolve as resolvePath } from 'node:path'
import { isMainThread, parentPort, workerData } from 'node:worker_threads'
import ts from 'typescript-v6'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { resolveFastTestJobs } from './preflight-test-select.ts'
import {
  deriveOutOfProcess,
  deriveWithWorkers,
  isDeriveRequest,
  type Derivation,
  type DeriveProgress,
} from './test-impact-repo-guards-derive.mts'
import {
  callerBound,
  importTable,
  localConst,
  localFn,
  spawnSyntax,
  topLevelFn,
  type FnLike,
} from './test-impact-guard-syntax.mts'
import {
  fsScope,
  isFreshTempDirCall,
  isPackageSpecifier,
  unversionedDirs,
  type FsEffect,
  type LocOrigin,
  type RepoLoc,
} from './test-impact-guard-rules.mts'
import { isCodeFile } from './test-impact-graph.ts'
import { listFastTests } from './test-impact.ts'
import { alts, SpecifierFolder, unwrap, type Value } from './test-impact-url-fold.mts'

type EdgeKind = 'path' | 'directory' | 'import'
/** Reason prefix of a spawned script's directory walk whose root the scan could not fold (unknown reach). */
const UNRESOLVED_WALK = 'lists an unresolved directory'
/** `unresolvedWalk`: some reason is an {@link UNRESOLVED_WALK} (unknown reach, the widest outcome). */
type Effects = {
  reasons: Set<string>
  edges: Map<string, EdgeKind>
  subprocess: boolean
  unresolvedWalk: boolean
}
const effects = (subprocess = false): Effects => ({
  reasons: new Set(),
  edges: new Map(),
  subprocess,
  unresolvedWalk: false,
})

/**
 * A spawned script's scan settles only at an unresolved walk (unknown reach, the widest outcome): any other reason
 * still lets a later walk widen it, so the scan keeps going past it (every reason, never just the first).
 */
const settled = (out: Effects): boolean => out.subprocess && out.unresolvedWalk

function mergeEffects(into: Effects, from: Effects): void {
  for (const reason of from.reasons) into.reasons.add(reason)
  into.unresolvedWalk ||= from.unresolvedWalk
  for (const [path, kind] of from.edges) addEdge(into, path, kind)
}

function addEdge(out: Effects, path: string, kind: EdgeKind): void {
  const existing = out.edges.get(path)
  if (!existing || (existing !== 'import' && kind !== 'path')) out.edges.set(path, kind)
}

type Env = ReadonlyMap<ts.ParameterDeclaration, Value>
type NodeApi = { readonly module: 'fs' | 'child_process'; readonly name: string }

const CACHE_FILE = 'test-impact-repo-guards.json'
/** Every module whose code decides a derivation (the cache version key, with the parser version). */
const ANALYSIS_INPUTS: readonly URL[] = [
  new URL(import.meta.url),
  new URL('./test-impact-url-fold.mts', import.meta.url),
  new URL('./test-impact-guard-syntax.mts', import.meta.url),
  new URL('./test-impact-guard-rules.mts', import.meta.url),
  new URL('./test-impact-graph.ts', import.meta.url),
]
const TIMINGS_REL = 'scripts/fast-test-timings.json'
const NODE_API_MODULES: Readonly<Record<string, NodeApi['module']>> = {
  fs: 'fs',
  'node:fs': 'fs',
  'fs/promises': 'fs',
  'node:fs/promises': 'fs',
  child_process: 'child_process',
  'node:child_process': 'child_process',
}
/** `node:fs` APIs by effect: enumerate a directory, or read one file's bytes (path = first argument). */
const FS_EFFECT: Readonly<Record<string, FsEffect>> = {
  readdir: 'list',
  readdirSync: 'list',
  opendir: 'list',
  opendirSync: 'list',
  glob: 'glob',
  globSync: 'glob',
  readFile: 'read',
  readFileSync: 'read',
  createReadStream: 'read',
}

const underTests = (rel: string): boolean => rel === 'tests' || rel.startsWith('tests/')
const sha = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex')

/** Records every source / path-kind lookup while a collector is open (the cache's dependency set). */
class TracingFolder extends SpecifierFolder {
  readonly open: Array<Map<string, string>> = []
  private readonly sigs = new Map<string, string>()

  override source(rel: string): ts.SourceFile | null {
    const sf = super.source(rel)
    let sig = this.sigs.get(rel)
    if (sig === undefined) this.sigs.set(rel, (sig = sf ? sha(sf.text) : 'absent'))
    for (const deps of this.open) deps.set(`src:${rel}`, sig)
    return sf
  }

  override kindOf(rel: string): 'file' | 'dir' | null {
    const k = super.kindOf(rel)
    for (const deps of this.open) deps.set(`kind:${rel}`, String(k))
    return k
  }
}

class GuardScan {
  readonly folder: TracingFolder
  private readonly repoMark: string
  private readonly memo = new Map<
    string,
    { readonly effects: Effects; readonly deps: Map<string, string> }
  >()
  private readonly active = new Set<FnLike>()
  private readonly scripts = new Map<string, { effects: Effects; deps: Map<string, string> }>()
  private readonly activeScripts = new Set<string>()

  constructor(root: string) {
    this.folder = new TracingFolder(root)
    // The folder's symbolic repo root, read back from how it folds `process.cwd()`.
    const probe = ts.createSourceFile('probe.ts', 'process.cwd()', ts.ScriptTarget.Latest, true)
    const stmt = probe.statements[0]
    const v =
      stmt && ts.isExpressionStatement(stmt)
        ? this.folder.ev(stmt.expression, new Map())
        : undefined
    const part = v?.k === 'str' && v.parts.length === 1 ? v.parts[0] : undefined
    if (!part || !('lit' in part))
      throw new Error('test-impact-repo-guards: cannot read the folder repo root')
    this.repoMark = part.lit
  }

  analyze(test: string): CacheEntry {
    const deps = new Map<string, string>()
    const out = effects()
    this.folder.open.push(deps)
    try {
      const sf = this.folder.source(test)
      if (!sf) throw new Error(`test-impact-repo-guards: cannot read ${test}`)
      this.walk(sf, new Map(), out, true)
      for (const mod of this.importClosure(test, underTests)) {
        const msf = this.folder.source(mod)
        if (msf) this.walk(msf, new Map(), out, false)
      }
    } finally {
      this.folder.open.pop()
    }
    return {
      reasons: [...out.reasons].sort(),
      edges: [...out.edges].sort(),
      deps: Object.fromEntries(deps),
    }
  }

  /** Modules whose top-level code runs when the entry is loaded. */
  private *importClosure(
    file: string,
    include: (rel: string) => boolean,
    scriptEffects?: Effects,
  ): Iterable<string> {
    const seen = new Set([file])
    for (const f of seen) {
      const sf = this.folder.source(f)
      if (!sf) continue
      for (const s of sf.statements) {
        if (ts.isImportEqualsDeclaration(s) && scriptEffects && !s.isTypeOnly)
          scriptEffects.reasons.add(`loads an unanalyzed module (${f})`)
        if (ts.isImportDeclaration(s) && s.importClause?.isTypeOnly) continue
        if (ts.isExportDeclaration(s) && s.isTypeOnly) continue
        const bindings =
          ts.isImportDeclaration(s) && !s.importClause?.name
            ? s.importClause?.namedBindings
            : ts.isExportDeclaration(s)
              ? s.exportClause
              : undefined
        if (
          bindings &&
          (ts.isNamedImports(bindings) || ts.isNamedExports(bindings)) &&
          bindings.elements.length > 0 &&
          bindings.elements.every(binding => binding.isTypeOnly)
        )
          continue
        if (!(ts.isImportDeclaration(s) || ts.isExportDeclaration(s))) continue
        if (!s.moduleSpecifier || !ts.isStringLiteral(s.moduleSpecifier)) continue
        const r = this.folder.classifyExact(f, s.moduleSpecifier.text)
        const spec = s.moduleSpecifier.text
        const npm = r.kind === 'external' && isPackageSpecifier(spec)
        if (scriptEffects && r.kind !== 'module' && !isBuiltin(spec) && !npm) {
          scriptEffects.reasons.add(`loads an unanalyzed module (${f})`)
          continue
        }
        if (r.kind === 'module' && include(r.target) && !seen.has(r.target)) {
          seen.add(r.target)
          yield r.target
        }
      }
    }
  }

  /** Visits `node` under `env`; `deep` = descend into nested function bodies (false: module-level code only). */
  private walk(node: ts.Node, env: Env, out: Effects, deep: boolean): void {
    const visit = (n: ts.Node): void => {
      if (settled(out) || (!deep && ts.isFunctionLike(n))) return
      if (ts.isCallExpression(n)) this.call(n, env, out)
      ts.forEachChild(n, visit)
    }
    visit(node)
  }

  private call(call: ts.CallExpression, env: Env, out: Effects): void {
    const sf = call.getSourceFile()
    const api = this.nodeApi(call.expression)
    if (api?.module === 'fs') {
      const effect = FS_EFFECT[api.name]
      const arg = call.arguments[0]
      if (!effect || !arg) return
      const value = this.folder.ev(arg, env)
      const folded = this.locs(value)
      const unresolved = !this.exactValue(value)
      const derived =
        unresolved && !callerBound(value)
          ? this.derivedLocs(arg, env, new Set())
              .filter(loc => effect !== 'read' || !loc.rel || this.folder.kindOf(loc.rel) === 'dir')
              .map(loc => ({ ...loc, exact: false }))
          : []
      const located: Array<readonly [RepoLoc, LocOrigin]> = [
        ...folded.map(loc => [loc, 'folded'] as const),
        ...derived.map(loc => [loc, 'derived'] as const),
      ]
      const kindOf = (rel: string) => this.folder.kindOf(rel)
      for (const [loc, origin] of located) {
        const scope = fsScope(effect, loc, origin, kindOf, call.arguments.length > 1)
        if (scope.kind !== 'repo') addEdge(out, scope.rel, scope.kind)
        else {
          const where = `${loc.rel || '.'}${loc.exact ? '' : '/…'} (${sf.fileName})`
          out.reasons.add(`${effect === 'read' ? 'reads' : 'lists'} ${where}`)
        }
      }
      if (out.subprocess && effect !== 'read' && unresolved) {
        out.reasons.add(`${UNRESOLVED_WALK} (${sf.fileName})`)
        out.unresolvedWalk = true
      }
      return
    }
    if (api?.module === 'child_process') return this.repoSpawn(call, env, out, api.name)
    if (
      out.subprocess &&
      (call.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(call.expression) && call.expression.text === 'require'))
    )
      return this.dynamicLoad(call, out)
    let folded: Value[] | undefined
    const argValues = (): Value[] =>
      (folded ??= call.arguments.map(a =>
        ts.isSpreadElement(a) ? alts([]) : this.folder.ev(a, env),
      ))
    const fn = this.callee(call.expression, () =>
      argValues().some(a => this.locs(a, true).length > 0),
    )
    if (!fn) return
    const bound = new Map([...env, ...this.folder.bindParams(fn, argValues())])
    mergeEffects(out, this.follow(fn, bound, out.subprocess))
  }

  /**
   * A spawned script's `import()` / `require()`: a literal specifier loads exactly what a static import would (a repo
   * module is scanned with its closure; a builtin or npm package adds nothing); any other specifier is unknown.
   */
  private dynamicLoad(call: ts.CallExpression, out: Effects): void {
    const file = call.getSourceFile().fileName
    const arg = call.arguments[0]
    const unknown = `loads an unanalyzed module (${file})`
    if (!arg || !ts.isStringLiteralLike(arg)) return void out.reasons.add(unknown)
    const r = this.folder.classifyExact(file, arg.text)
    if (r.kind === 'module') {
      addEdge(out, r.target, 'import')
      return mergeEffects(out, this.inspectScript(r.target))
    }
    if (!isBuiltin(arg.text) && !(r.kind === 'external' && isPackageSpecifier(arg.text)))
      out.reasons.add(unknown)
  }

  private repoSpawn(call: ts.CallExpression, env: Env, out: Effects, name: string): void {
    const { args, inlineArgv, options, entry } = spawnSyntax(call, name)
    const exactRepo = (e: ts.Expression): RepoLoc[] =>
      this.locs(this.folder.ev(e, env), true).filter(loc => loc.exact)
    const overRepo = (loc: RepoLoc): boolean =>
      loc.rel === '' || (!underTests(loc.rel) && this.folder.kindOf(loc.rel) === 'dir')
    const repoArgs = args.some(a => !ts.isSpreadElement(a) && exactRepo(a).some(overRepo))
    const repoOptions = options.filter(({ value }) => exactRepo(value).some(overRepo))
    const cwd = repoOptions.find(({ key }) => key === 'cwd')?.value
    const entryValue = entry && this.folder.ev(entry.path, env)
    const script =
      entryValue && this.exactValue(entryValue) ? this.locs(entryValue, !cwd) : undefined
    const target = script && script.length === 1 && script[0].exact ? script[0].rel : undefined
    if (entry && target?.startsWith('scripts/')) {
      addEdge(out, target, entry.runtime === 'node' ? 'import' : 'path')
      if (
        entry.runtime === 'node' &&
        isCodeFile(target) &&
        !repoArgs &&
        repoOptions.length === 1 &&
        cwd &&
        this.exactValue(this.folder.ev(cwd, env)) &&
        exactRepo(cwd).length === 1 &&
        exactRepo(cwd)[0].rel === '' &&
        !options.some(
          ({ key, value }) => key === 'shell' && unwrap(value).kind !== ts.SyntaxKind.FalseKeyword,
        )
      ) {
        mergeEffects(out, this.inspectScript(target))
        return
      }
    }
    // Fixture runs may supply runtime paths in inline argv. Keep the previous fixture exemption when the
    // repo is only cwd, while an unresolved script entrypoint still leaves the child effect unknown.
    const fixtureArgs =
      inlineArgv &&
      (!entryValue || this.exactValue(entryValue)) &&
      args.some(a => ts.isSpreadElement(a) || !this.exactValue(this.folder.ev(a, env)))
    if (out.subprocess || repoArgs || (!fixtureArgs && repoOptions.length > 0)) {
      out.reasons.add(`spawns ${name} over the repo (${call.getSourceFile().fileName})`)
    }
  }

  /** Reuse the AST effect scan for a Node entrypoint and the modules it loads. */
  private inspectScript(file: string): Effects {
    if (this.activeScripts.has(file)) {
      const out = effects(true)
      out.reasons.add(`recursively spawns ${file}`)
      return out
    }
    return this.trace(this.scripts, file, () => {
      const out = effects(true)
      this.activeScripts.add(file)
      try {
        const sf = this.folder.source(file)
        if (!sf) out.reasons.add(`spawns missing ${file}`)
        else {
          this.walk(sf, new Map(), out, true)
          for (const mod of this.importClosure(file, () => true, out)) {
            if (settled(out)) break
            const imported = this.folder.source(mod)
            if (imported) {
              addEdge(out, mod, 'import')
              this.walk(imported, new Map(), out, true)
            }
          }
        }
        return out
      } finally {
        this.activeScripts.delete(file)
      }
    })
  }

  private exactValue(v: Value): boolean {
    const options = v.k === 'alts' ? v.options : [v]
    return options.length > 0 && options.every(o => o.k === 'str' && o.parts.every(p => 'lit' in p))
  }

  /**
   * Anchored repo locations an fs path is DERIVED from when it does not fold whole: any sub-expression, or the
   * initializer of a local `const` it names, that folds to a repo path (`new URL(`${shard}/`, dir)` with `dir` bound
   * to a repo directory lists below that directory).
   */
  private derivedLocs(e: ts.Expression, env: Env, seen: Set<ts.Node>): RepoLoc[] {
    const out: RepoLoc[] = []
    const visit = (n: ts.Node): void => {
      // A fresh temp directory's prefix names where it is created, not repo content the path observes.
      if (seen.has(n) || ts.isFunctionLike(n) || isFreshTempDirCall(n)) return
      seen.add(n)
      if (ts.isExpression(n)) {
        const v = this.folder.ev(n, env)
        if (callerBound(v)) return
        const found = this.locs(v, true)
        if (found.length > 0) return void out.push(...found)
      }
      const decl = ts.isIdentifier(n) ? localConst(n) : undefined
      if (decl?.initializer) visit(decl.initializer)
      ts.forEachChild(n, visit)
    }
    visit(e)
    return out
  }

  private follow(fn: FnLike, env: Env, subprocess: boolean): Effects {
    if (this.active.has(fn)) return effects(subprocess)
    const key = JSON.stringify([subprocess, fn.getSourceFile().fileName, fn.pos, [...env.values()]])
    return this.trace(this.memo, key, () => {
      const out = effects(subprocess)
      this.active.add(fn)
      try {
        this.folder.source(fn.getSourceFile().fileName)
        if (fn.body) this.walk(fn.body, env, out, true)
        return out
      } finally {
        this.active.delete(fn)
      }
    })
  }

  private trace(
    memo: Map<string, { effects: Effects; deps: Map<string, string> }>,
    key: string,
    run: () => Effects,
  ): Effects {
    let hit = memo.get(key)
    if (!hit) {
      const deps = new Map<string, string>()
      this.folder.open.push(deps)
      try {
        hit = { effects: run(), deps }
        memo.set(key, hit)
      } finally {
        this.folder.open.pop()
      }
    }
    for (const outer of this.folder.open) for (const [k, v] of hit.deps) outer.set(k, v)
    return hit.effects
  }

  /**
   * Repo locations a folded path value may name: absolute under the symbolic root or its `file:` URL, or (fs paths
   * only, `anchored` = false) cwd-relative, since the fast-test runner runs every test from the repo root.
   */
  private locs(v: Value, anchored = false): RepoLoc[] {
    const options = v.k === 'alts' ? v.options : [v]
    const out: RepoLoc[] = []
    for (const o of options) {
      if (o.k !== 'str' || callerBound(o)) continue
      let lead = ''
      let exact = true
      for (const p of o.parts) {
        if (!('lit' in p)) {
          exact = false
          break
        }
        lead += p.lit
      }
      if (lead.startsWith('file://')) lead = lead.slice('file://'.length)
      if (lead === this.repoMark || lead.startsWith(`${this.repoMark}/`))
        lead = lead.slice(this.repoMark.length).replace(/^\/+/, '')
      else if (
        anchored ||
        lead.startsWith('/') ||
        /^[a-z][a-z0-9+.-]*:/i.test(lead) ||
        (!exact && lead === '')
      )
        continue
      if (!exact) lead = lead.slice(0, lead.lastIndexOf('/') + 1)
      const rel = posix.normalize(lead || '.').replace(/\/+$/, '')
      if (rel === '..' || rel.startsWith('../')) continue
      out.push({ rel: rel === '.' ? '' : rel, exact })
    }
    return out
  }

  /** `node:fs` / `node:child_process` API named by a callee (named, default or namespace import). */
  private nodeApi(callee: ts.Expression): NodeApi | undefined {
    const x = unwrap(callee)
    if (ts.isIdentifier(x)) {
      const imp = this.importOf(x)
      const module = imp && NODE_API_MODULES[imp.module]
      return module && imp.name !== '*' && imp.name !== 'default'
        ? { module, name: imp.name }
        : undefined
    }
    if (!ts.isPropertyAccessExpression(x)) return undefined
    let owner = unwrap(x.expression)
    if (ts.isPropertyAccessExpression(owner) && owner.name.text === 'promises')
      owner = unwrap(owner.expression)
    if (!ts.isIdentifier(owner)) return undefined
    const imp = this.importOf(owner)
    const module = imp && NODE_API_MODULES[imp.module]
    return module &&
      (imp.name === '*' || imp.name === 'default' || (module === 'fs' && imp.name === 'promises'))
      ? { module, name: x.name.text }
      : undefined
  }

  /** Top-level import binding of an identifier: `{ module, name }` (`*` namespace, `default`). */
  private importOf(id: ts.Identifier): { module: string; name: string } | undefined {
    return importTable(id.getSourceFile()).get(id.text)
  }

  /**
   * The repo function a call targets: a lexically visible local, or an export of a relatively imported module. A
   * module outside `tests/` is entered only when `handedRepo` (the call passes a repo path: a checker / walker run
   * over the repo), so ordinary product imports are never parsed.
   */
  private callee(callee: ts.Expression, handedRepo: () => boolean): FnLike | undefined {
    const x = unwrap(callee)
    let id: ts.Identifier | undefined
    let member: string | undefined
    if (ts.isIdentifier(x)) id = x
    else if (ts.isPropertyAccessExpression(x) && ts.isIdentifier(unwrap(x.expression))) {
      id = unwrap(x.expression) as ts.Identifier
      member = x.name.text
    }
    if (!id) return undefined
    if (member === undefined) {
      const local = localFn(id)
      if (local) return local
    }
    const imp = this.importOf(id)
    if (!imp || !imp.module.startsWith('.')) return undefined
    const name = imp.name === '*' ? member : member === undefined ? imp.name : undefined
    const r = this.folder.classifyExact(id.getSourceFile().fileName, imp.module)
    if (r.kind !== 'module' || name === undefined || (!underTests(r.target) && !handedRepo()))
      return undefined
    return this.exportedFn(r.target, name, new Set())
  }

  /** Exported function `name` of repo module `file` (following `export { … } from` re-exports). */
  private exportedFn(file: string, name: string, seen: Set<string>): FnLike | undefined {
    if (seen.has(file)) return undefined
    seen.add(file)
    const sf = this.folder.source(file)
    if (!sf) return undefined
    for (const s of sf.statements) {
      if (ts.isExportDeclaration(s) && s.exportClause && ts.isNamedExports(s.exportClause)) {
        const el = s.exportClause.elements.find(e => e.name.text === name)
        if (!el) continue
        const local = (el.propertyName ?? el.name).text
        if (!s.moduleSpecifier || !ts.isStringLiteral(s.moduleSpecifier))
          return topLevelFn(sf, local)
        const r = this.folder.classifyExact(file, s.moduleSpecifier.text)
        return r.kind === 'module' ? this.exportedFn(r.target, local, seen) : undefined
      }
    }
    return topLevelFn(sf, name)
  }
}

interface CacheEntry {
  readonly reasons: readonly string[]
  readonly edges: readonly (readonly [string, EdgeKind])[]
  readonly deps: Readonly<Record<string, string>>
}
interface CacheFile {
  readonly analyzer: string
  readonly tests: Readonly<Record<string, CacheEntry>>
}

type Derived = Record<string, CacheEntry>

/** Derives each test in turn, reporting its start and result; an analysis that throws fails that test alone. */
function deriveInThread(
  root: string,
  tests: readonly string[],
  report: (p: DeriveProgress<CacheEntry>) => void,
): void {
  const scan = new GuardScan(resolvePath(root))
  for (const test of tests) {
    report({ kind: 'start', test })
    let derivation: Derivation<CacheEntry>
    try {
      derivation = { kind: 'entry', entry: scan.analyze(test) }
    } catch (err) {
      derivation = { kind: 'failed', reason: err instanceof Error ? err.message : String(err) }
    }
    report({ kind: 'done', test, derivation })
  }
}

type ProcEnv = Readonly<Record<string, string | undefined>>

/** The per-host cache file: `${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/test-impact-repo-guards.json`. */
function repoGuardCachePath(env: ProcEnv = process.env): string {
  const dir = env.KOVO_CACHE_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.cache', 'kovo')
  return resolvePath(dir, CACHE_FILE)
}

function readCache(path: string, analyzer: string): Readonly<Record<string, CacheEntry>> {
  if (!existsSync(path)) return {}
  const file = JSON.parse(readFileSync(path, 'utf8')) as CacheFile
  return file.analyzer === analyzer ? file.tests : {}
}

/** One repo-guard scan: the guard tests plus the per-host cache traffic it caused (selection-line telemetry). */
export interface RepoGuardScan {
  /** Sorted fast tests (the `listFastTests` universe) that read repository files beyond their own fixtures. */
  readonly tests: readonly string[]
  readonly edges: ReadonlyMap<string, CacheEntry['edges']>
  /** Sorted guards (a subset of `tests`) that walk a directory whose root is unresolved: no edge bounds their reach. */
  readonly unresolvedWalks: readonly string[]
  /** Everything about the analysed tree this result depends on (the graph cache revalidates it on a hit). */
  readonly inputs: RepoGuardInputs
  readonly cache: {
    readonly path: string
    /** Universe tests whose cached entry was still valid. */
    readonly hits: number
    /** Universe tests (re-)derived: absent, stale, or written under another analyzer version. */
    readonly misses: number
    /** Derivations among `misses` that failed (fail-closed always-on guards, never cached anywhere). */
    readonly failed: number
  }
}

/**
 * The tree-side inputs of one scan: a pure function of the analyser code (keyed separately by the caller) and these.
 * Each test's entry is a function of its `deps`; the universe decides which tests exist; `unversioned` (the subset of
 * `dirEdges` over git-ignored content) decides which directory edges keep their test a guard.
 */
export interface RepoGuardInputs {
  readonly universe: readonly string[]
  /** `src:<rel>` content / `kind:<rel>` path-kind signatures read by every universe test's derivation. */
  readonly deps: Readonly<Record<string, string>>
  readonly dirEdges: readonly string[]
  readonly unversioned: readonly string[]
}

/** Memoized `src:` / `kind:` dependency signatures of the tree at `root` (one read per file per reader). */
function depSigReader(root: string): (key: string) => string {
  const folder = new SpecifierFolder(resolvePath(root))
  const sigs = new Map<string, string>()
  return key => {
    let sig = sigs.get(key)
    if (sig !== undefined) return sig
    const sep = key.indexOf(':')
    const rel = key.slice(sep + 1)
    if (key.slice(0, sep) === 'kind') sig = String(folder.kindOf(rel))
    else {
      const abs = resolvePath(root, rel)
      sig = existsSync(abs) && statSync(abs).isFile() ? sha(readFileSync(abs, 'utf8')) : 'absent'
    }
    sigs.set(key, sig)
    return sig
  }
}

/**
 * Which recorded `inputs` no longer hold in the tree at `root` (empty: a scan there returns the same result, given
 * the same analyser code). Names `universe`, `unversioned`, or each changed `src:` / `kind:` dependency key.
 */
export function changedRepoGuardInputs(root: string, inputs: RepoGuardInputs): string[] {
  const changed: string[] = []
  const same = (a: readonly string[], b: readonly string[]): boolean =>
    a.length === b.length && a.every((x, i) => x === b[i])
  if (!same(listFastTests(root).universe, inputs.universe)) changed.push('universe')
  const sigOf = depSigReader(root)
  for (const [key, sig] of Object.entries(inputs.deps)) if (sigOf(key) !== sig) changed.push(key)
  if (!same([...unversionedDirs(root, inputs.dirEdges)].sort(), inputs.unversioned))
    changed.push('unversioned')
  return changed
}

/** Repo-wide guard tests of the tree at `root`, through the per-host content-hash cache. */
export function repoGuardTests(root: string, env: ProcEnv = process.env): RepoGuardScan {
  const analyzer = sha(
    [...ANALYSIS_INPUTS.map(u => sha(readFileSync(u))), `typescript ${ts.version}`].join('\n'),
  )
  const cachePath = repoGuardCachePath(env)
  const prior = readCache(cachePath, analyzer)
  // Validation hashes raw text (one read per file per call); only a stale or new test is re-derived.
  const sigOf = depSigReader(root)
  const valid = (entry: CacheEntry): boolean =>
    Object.entries(entry.deps).every(([key, sig]) => sigOf(key) === sig)
  const tests: Derived = {}
  const stale: string[] = []
  let failed = 0
  const universe = listFastTests(root).universe
  for (const test of universe) {
    const cached = prior[test]
    if (cached && valid(cached)) tests[test] = cached
    else stale.push(test)
  }
  if (stale.length > 0) {
    // Always in the fault-isolated child: an analysis that exhausts the heap costs its own test, never this caller.
    const lanes = resolveFastTestJobs(root, env)
    const fresh = deriveOutOfProcess<CacheEntry>(new URL(import.meta.url), root, stale, lanes, env)
    const derived: Derived = {}
    for (const test of stale) {
      const d = fresh[test]
      if (!d) throw new Error(`test-impact-repo-guards: no derivation for ${test}`)
      switch (d.kind) {
        case 'entry':
          tests[test] = derived[test] = d.entry
          break
        case 'failed':
          // Fail closed for this test alone: a repo-wide guard, never cached (the next scan re-derives it).
          process.stderr.write(
            `test-impact-repo-guards: ${test}: always-on, analysis failed: ${d.reason}\n`,
          )
          tests[test] = { reasons: [`analysis failed (${d.reason})`], edges: [], deps: {} }
          failed++
          break
        default:
          throw new Error(
            `test-impact-repo-guards: unknown derivation ${JSON.stringify(d satisfies never)}`,
          )
      }
    }
    // Merge into the LATEST file (another gate may have published since `prior` was read): other trees' entries
    // stay, so a fixture repo or a sibling worktree never evicts this host's warm set.
    mkdirSync(resolvePath(cachePath, '..'), { recursive: true })
    atomicWriteJsonSync(cachePath, {
      analyzer,
      tests: { ...readCache(cachePath, analyzer), ...derived },
    } satisfies CacheFile)
  }
  // A directory edge over unversioned content selects nothing: its test stays a repo-wide guard.
  const dirEdges = [
    ...new Set(
      Object.values(tests).flatMap(e =>
        e.edges.flatMap(([p, k]) => (k === 'directory' ? [p] : [])),
      ),
    ),
  ].sort()
  const unversioned = unversionedDirs(root, dirEdges)
  const deps: Record<string, string> = {}
  for (const entry of Object.values(tests)) Object.assign(deps, entry.deps)
  const guard = (entry: CacheEntry): boolean =>
    entry.reasons.length > 0 ||
    entry.edges.some(([p, k]) => k === 'directory' && unversioned.has(p))
  return {
    edges: new Map(
      Object.entries(tests)
        .filter(([, entry]) => entry.edges.length > 0)
        .map(([test, entry]) => [test, entry.edges]),
    ),
    tests: Object.keys(tests)
      .filter(t => guard(tests[t]))
      .sort(),
    unresolvedWalks: Object.keys(tests)
      .filter(t => tests[t].reasons.some(r => r.startsWith(UNRESOLVED_WALK)))
      .sort(),
    inputs: { universe, deps, dirEdges, unversioned: [...unversioned].sort() },
    cache: {
      path: cachePath,
      hits: Object.keys(tests).length - stale.length,
      misses: stale.length,
      failed,
    },
  }
}

function main(): number {
  const root = process.cwd()
  const guards = repoGuardTests(root).tests
  const timingsPath = resolvePath(root, TIMINGS_REL)
  const timings = existsSync(timingsPath)
    ? (JSON.parse(readFileSync(timingsPath, 'utf8')) as { files: Record<string, number> }).files
    : {}
  const untimed = guards.filter(t => typeof timings[t] !== 'number').length
  const ms = guards.reduce((sum, t) => sum + (timings[t] ?? 0), 0)
  console.log(
    `repo-guard tests: ${guards.length} (recorded ${(ms / 1000).toFixed(1)}s; ${untimed} without a recorded time)`,
  )
  return 0
}

/**
 * Entry guard (forbid-local-heavy `LOCAL_DISABLED_FORBID_HEAVY`, exit 75 where the pool parks `local`), loaded lazily:
 * that module has top-level await, and `test-impact.ts` loads this one synchronously (`require(esm)`).
 */
const guardEntry = (name: string): Promise<void> =>
  import('./forbid-local-heavy.mts').then(m => m.assertLocalHeavyAllowed(name))

if (!isMainThread && parentPort && isDeriveRequest(workerData)) {
  const port = parentPort
  deriveInThread(workerData.root, workerData.tests, p => port.postMessage(p))
} else if (import.meta.main && process.argv[2] === '--derive') {
  // No forbid-local-heavy guard here: `--derive` is not an entrypoint but the cold half of `repoGuardTests`, whose
  // caller (gate test selection, e.g. the merge-queue coordinator) runs wherever its queue runs. Refusing it where the
  // pool parks `local` only widened that selection to FULL reach; the in-thread path does the same work unguarded.
  const request = process.argv[3]
  if (!request) throw new Error('usage: test-impact-repo-guards.mts --derive <request.json>')
  const req: unknown = JSON.parse(readFileSync(request, 'utf8'))
  if (!isDeriveRequest(req))
    throw new Error(`test-impact-repo-guards --derive: malformed request in ${request}`)
  // `.then`, not top-level await: `test-impact.ts` loads this module synchronously (`require(esm)`).
  void deriveWithWorkers<CacheEntry>(new URL(import.meta.url), req).then(d =>
    process.stdout.write(JSON.stringify(d)),
  )
} else if (import.meta.main)
  void guardEntry('test-impact-repo-guards').then(() => {
    process.exitCode = main()
  })
