/**
 * Tree-keyed on-disk cache of the test-impact session's whole-tree derivations (consumer: `test-impact-session.ts`):
 * the folded import graph, the repo-guard scan, and the gate-machinery closure. Each is a pure function of the
 * analysed tree's bytes, the selector checkout's code (the graph / guard analysers), the parser version, and its
 * arguments, so a warm plan over an unchanged tree reads it back instead of re-scanning ~6k files.
 *
 * Tree identity (fail closed: any doubt is a `bypass`, which recomputes exactly as without the cache):
 *   - the directory is its own git checkout root (`rev-parse --show-toplevel`), read with every `GIT_*` env stripped;
 *   - `git status --untracked-files=no` is empty and every index entry is a plain tracked file (`ls-files -v` tag
 *     `H`: no assume-unchanged / skip-worktree entry can hide an edit), so the tracked bytes are exactly `HEAD^{tree}`;
 *   - no untracked, non-ignored file sits under a graph-traced code root (`GRAPH_CODE_ROOTS`): only those are
 *     scanned (imports, dynamic-import scopes) and can add an edge from or to a tracked file. Untracked content
 *     elsewhere (gate-slot scratch, telemetry, build output) is never scanned and is never a changed file of a commit
 *     diff, so at most it gains an incoming path edge no selection can reach: tolerated (gate-memo.mts keys the same
 *     way with `--untracked-files=no`);
 *   - every git-ignored entry is a `node_modules` path or below an `IGNORED_TOP_DIRS` entry (the graph never resolves
 *     into those); their names join the key (a literal may still name the directory itself). Any other ignored
 *     content (a local `.env`, a stray build output) could change a path edge without changing the tree: `bypass`.
 * A dirty checkout (a worker mid-edit, a fixture tree outside git) therefore always recomputes; a dirty-tree `bypass`
 * names its first `DIRTY_PATHS_SHOWN` offending paths. The machinery slot keys
 * on the selector checkout's `scripts/` subtree only (`MACHINERY_SUBTREE`), still behind the same whole-checkout checks.
 *
 * The guards slot keys on the guard analyser's code alone (`guardAnalyzerId`: the running scan module and its
 * guard-logic leaves, never the selector modules around them), never the analysed tree's HEAD: a landing that
 * touches no file the scan read must reuse it. The scan's tree-side inputs (`RepoGuardInputs`: the fast-test
 * universe, every kept test's `src:` / `kind:` dependency signatures, the ignored-directory verdicts) ride in
 * the entry and are rechecked against the tree before a hit (`changedRepoGuardInputs`). A changed dependency is a miss
 * naming it. When only the universe / ignored-directory verdicts moved (a landing added or removed a test), the entry
 * is rebuilt from its own per-test entries plus only the added tests (`extendRepoGuardScan`, outcome `extended`) and
 * stored back under the same key. The analysed tree still passes the whole-checkout checks above.
 *
 * Store: one file per key, `${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/test-impact-graph-cache/<sha256>.json`, published
 * by same-directory rename (`atomicWriteJsonSync`), so concurrent gates never read a torn entry and sibling worktrees
 * of one tree share it. A hit refreshes mtime; after a write only the newest `GRAPH_CACHE_RETAINED` entries stay (the
 * `git-bundle-cache.mts` retention rule). Every lookup emits one `test-impact: graph_cache` stderr line; the
 * selection itself stays byte-identical cold vs warm. A lookup its own store cannot answer falls back to the read-only
 * directory `KOVO_TEST_IMPACT_READ_CACHE_DIR` (`readOnlyCacheDir`; a hit says `source=read-only`), which is never written,
 * touched or pruned.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  utimesSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { GRAPH_CODE_ROOTS } from './test-impact-routes.mts'
import { IGNORED_TOP_DIRS, type ImportGraph } from './test-impact-graph.ts'
import { guardAnalyzerId as analyzerIdAt } from './test-impact-repo-guards-analyzer.mts'
import { readOnlyCacheDir } from './test-impact-repo-guards-cache.mts'
import { extendsOnly, type RepoGuardScan } from './test-impact-repo-guards-scan.mts'

/** Bumped whenever an encoding below changes shape. */
const SCHEMA = 4
const CACHE_DIR = 'test-impact-graph-cache'
/** Retained entries: a few trees' graph + guard + machinery slots (one graph entry is ~1-2 MB). */
const GRAPH_CACHE_RETAINED = 24

type Env = Readonly<Record<string, string | undefined>>
type TreeIdentity =
  | {
      readonly kind: 'clean'
      readonly id: string
      /** The identity of subtree `path` alone (its `HEAD:<path>` tree + its tolerated ignored names); null if absent. */
      readonly subtree: (path: string) => string | null
    }
  | { readonly kind: 'bypass'; readonly reason: string }
/**
 * Which bytes of a checkout key a slot: the whole tree, only the gate machinery's `scripts/` subtree, or none (the
 * slot's tree-side inputs are revalidated from its entry; the checkout must still pass the whole-checkout checks).
 */
type TreeScope = 'whole' | 'machinery' | 'revalidated'
/** The checkout whose guard analyser runs: this one (`test-impact.ts` loads the scan module beside this file). */
const GUARD_ANALYZER_ROOT = fileURLToPath(new URL('../..', import.meta.url))
/**
 * The machinery closure's whole input domain: `gateSelectorFiles` (test-impact-routes.mts) follows only `scripts/`
 * import targets, and the graph resolves only relative / root-absolute specifiers (bare ones are external), so the
 * closure is a pure function of the `scripts/` subtree's paths and bytes. Keying it there (not on the whole tree)
 * lets a fresh merge tree that only changed `src/`, `tests/` or docs reuse it.
 */
const MACHINERY_SUBTREE = 'scripts'
/** How many offending paths a dirty-tree `bypass` reason names (telemetry only; the count is always given). */
const DIRTY_PATHS_SHOWN = 5

/** `<what> (<n>): a, b, ...` naming the first DIRTY_PATHS_SHOWN of `paths`. */
function dirtyReason(what: string, paths: readonly string[]): string {
  const more = paths.length > DIRTY_PATHS_SHOWN ? ', ...' : ''
  return `${what} (${paths.length}): ${paths.slice(0, DIRTY_PATHS_SHOWN).join(', ')}${more}`
}

/** The paths of `git status --porcelain=v1 -z` output (a rename / copy's source path rides the next field). */
function porcelainPaths(out: string): string[] {
  const fields = out.split('\0')
  const paths: string[] = []
  for (let i = 0; i < fields.length; i++) {
    const f = fields[i]!
    if (f.length < 4) continue
    paths.push(f.slice(3))
    if ([f[0], f[1]].some(x => x === 'R' || x === 'C')) i++
  }
  return paths
}

const sha = (text: string): string => createHash('sha256').update(text).digest('hex')

/** The cache identity of the checkout at `dir` (see the module doc), or why it cannot be cached. */
function treeIdentity(dir: string, env: Env = process.env): TreeIdentity {
  const gitEnv = Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith('GIT_')))
  const git = (...args: string[]): { ok: boolean; out: string } => {
    const r = spawnSync('git', ['-c', 'core.quotepath=false', '-C', dir, ...args], {
      encoding: 'utf8',
      env: gitEnv,
      maxBuffer: Number.POSITIVE_INFINITY,
    })
    return { ok: r.status === 0, out: r.stdout ?? '' }
  }
  const bypass = (reason: string): TreeIdentity => ({ kind: 'bypass', reason })
  const head = git('rev-parse', '--show-toplevel', 'HEAD^{tree}')
  if (!head.ok) return bypass('not a git checkout with a HEAD tree')
  const [top, tree] = head.out.trim().split('\n')
  if (!top || !tree || realpathSync(top) !== realpathSync(dir))
    return bypass('not the root of its git checkout')
  const status = git(
    'status',
    '--porcelain=v1',
    '-z',
    '--untracked-files=no',
    '--ignore-submodules=none',
  )
  if (!status.ok) return bypass('git status failed')
  if (status.out !== '')
    return bypass(dirtyReason('dirty working tree', porcelainPaths(status.out)))
  const untracked = git(
    'ls-files',
    '-z',
    '--others',
    '--exclude-standard',
    '--',
    ...GRAPH_CODE_ROOTS,
  )
  if (!untracked.ok) return bypass('git ls-files --others failed')
  const strays = untracked.out.split('\0').filter(Boolean)
  if (strays.length > 0)
    return bypass(dirtyReason('untracked files under graph code roots', strays))
  const index = git('ls-files', '-v', '-z')
  if (!index.ok) return bypass('git ls-files failed')
  const flagged = index.out.split('\0').find(e => e !== '' && !e.startsWith('H '))
  if (flagged !== undefined) return bypass(`index entry is not a plain tracked file: ${flagged}`)
  const ignored = git(
    'ls-files',
    '-z',
    '--others',
    '--ignored',
    '--exclude-standard',
    '--directory',
  )
  if (!ignored.ok) return bypass('git ls-files --ignored failed')
  const tolerated: string[] = []
  for (const raw of ignored.out.split('\0').filter(Boolean)) {
    const rel = raw.replace(/\/+$/, '')
    const segments = rel.split('/')
    if (!IGNORED_TOP_DIRS.has(segments[0]!) && !segments.includes('node_modules'))
      return bypass(`git-ignored content the graph may resolve: ${rel}`)
    tolerated.push(rel)
  }
  tolerated.sort()
  const subtree = (path: string): string | null => {
    const r = git('rev-parse', '--verify', '--quiet', `HEAD:${path}`)
    if (!r.ok) return null
    const names = tolerated.filter(rel => rel === path || rel.startsWith(`${path}/`))
    return sha(JSON.stringify([path, r.out.trim(), names]))
  }
  return { kind: 'clean', id: sha(JSON.stringify([tree, tolerated])), subtree }
}

interface Codec<T> {
  readonly encode: (value: T) => unknown
  readonly decode: (raw: unknown) => T
  /** Whether a computed value is a pure function of the key (e.g. a guard scan without fresh derivations). */
  readonly cacheable: (value: T) => boolean
  /**
   * The inputs a stored value depends on beyond its key, which must still hold for a hit: named changes (empty: the
   * entry stands). Slots whose key covers every input never change.
   */
  readonly changed: (decoded: T) => readonly string[]
  /**
   * A stored value whose `changed` inputs are all ones the slot rebuilds from the value itself (`extended`, stored
   * back under the same key), or `rescan`: recompute from scratch.
   */
  readonly extend: (decoded: T, changed: readonly string[]) => Extension<T>
}
type Extension<T> = { readonly kind: 'extended'; readonly value: T } | { readonly kind: 'rescan' }

const KEY_COVERS_ALL: Codec<unknown>['changed'] = () => []
/** Slots whose key covers every input never extend (their `changed` is always empty). */
const RESCAN = { kind: 'rescan' } as const

type Encoded = {
  readonly files: string[]
  readonly forward: Array<[number, number[]]>
  readonly preciseDirRefs: Array<[number, number[]]>
  readonly dirRefs: Array<[number, number[]]>
  readonly runtimeDirRefs: Array<[number, number[]]>
  readonly opaque: number[]
  readonly dynamicFiles: number[]
  readonly lazyImports: Array<[number, number[]]>
  readonly urlResolvedEdges: number
  readonly nameOnly: Array<[number, number[]]>
  readonly named: Array<[number, number[]]>
  readonly namedDirRefs: Array<[number, number[]]>
  readonly ruleDirRefs: Array<[number, number[]]>
}

/** Interned, insertion-order-preserving encoding: the decoded graph iterates exactly like `buildImportGraph`'s. */
const GRAPH_CODEC: Codec<ImportGraph> = {
  encode: g => {
    const ids = new Map<string, number>()
    const files: string[] = []
    const id = (f: string): number => {
      let i = ids.get(f)
      if (i === undefined) ids.set(f, (i = files.push(f) - 1))
      return i
    }
    const sets = (m: ReadonlyMap<string, ReadonlySet<string>>): Array<[number, number[]]> =>
      [...m].map(([k, v]) => [id(k), [...v].map(id)])
    // Kinds ride as the sign: `import` targets are stored as `-(id + 1)`.
    const forward: Encoded['forward'] = [...g.forward].map(([from, tos]) => [
      id(from),
      [...tos].map(([to, kind]) => (kind === 'import' ? -(id(to) + 1) : id(to))),
    ])
    const out: Omit<Encoded, 'files'> = {
      forward,
      preciseDirRefs: sets(g.preciseDirRefs),
      dirRefs: sets(g.dirRefs),
      runtimeDirRefs: sets(g.runtimeDirRefs),
      opaque: [...g.opaque].map(id),
      dynamicFiles: [...g.dynamicFiles].map(id),
      lazyImports: sets(g.lazyImports),
      urlResolvedEdges: g.urlResolvedEdges,
      nameOnly: sets(g.nameOnly),
      named: sets(g.named),
      namedDirRefs: sets(g.namedDirRefs),
      ruleDirRefs: sets(g.ruleDirRefs),
    }
    return { files, ...out } satisfies Encoded
  },
  decode: raw => {
    const e = raw as Encoded
    const f = (i: number): string => {
      const name = e.files[i]
      if (name === undefined) throw new Error(`graph cache entry: file id ${i} out of range`)
      return name
    }
    const sets = (pairs: Encoded['dirRefs']): Map<string, Set<string>> =>
      new Map(pairs.map(([k, v]) => [f(k), new Set(v.map(f))]))
    return {
      forward: new Map(
        e.forward.map(([from, tos]) => [
          f(from),
          new Map(tos.map(t => (t < 0 ? [f(-t - 1), 'import' as const] : [f(t), 'path' as const]))),
        ]),
      ),
      dirRefs: sets(e.dirRefs),
      preciseDirRefs: sets(e.preciseDirRefs),
      runtimeDirRefs: sets(e.runtimeDirRefs),
      opaque: new Set(e.opaque.map(f)),
      dynamicFiles: new Set(e.dynamicFiles.map(f)),
      lazyImports: sets(e.lazyImports),
      urlResolvedEdges: e.urlResolvedEdges,
      nameOnly: sets(e.nameOnly),
      named: sets(e.named),
      namedDirRefs: sets(e.namedDirRefs),
      ruleDirRefs: sets(e.ruleDirRefs),
    }
  },
  cacheable: () => true,
  changed: KEY_COVERS_ALL,
  extend: () => RESCAN,
}

type EncodedGuards = Omit<RepoGuardScan, 'edges'> & {
  readonly edges: Array<
    [string, RepoGuardScan['edges'] extends ReadonlyMap<string, infer V> ? V : never]
  >
}

type RepoGuardsModule = typeof import('./test-impact-repo-guards.mts')
/** Loaded lazily like `test-impact.ts` loads it: that module imports `listFastTests` (an import cycle at load). */
const repoGuards = (): RepoGuardsModule =>
  createRequire(import.meta.url)('./test-impact-repo-guards.mts') as RepoGuardsModule

/**
 * A scan is cached unless a derivation FAILED (a failed test is a fail-closed guard the next scan must re-derive). Fresh
 * successful derivations (`misses > 0`) are a pure function of the key like content-cached ones. A stored scan stands
 * in the tree at `root` only while its recorded tree-side inputs still hold there; when only its universe moved it is
 * rebuilt from its per-test entries (`extendRepoGuardScan`).
 */
const guardCodec = (root: string, env: Env): Codec<RepoGuardScan> => ({
  encode: s => ({ ...s, edges: [...s.edges] }) satisfies EncodedGuards,
  decode: raw => {
    const e = raw as EncodedGuards
    return { ...e, edges: new Map(e.edges) }
  },
  cacheable: s => s.cache.failed === 0,
  changed: s => repoGuards().changedRepoGuardInputs(root, s),
  extend: (s, changed) =>
    extendsOnly(changed)
      ? { kind: 'extended', value: repoGuards().extendRepoGuardScan(root, s, env) }
      : RESCAN,
})

const MACHINERY_CODEC: Codec<ReadonlySet<string>> = {
  encode: s => [...s],
  decode: raw => new Set(raw as string[]),
  cacheable: () => true,
  changed: KEY_COVERS_ALL,
  extend: () => RESCAN,
}

/** The session's disk tier: `graph` / `guards` per analysed tree (and the selector), `machinery` per selector. */
export interface TreeGraphCache {
  readonly graph: (root: string, args: unknown, build: () => ImportGraph) => ImportGraph
  readonly guards: (root: string, scan: () => RepoGuardScan) => RepoGuardScan
  readonly machinery: (scan: () => ReadonlySet<string>) => ReadonlySet<string>
}

/** `selectorRoot`: the checkout whose analyser code runs (test-impact-routes.mts `SELECTOR_ROOT`). */
export function treeGraphCache(env: Env, selectorRoot: string): TreeGraphCache {
  const base = env.KOVO_CACHE_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.cache', 'kovo')
  const dir = resolve(base, CACHE_DIR)
  // The session contract: the tree does not change while the session is held, so its identity is read once.
  const identities = new Map<string, TreeIdentity>()
  const identity = (root: string): TreeIdentity => {
    const abs = resolve(root)
    let id = identities.get(abs)
    if (!id) identities.set(abs, (id = treeIdentity(abs, env)))
    return id
  }
  const say = (line: string): void =>
    void process.stderr.write(`test-impact: graph_cache ${line}\n`)

  function cached<T>(
    slot: string,
    trees: ReadonlyArray<readonly [label: string, root: string, scope: TreeScope]>,
    code: ReadonlyArray<readonly [label: string, id: CodeId]>,
    args: unknown,
    codec: Codec<T>,
    compute: () => T,
  ): T {
    const components: Array<[string, string]> = []
    const bypass = (where: string, reason: string): T => {
      say(`slot=${slot} outcome=bypass reason=${JSON.stringify(`${where}: ${reason}`)}`)
      return compute()
    }
    for (const [label, tree, scope] of trees) {
      const id = identity(tree)
      const scoped = id.kind === 'bypass' ? id : scopedId(id.id, id.subtree, scope)
      if (scoped.kind === 'bypass') return bypass(tree, scoped.reason)
      if (scoped.kind === 'id') components.push([label, scoped.id])
    }
    for (const [label, id] of code) {
      const resolved = id()
      if (resolved.kind === 'bypass') return bypass(label, resolved.reason)
      components.push([label, resolved.id])
    }
    components.push(['args', sha(JSON.stringify(args ?? null))])
    const key = sha(JSON.stringify([SCHEMA, ts.version, slot, components]))
    const path = join(dir, `${key}.json`)
    const t0 = performance.now()
    // Why the lookup missed (miss-line telemetry): the key's components, and the stale inputs of a prior entry.
    let missWhy = `inputs=${components.map(([label, id]) => `${label}:${id.slice(0, 12)}`).join(',')}`
    const store = (value: T, outcome: 'miss' | 'extended'): T =>
      publish(slot, key, path, t0, missWhy, codec, value, outcome)
    // Read per lookup: a suite turns the read-only directory on for its real-repo cases alone.
    const shared = readOnlyCacheDir(CACHE_DIR, dir, env)
    for (const from of shared ? [path, join(shared, `${key}.json`)] : [path]) {
      if (!existsSync(from)) continue
      let value: T | undefined
      try {
        const entry = JSON.parse(readFileSync(from, 'utf8')) as Record<string, unknown> | null
        if (entry?.schema === SCHEMA && entry.key === key) value = codec.decode(entry.value)
      } catch (err) {
        say(
          `slot=${slot} outcome=corrupt key=${key.slice(0, 12)} error=${JSON.stringify(String(err))}`,
        )
      }
      if (value === undefined) continue
      const stale = codec.changed(value)
      if (stale.length === 0) {
        if (from === path) touch(path)
        const source = from === path ? '' : ' source=read-only'
        say(
          `slot=${slot} outcome=hit key=${key.slice(0, 12)} ms=${Math.round(performance.now() - t0)}${source}`,
        )
        return value
      }
      missWhy += ` changed=${JSON.stringify(dirtyReason('prior entry inputs', stale))}`
      const extension = codec.extend(value, stale)
      if (extension.kind === 'extended') return store(extension.value, 'extended')
    }
    return store(compute(), 'miss')
  }

  /** Publish one computed (`miss`) or rebuilt (`extended`) value under its key, unless it is uncacheable. */
  function publish<T>(
    slot: string,
    key: string,
    path: string,
    t0: number,
    missWhy: string,
    codec: Codec<T>,
    value: T,
    outcome: 'miss' | 'extended',
  ): T {
    if (!codec.cacheable(value)) {
      say(`slot=${slot} outcome=uncacheable key=${key.slice(0, 12)}`)
      return value
    }
    try {
      mkdirSync(dir, { recursive: true })
      atomicWriteJsonSync(path, { schema: SCHEMA, key, value: codec.encode(value) }, 0)
      prune(dir, path)
      say(
        `slot=${slot} outcome=${outcome} key=${key.slice(0, 12)} ms=${Math.round(performance.now() - t0)} ${missWhy}`,
      )
    } catch (err) {
      // The computed value stands (it never depended on the store); only the next call's warm start is lost.
      say(
        `slot=${slot} outcome=write_failed key=${key.slice(0, 12)} error=${JSON.stringify(String(err))}`,
      )
    }
    return value
  }

  return {
    graph: (root, args, build) =>
      cached(
        'graph',
        [
          ['tree', root, 'whole'],
          ['selector', selectorRoot, 'whole'],
        ],
        [],
        args,
        GRAPH_CODEC,
        build,
      ),
    guards: (root, scan) =>
      cached(
        'guards',
        [['tree', root, 'revalidated']],
        [['analyzer', guardAnalyzerId]],
        null,
        guardCodec(root, env),
        scan,
      ),
    machinery: scan =>
      cached(
        'machinery',
        [['selector', selectorRoot, 'machinery']],
        [],
        null,
        MACHINERY_CODEC,
        scan,
      ),
  }
}

type CodeId = () =>
  | { readonly kind: 'id'; readonly id: string }
  | { readonly kind: 'bypass'; readonly reason: string }
/** The running guard analyser's code identity, read once per process (the checkout's code does not change under it). */
let guardAnalyzerMemo: ReturnType<CodeId> | undefined
const guardAnalyzerId: CodeId = () => (guardAnalyzerMemo ??= analyzerIdAt(GUARD_ANALYZER_ROOT))

function scopedId(
  whole: string,
  subtree: (path: string) => string | null,
  scope: TreeScope,
):
  | { readonly kind: 'id'; readonly id: string }
  | { readonly kind: 'revalidated' }
  | { readonly kind: 'bypass'; readonly reason: string } {
  switch (scope) {
    case 'whole':
      return { kind: 'id', id: whole }
    case 'revalidated':
      return { kind: 'revalidated' }
    case 'machinery': {
      const id = subtree(MACHINERY_SUBTREE)
      return id === null
        ? { kind: 'bypass', reason: `no ${MACHINERY_SUBTREE}/ subtree at HEAD` }
        : { kind: 'id', id }
    }
    default:
      throw new Error(
        `test-impact-graph-cache: unknown scope ${JSON.stringify(scope satisfies never)}`,
      )
  }
}

/** Refresh a hit's mtime (the prune order); a concurrent prune may already have removed it (ENOENT). */
function touch(path: string): void {
  const now = new Date()
  try {
    utimesSync(path, now, now)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}

/** Keep the newest `GRAPH_CACHE_RETAINED` entries by mtime (never `keep`); a concurrent prune may race us: ENOENT. */
function prune(dir: string, keep: string): void {
  const entries: Array<{ path: string; mtimeMs: number }> = []
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.json')) continue
    const path = join(dir, name)
    if (path === keep) continue
    try {
      entries.push({ path, mtimeMs: statSync(path).mtimeMs })
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    }
  }
  entries.sort((a, b) => b.mtimeMs - a.mtimeMs)
  for (const { path } of entries.slice(GRAPH_CACHE_RETAINED - 1)) rmSync(path, { force: true })
}
