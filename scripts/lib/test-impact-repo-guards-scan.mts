/**
 * The repo-guard scan's tree-side half (split out of `test-impact-repo-guards.mts`): per-test cache entries, the
 * inputs a whole scan depends on, their revalidation against a tree, and the assembly of per-test entries into one
 * `RepoGuardScan`. A pure function of the per-test entries, the fast-test universe and the tree's ignored-directory
 * verdicts, so a scan can be rebuilt from cached entries plus only the tests the universe newly gained
 * (`extendRepoGuardScan`): adding an unrelated test never re-validates or re-derives every other test.
 *
 * Deliberately imports no `test-impact.ts`: this module is part of the guard analyser's code identity
 * (`test-impact-repo-guards-analyzer.mts` hashes its relative-import closure), and that module's closure is the whole
 * selector. The caller supplies the universe.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve as resolvePath } from 'node:path'
import { unversionedDirs } from './test-impact-guard-rules.mts'
import { SpecifierFolder } from './test-impact-url-fold.mts'

export type EdgeKind = 'path' | 'directory' | 'import'
/** Reason prefix of a spawned script's directory walk whose root the scan could not fold (unknown reach). */
export const UNRESOLVED_WALK = 'lists an unresolved directory'
/**
 * Reason prefix of a program the scan cannot see into (no repo-script edge: `git ls-files`, a shell pipeline, an
 * unresolved entrypoint) spawned over the repository: it may observe any path, an added root file included, and no
 * edge bounds what it reads (unknown reach).
 */
export const OPAQUE_REPO_SPAWN = 'spawns an opaque program over the repo'
/** Reason prefixes whose reach no edge bounds: any changed path may change the guard's verdict. */
const UNBOUNDED_REACH = [UNRESOLVED_WALK, OPAQUE_REPO_SPAWN] as const

/** One test's derivation: why it is always-on (empty: selectable), its edges, and the signatures it read. */
export interface CacheEntry {
  readonly reasons: readonly string[]
  readonly edges: readonly (readonly [string, EdgeKind])[]
  readonly deps: Readonly<Record<string, string>>
}

/**
 * The tree-side inputs of one scan beside its per-test `entries`: a pure function of the analyser code (keyed
 * separately by the caller), each universe test's entry (a function of that entry's `src:` / `kind:` `deps`), and
 * these. The universe decides which tests exist; `unversioned` (the subset of `dirEdges` over git-ignored content)
 * decides which directory edges keep their test a guard.
 */
export interface RepoGuardInputs {
  readonly universe: readonly string[]
  readonly dirEdges: readonly string[]
  readonly unversioned: readonly string[]
}

/** One repo-guard scan: the guard tests plus the per-host cache traffic it caused (selection-line telemetry). */
export interface RepoGuardScan {
  /** Sorted fast tests (the `listFastTests` universe) that read repository files beyond their own fixtures. */
  readonly tests: readonly string[]
  readonly edges: ReadonlyMap<string, CacheEntry['edges']>
  /**
   * Sorted guards (a subset of `tests`) whose reach no edge bounds: they walk a directory whose root is unresolved,
   * or spawn an opaque program over the repository (`UNBOUNDED_REACH`).
   */
  readonly unboundedReach: readonly string[]
  /** Everything about the analysed tree this result depends on (the graph cache revalidates it on a hit). */
  readonly inputs: RepoGuardInputs
  /**
   * Every universe test's entry, in universe order: its `deps` are rechecked before a stored scan stands, and
   * `extendRepoGuardScan` reuses them when only the universe moved.
   */
  readonly entries: Readonly<Record<string, CacheEntry>>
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

/** The changed-input names `changedRepoGuardInputs` reports besides each stale `src:` / `kind:` dependency key. */
const UNIVERSE_INPUT = 'universe'
const UNVERSIONED_INPUT = 'unversioned'

/**
 * Whether a stored scan with these changed inputs is rebuilt from its own entries (`extendRepoGuardScan`) instead of
 * rescanned: only when every per-test dependency still holds and just the universe / ignored-directory verdicts moved
 * (both are recomputed from the tree by the rebuild). Empty `changed` is a plain hit, never an extension.
 */
export const extendsOnly = (changed: readonly string[]): boolean =>
  changed.length > 0 && changed.every(c => c === UNIVERSE_INPUT || c === UNVERSIONED_INPUT)

const sha = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex')

/** Memoized `src:` / `kind:` dependency signatures of the tree at `root` (one read per file per reader). */
export function depSigReader(root: string): (key: string) => string {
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
 * What `scan` recorded that no longer holds in the tree at `root`, whose current fast-test universe is `universe`.
 * Only a test still in the universe has its `deps` rechecked: a removed test's entry drops out of any rebuild.
 */
export function changedScanInputs(
  root: string,
  scan: Pick<RepoGuardScan, 'inputs' | 'entries'>,
  universe: readonly string[],
): string[] {
  const { inputs, entries } = scan
  const changed: string[] = []
  const same = (a: readonly string[], b: readonly string[]): boolean =>
    a.length === b.length && a.every((x, i) => x === b[i])
  if (!same(universe, inputs.universe)) changed.push(UNIVERSE_INPUT)
  const sigOf = depSigReader(root)
  const deps = new Map<string, string>()
  for (const test of universe)
    if (Object.hasOwn(entries, test))
      for (const [key, sig] of Object.entries(entries[test]!.deps)) deps.set(key, sig)
  for (const [key, sig] of deps) if (sigOf(key) !== sig) changed.push(key)
  if (!same([...unversionedDirs(root, inputs.dirEdges)].sort(), inputs.unversioned))
    changed.push(UNVERSIONED_INPUT)
  return changed
}

/** One scan of the tree at `root` from every `universe` test's entry (each valid there). */
export function assembleRepoGuardScan(
  root: string,
  universe: readonly string[],
  derived: Readonly<Record<string, CacheEntry>>,
  cache: RepoGuardScan['cache'],
): RepoGuardScan {
  const entries: Record<string, CacheEntry> = {}
  for (const test of universe) {
    const entry = derived[test]
    if (!entry) throw new Error(`test-impact-repo-guards: no entry for ${test}`)
    entries[test] = entry
  }
  const all = Object.entries(entries)
  // A directory edge over unversioned content selects nothing: its test stays a repo-wide guard.
  const dirEdges = [
    ...new Set(all.flatMap(([, e]) => e.edges.flatMap(([p, k]) => (k === 'directory' ? [p] : [])))),
  ].sort()
  const unversioned = unversionedDirs(root, dirEdges)
  const guard = (entry: CacheEntry): boolean =>
    entry.reasons.length > 0 ||
    entry.edges.some(([p, k]) => k === 'directory' && unversioned.has(p))
  return {
    edges: new Map(all.filter(([, e]) => e.edges.length > 0).map(([t, e]) => [t, e.edges])),
    tests: all
      .filter(([, e]) => guard(e))
      .map(([t]) => t)
      .sort(),
    unboundedReach: all
      .filter(([, e]) => e.reasons.some(r => UNBOUNDED_REACH.some(p => r.startsWith(p))))
      .map(([t]) => t)
      .sort(),
    inputs: { universe: [...universe], dirEdges, unversioned: [...unversioned].sort() },
    entries,
    cache,
  }
}
