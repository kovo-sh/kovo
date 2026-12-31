/**
 * Scope rules of the repo-guard scan (`test-impact-repo-guards.mts`): where one `node:fs` effect lands.
 *
 * A located effect is narrowed to the smallest edge the selector can still match on add / modify / delete:
 *   - an exact read of a non-directory: a `path` edge;
 *   - any other effect below a non-root directory (an exact listing, a non-exact path folded to its directory
 *     boundary, a glob base): a `directory` edge, which selects the test for ANY changed path below it (the
 *     selector matches the changed path string, so an added or deleted file matches too);
 *   - an effect at the repository root: `repo`, the always-on guard (fail closed).
 * A directory edge counts only over versioned content (`unversionedDirs`): a diff never names a git-ignored file.
 */
import { spawnSync } from 'node:child_process'
import { lstatSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript-v6'
import { importTable } from './test-impact-guard-syntax.mts'
import { unwrap } from './test-impact-url-fold.mts'

export type FsEffect = 'list' | 'read' | 'glob'
/** A repo location: repo-relative POSIX path (`''` = root); `exact` = fully known, else the known leading directory. */
export type RepoLoc = { readonly rel: string; readonly exact: boolean }
/**
 * How a location was found: `folded` = the fs argument itself folded to it; `derived` = a repo path found INSIDE an
 * argument that did not fold whole (`derivedLocs`): the effect lands at or below it, never at a known exact file.
 */
export type LocOrigin = 'folded' | 'derived'
type FsScope =
  | { readonly kind: 'path'; readonly rel: string }
  | { readonly kind: 'directory'; readonly rel: string }
  | { readonly kind: 'repo' }

const REPO: FsScope = { kind: 'repo' }
const GLOB_MAGIC = /[*?[\]{}()!+@]/

const directory = (rel: string): FsScope =>
  rel === '' || rel === '.' ? REPO : { kind: 'directory', rel }

/**
 * Leading non-magic directory of a glob pattern location (`src/**\/*.ts` → `src`; `*.md` → `''`). A non-exact
 * location is already cut at a directory boundary; a fully literal exact pattern names one path (its parent bounds it).
 */
function globBase(loc: RepoLoc): string {
  const segments = loc.rel.split('/')
  const magic = segments.findIndex(s => GLOB_MAGIC.test(s))
  if (magic !== -1) return segments.slice(0, magic).join('/')
  return loc.exact ? segments.slice(0, -1).join('/') : loc.rel
}

/**
 * Edge for one located fs effect. `kindOf` = repo path kind; `globOptions` = the glob call passes options (`cwd` /
 * `exclude` may move its base: fail closed).
 */
export function fsScope(
  effect: FsEffect,
  loc: RepoLoc,
  origin: LocOrigin,
  kindOf: (rel: string) => 'file' | 'dir' | null,
  globOptions: boolean,
): FsScope {
  if (loc.rel === '') return REPO
  if (effect === 'glob') return globOptions ? REPO : directory(globBase(loc))
  // A derived location is a path the argument was built from: a directory bounds it, a file or name prefix
  // (`mkdtempSync(join(ROOT, 'out-'))`) is bounded by its parent directory.
  if (origin === 'derived')
    return directory(kindOf(loc.rel) === 'dir' ? loc.rel : posix.dirname(loc.rel))
  if (effect === 'read' && loc.exact && kindOf(loc.rel) !== 'dir')
    return { kind: 'path', rel: loc.rel }
  return directory(loc.rel)
}

const TEMP_FACTORIES: Readonly<Record<string, readonly string[]>> = {
  fs: ['mkdtemp', 'mkdtempSync'],
  'node:fs': ['mkdtemp', 'mkdtempSync'],
  'fs/promises': ['mkdtemp'],
  'node:fs/promises': ['mkdtemp'],
  os: ['tmpdir'],
  'node:os': ['tmpdir'],
}

/**
 * `mkdtemp` / `mkdtempSync` / `tmpdir()` call (named, namespace or default import): a fresh temp directory. Its
 * prefix argument names where the directory is CREATED, never existing repo content, so a path derived from it
 * does not observe the repo.
 */
export function isFreshTempDirCall(n: ts.Node): boolean {
  if (!ts.isCallExpression(n)) return false
  const callee = unwrap(n.expression)
  const table = importTable(n.getSourceFile())
  let module: string | undefined
  let name: string | undefined
  if (ts.isIdentifier(callee)) {
    const imp = table.get(callee.text)
    if (imp && imp.name !== '*' && imp.name !== 'default') ({ module, name } = imp)
  } else if (ts.isPropertyAccessExpression(callee)) {
    let owner = unwrap(callee.expression)
    if (ts.isPropertyAccessExpression(owner) && owner.name.text === 'promises')
      owner = unwrap(owner.expression)
    const imp = ts.isIdentifier(owner) ? table.get(owner.text) : undefined
    if (imp && (imp.name === '*' || imp.name === 'default' || imp.name === 'promises')) {
      module = imp.module
      name = callee.name.text
    }
  }
  return module !== undefined && name !== undefined && !!TEMP_FACTORIES[module]?.includes(name)
}

/**
 * A bare npm package specifier (`zod`, `@scope/pkg/sub`): code outside the repository, versioned by the lockfile.
 * `#` subpath imports (the repo's own package map) and URL / absolute specifiers stay unanalyzed.
 */
export const isPackageSpecifier = (spec: string): boolean =>
  spec.length > 0 &&
  !spec.startsWith('#') &&
  !spec.startsWith('.') &&
  !spec.startsWith('/') &&
  !/^[a-z][a-z0-9+.-]*:/i.test(spec)

/**
 * Directory-edge targets whose content a diff can never name, so the edge alone cannot select its test: at or
 * below a git-ignored path (generated or scratch output, e.g. the UI build), or holding an ignored path that exists.
 * Outside a git work tree there is no versioned view: every directory fails closed.
 */
export function unversionedDirs(root: string, dirs: readonly string[]): ReadonlySet<string> {
  if (dirs.length === 0) return new Set()
  const git = (args: readonly string[], input?: string) =>
    spawnSync('git', ['-C', root, ...args], {
      encoding: 'utf8',
      input,
      maxBuffer: Number.POSITIVE_INFINITY,
    })
  const nul = (text: string): string[] =>
    text
      .split('\0')
      .filter(Boolean)
      .map(p => p.replace(/\/+$/, ''))
  // Existing ignored paths (wholly ignored directories collapsed): catches ignored content below a directory edge.
  const listed = git([
    'ls-files',
    '-z',
    '--others',
    '--ignored',
    '--exclude-standard',
    '--directory',
  ])
  if (listed.error || listed.status !== 0) return new Set(dirs)
  const ignored = nul(listed.stdout)
  const out = new Set(
    dirs.filter(d => ignored.some(p => p === d || p.startsWith(`${d}/`) || d.startsWith(`${p}/`))),
  )
  // Ignore patterns: also a directory that does not exist yet (a build output before the build ran).
  // Git refuses the whole question when one path leads through a link (a linked `node_modules`), and a diff never names
  // a file behind one.
  const linked = (d: string): boolean =>
    lstatSync(join(root, d), { throwIfNoEntry: false })?.isSymbolicLink() === true ||
    (d.includes('/') && linked(posix.dirname(d)))
  for (const d of dirs) if (linked(d)) out.add(d)
  const rest = dirs.filter(d => !out.has(d))
  if (rest.length === 0) return out
  const matched = git(['check-ignore', '-z', '--stdin'], rest.map(d => `${d}/`).join('\0'))
  if (matched.error || (matched.status !== 0 && matched.status !== 1)) return new Set(dirs)
  for (const d of nul(matched.stdout)) out.add(d)
  return out
}
