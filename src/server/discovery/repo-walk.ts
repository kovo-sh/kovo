/**
 * Bounded, symlink-free, secret-free, gitignore-aware repo-root source walk (one read per file): pure `node:fs`, zero
 * parser / AST imports. Consumers name their own source family (`exts`); the walk orders siblings server-first so a tight
 * `maxFiles` budget indexes a monorepo's backend before its frontend. Truncation is reported, never silent.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligationScanBudgets } from '../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../core/fs/secret-workspace-path.ts'
import {
  isIgnored,
  NOISE_DIRS,
  parseGitignore,
  PRUNED_DIRS,
  type IgnoreRule,
  type IgnoreScope,
} from './route-ir/walker.ts'

export interface RepoSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
export interface RepoSourceIndex {
  readonly files: readonly RepoSourceFile[]
  readonly truncated: boolean
  readonly bytesRead: number
  /** Files skipped for exceeding `maxFileBytes` (never read; structured truncation telemetry). */
  readonly oversizeSkipped?: number
}

/** Directory pruned before descent: the shared vendored / build-output / fixture registry, or the repo's own `.gitignore`. */
const isPrunedDir = (name: string): boolean => PRUNED_DIRS.has(name) || NOISE_DIRS.has(name)
/**
 * Test-runner tree (`test/`, `tests/`, `spec/`, `specs/`, `__tests__/`): the directory form of the same `test` / `spec`
 * discovery markers {@link isTestFile} applies to file names (underscores and a plural `s` folded away).
 */
const isTestTreeDir = (name: string): boolean => {
  const n = name.toLowerCase().split('_').join(''),
    stem = n.endsWith('s') ? n.slice(0, -1) : n
  return stem === 'test' || stem === 'spec'
}
const isTestFile = (name: string): boolean => {
  const n = name.toLowerCase()
  return (
    n.includes('.test.') ||
    n.includes('.spec.') ||
    n.endsWith('_test.go') ||
    n.startsWith('test_') ||
    n.endsWith('_test.py') ||
    n.endsWith('_spec.rb') ||
    n.endsWith('test.java') ||
    n.endsWith('test.php') ||
    n.endsWith('.d.ts') ||
    n.includes('.stories.') ||
    n.includes('.story.') ||
    n.includes('.cy.') ||
    n.endsWith('.min.js')
  )
}
const extOf = (name: string): string => {
  const dot = name.lastIndexOf('.')
  return dot > 0 ? name.slice(dot).toLowerCase() : ''
}

/** Directory-name tokens walked first (server tier) / last (client tier); everything else sits in between. */
const SERVER_WALK_TOKENS: ReadonlySet<string> = new Set([
  'server',
  'servers',
  'backend',
  'backends',
  'api',
  'apis',
  'prisma',
  'orm',
  'graphql',
  'trpc',
  'resolver',
  'resolvers',
  'controller',
  'controllers',
  'model',
  'models',
  'handler',
  'handlers',
  'route',
  'routes',
  'action',
  'actions',
])
const CLIENT_WALK_TOKENS: ReadonlySet<string> = new Set([
  'front',
  'frontend',
  'frontends',
  'ui',
  'web',
  'webapp',
  'website',
  'client',
  'clients',
  'mobile',
  'doc',
  'docs',
  'storybook',
  'stories',
  'test',
  'tests',
  'e2e',
])
/** Name tokens: split on non-alphanumerics and camelCase boundaries (`acme-server`, `appServer` -> `server`). */
const walkTokensOf = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
/** Walk tier: 0 = server/backend/data-access, 1 = neutral, 2 = frontend/docs/test. A server token always wins. */
export function repoWalkPriority(name: string): 0 | 1 | 2 {
  const tokens = walkTokensOf(name)
  if (tokens.some(t => SERVER_WALK_TOKENS.has(t))) return 0
  return tokens.some(t => CLIENT_WALK_TOKENS.has(t)) ? 2 : 1
}
/**
 * Deterministic server-first sibling order: under a tight `maxFiles` budget a monorepo's backend
 * (`packages/app-server`) is indexed before its frontend (`packages/app-front`); ties stay code-unit lexicographic.
 */
export function orderRepoWalkEntries(names: readonly string[]): string[] {
  return names
    .map(name => ({ name, tier: repoWalkPriority(name) }))
    .sort((a, b) => a.tier - b.tier || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map(e => e.name)
}

type WalkIgnoreFile =
  | { readonly kind: 'rules'; readonly rules: readonly IgnoreRule[]; readonly bytes: number }
  | { readonly kind: 'not_regular_file' }
  | { readonly kind: 'oversize' }
  | { readonly kind: 'unreadable' }
/** lstat-gated `.gitignore` read: symlinks, devices, FIFOs and dirs are never opened; size is checked before the read. */
function readWalkIgnoreFile(path: string, maxFileBytes: number): WalkIgnoreFile {
  let st
  try {
    st = lstatSync(path, { throwIfNoEntry: false })
  } catch {
    return { kind: 'unreadable' }
  }
  if (!st || !st.isFile()) return { kind: 'not_regular_file' }
  if (st.size > maxFileBytes) return { kind: 'oversize' }
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch {
    return { kind: 'unreadable' }
  }
  if (text.length > maxFileBytes) return { kind: 'oversize' } // grew between lstat and read
  return { kind: 'rules', rules: parseGitignore(text), bytes: text.length }
}

/**
 * Bounded, symlink-free, secret-free, gitignore-aware repo-root source walk shared by every adapter (one read per file).
 * Nested `.gitignore` files (the repo's own declaration of generated / vendored trees) and the shared pruned-dir registry
 * skip trees before they count against `maxFiles`; `extraSkipDirs` lets a caller skip more; `exts` is the caller's source
 * family (the obligation pass derives it from its consumers).
 */
export function buildRepoSourceIndex(
  repoRoot: string,
  budgets: DataAccessObligationScanBudgets,
  opts: {
    readonly extraSkipDirs?: ReadonlySet<string>
    readonly exts: ReadonlySet<string>
    /** Exact file names skipped before read / budget count; `preserveLexOrder` keeps UI / web modules un-demoted. */
    readonly skipFileNames?: ReadonlySet<string>
    readonly preserveLexOrder?: boolean
  },
): RepoSourceIndex & { readonly oversizeSkipped: number } {
  const skipDir = (name: string): boolean =>
    isPrunedDir(name) || opts.extraSkipDirs?.has(name) === true
  const exts = opts.exts
  let root: string
  try {
    root = realpathSync(repoRoot)
  } catch {
    return { files: [], truncated: false, bytesRead: 0, oversizeSkipped: 0 }
  }
  const files: RepoSourceFile[] = []
  let bytesRead = 0,
    truncated = false,
    oversizeSkipped = 0,
    unreadableDirs = 0
  const visit = (abs: string, rel: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    if (truncated) return
    let names: string[],
      local = scopes
    try {
      names = opts.preserveLexOrder
        ? [...readdirSync(abs)].sort()
        : orderRepoWalkEntries(readdirSync(abs))
    } catch {
      unreadableDirs += 1
      return
    } // unlistable dir: the subtree is dropped and reported
    if (names.includes('.gitignore')) {
      // Same custody as a source file: regular file only (never a symlink / device / dir), within `maxFileBytes`,
      // counted against `maxTotalBytes`. A rejected or unreadable `.gitignore` keeps the walk going without its rules.
      const ignore = readWalkIgnoreFile(join(abs, '.gitignore'), budgets.maxFileBytes)
      if (ignore.kind === 'rules') {
        bytesRead += ignore.bytes
        local = [...scopes, { base: rel, rules: ignore.rules }]
      } else if (ignore.kind === 'oversize') oversizeSkipped += 1
      else if (ignore.kind === 'unreadable') unreadableDirs += 1
    }
    for (const name of names) {
      if (files.length >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) {
        truncated = true
        return
      }
      if ((name.startsWith('.') && name !== '.') || opts.skipFileNames?.has(name)) continue
      const childAbs = join(abs, name),
        childRel = rel ? `${rel}/${name}` : name
      const st = lstatSync(childAbs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        const pruned = skipDir(name) || isTestTreeDir(name) || isIgnored(local, childRel, true)
        if (depth < budgets.maxDepth && !pruned) visit(childAbs, childRel, depth + 1, local)
        continue
      }
      const ext = extOf(name)
      if (!st.isFile() || !exts.has(ext) || isTestFile(name) || isSecretWorkspacePath(childRel))
        continue
      if (isIgnored(local, childRel, false)) continue
      if (st.size > budgets.maxFileBytes) {
        oversizeSkipped += 1
        continue
      }
      let text: string
      try {
        text = readFileSync(childAbs, 'utf8')
      } catch {
        continue
      }
      if (text.includes('\u0000')) continue
      bytesRead += text.length
      files.push({ rel: childRel, ext, text })
    }
  }
  visit(root, '', 0, [])
  return { files, truncated: truncated || unreadableDirs > 0, bytesRead, oversizeSkipped }
}

// ---- logical router markers + GraphQL SDL ---------------------------------------------------------------------
