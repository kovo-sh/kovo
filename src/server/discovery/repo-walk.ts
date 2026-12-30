/**
 * Bounded, symlink-free, secret-free, gitignore-aware repo-root source walk (one read per file): pure `node:fs`, zero
 * parser / AST imports. Consumers name their own source family (`exts`); siblings are walked in code-unit lexicographic order (no
 * directory-name vocabulary). Truncation is reported, never silent.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligationScanBudgets } from '../run-safety-budgets.ts'
import {
  emptyWithheldTally,
  workspacePathCustodyOf,
  type WithheldTally,
} from '../core/fs/secret-workspace-path.ts'
import { sourceFileKindOf } from '../core/fs/source-code-extensions.ts'
import { assertNever } from '../../shared/run-status.ts'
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
/**
 * Why source the walk was asked for is missing from the index. `max_depth`, `unreadable` (on a directory) and
 * `walk_budget` stand for a whole subtree / the rest of the walk; `no_grammar` is program source or a template the caller
 * asked for no reading of (never opened). Policy exclusions (ignored, vendored, test, secret and symlinked paths) are out of scope by
 * contract and are not gaps.
 */
export type RepoWalkSkipReason =
  | 'oversize'
  | 'unreadable'
  | 'binary'
  | 'max_depth'
  | 'walk_budget'
  | 'no_grammar'

/** How much of a source path the graph holds: its extracted text, or only its name and why nothing more. */
export type SourceFileCoverage =
  | { readonly kind: 'indexed' }
  | { readonly kind: 'listed_only'; readonly reason: RepoWalkSkipReason }

/** What the walk does with a file, by its extension alone (no body is read to decide). */
export type SourceFileEligibility =
  | { readonly kind: 'grammar_backed' }
  /** Program source or a template the caller has no grammar for: a recorded gap, never a silent drop. */
  | { readonly kind: 'unmapped_source'; readonly ext: string }
  /** Data, configuration, style or an extensionless file. */
  | { readonly kind: 'non_source_asset' }

export function sourceFileEligibilityOf(
  ext: string,
  grammarExts: ReadonlySet<string>,
): SourceFileEligibility {
  if (grammarExts.has(ext)) return { kind: 'grammar_backed' }
  const kind = sourceFileKindOf(ext)
  switch (kind) {
    case 'code':
    case 'template':
      return { kind: 'unmapped_source', ext }
    case 'non_source_asset':
      return { kind }
    default:
      return assertNever(kind, 'SourceFileKind')
  }
}
export interface RepoWalkSkip {
  /** Repo-relative path (`.` = the repo root); for `walk_budget`, the first path that was not visited. */
  readonly rel: string
  readonly reason: RepoWalkSkipReason
  readonly detail: string
}
export interface RepoSourceIndex {
  readonly files: readonly RepoSourceFile[]
  readonly truncated: boolean
  readonly bytesRead: number
  /** Files skipped for exceeding `maxFileBytes` (never read; structured truncation telemetry). */
  readonly oversizeSkipped?: number
}

const errnoOf = (err: unknown): string =>
  (err as NodeJS.ErrnoException | null)?.code ?? 'unknown error'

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
/**
 * Test-runner file names. The JUnit / PHPUnit `*Test` suffix is a PascalCase word, so it is matched case-sensitively:
 * `OrderTest.java` is a test, `Latest.java` and `Contest.php` are production source.
 */
const isTestFile = (name: string): boolean => {
  const n = name.toLowerCase()
  return (
    n.includes('.test.') ||
    n.includes('.spec.') ||
    n.endsWith('_test.go') ||
    n.startsWith('test_') ||
    n.endsWith('_test.py') ||
    n.endsWith('_spec.rb') ||
    name.endsWith('Test.java') ||
    name.endsWith('Test.php') ||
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
 * family (the obligation pass derives it from its consumers). Every coverage gap is one `skipped` row; `truncated` is
 * true when a budget or an unreadable path (never a merely oversize, binary or grammarless file) left source out;
 * `withheld` counts the source files path custody kept out.
 */
export function buildRepoSourceIndex(
  repoRoot: string,
  budgets: DataAccessObligationScanBudgets,
  opts: {
    readonly extraSkipDirs?: ReadonlySet<string>
    readonly exts: ReadonlySet<string>
    /** Exact file names skipped before read / budget count. */
    readonly skipFileNames?: ReadonlySet<string>
  },
): RepoSourceIndex & {
  readonly oversizeSkipped: number
  readonly skipped: readonly RepoWalkSkip[]
  readonly withheld: WithheldTally
} {
  const skipDir = (name: string): boolean =>
    isPrunedDir(name) || opts.extraSkipDirs?.has(name) === true
  const exts = opts.exts
  let root: string
  try {
    root = realpathSync(repoRoot)
  } catch (err) {
    const skipped: RepoWalkSkip[] = [{ rel: '.', reason: 'unreadable', detail: errnoOf(err) }]
    const withheld = emptyWithheldTally()
    return { files: [], truncated: true, bytesRead: 0, oversizeSkipped: 0, skipped, withheld }
  }
  const withheld = emptyWithheldTally()
  const files: RepoSourceFile[] = []
  const skipped: RepoWalkSkip[] = []
  let bytesRead = 0,
    budgetSpent = false,
    incomplete = false,
    oversizeSkipped = 0
  const dropUnread = (rel: string, reason: 'unreadable' | 'max_depth', detail: string): void => {
    incomplete = true
    skipped.push({ rel, reason, detail })
  }
  const visit = (abs: string, rel: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    if (budgetSpent) return
    let names: string[],
      local = scopes
    try {
      names = [...readdirSync(abs)].sort()
    } catch (err) {
      dropUnread(rel || '.', 'unreadable', errnoOf(err))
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
      else if (ignore.kind === 'unreadable') incomplete = true
    }
    for (const name of names) {
      if (budgetSpent) return
      if (files.length >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) {
        budgetSpent = true
        const detail =
          files.length >= budgets.maxFiles
            ? `file budget ${budgets.maxFiles} spent`
            : `byte budget ${budgets.maxTotalBytes} spent`
        skipped.push({ rel: rel ? `${rel}/${name}` : name, reason: 'walk_budget', detail })
        return
      }
      if ((name.startsWith('.') && name !== '.') || opts.skipFileNames?.has(name)) continue
      const childAbs = join(abs, name),
        childRel = rel ? `${rel}/${name}` : name
      let st
      try {
        st = lstatSync(childAbs, { throwIfNoEntry: false })
      } catch (err) {
        dropUnread(childRel, 'unreadable', errnoOf(err)) // listable but not searchable directory
        continue
      }
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        const pruned = skipDir(name) || isTestTreeDir(name) || isIgnored(local, childRel, true)
        if (pruned) continue
        if (depth < budgets.maxDepth) visit(childAbs, childRel, depth + 1, local)
        else dropUnread(childRel, 'max_depth', `directory depth budget ${budgets.maxDepth}`)
        continue
      }
      const ext = extOf(name)
      const eligibility = sourceFileEligibilityOf(ext, exts)
      if (!st.isFile() || eligibility.kind === 'non_source_asset' || isTestFile(name)) continue
      if (isIgnored(local, childRel, false)) continue
      const custody = workspacePathCustodyOf(childRel)
      if (custody.kind === 'withheld') {
        withheld[custody.cause] += 1
        continue
      }
      switch (eligibility.kind) {
        case 'unmapped_source': {
          const detail = `no grammar for ${eligibility.ext}`
          skipped.push({ rel: childRel, reason: 'no_grammar', detail })
          continue
        }
        case 'grammar_backed':
          break
        default:
          assertNever(eligibility, 'SourceFileEligibility')
      }
      if (st.size > budgets.maxFileBytes) {
        oversizeSkipped += 1
        const detail = `${st.size} bytes > ${budgets.maxFileBytes}`
        skipped.push({ rel: childRel, reason: 'oversize', detail })
        continue
      }
      let text: string
      try {
        text = readFileSync(childAbs, 'utf8')
      } catch (err) {
        dropUnread(childRel, 'unreadable', errnoOf(err))
        continue
      }
      if (text.includes('\u0000')) {
        skipped.push({ rel: childRel, reason: 'binary', detail: 'contains a NUL byte' })
        continue
      }
      bytesRead += text.length
      files.push({ rel: childRel, ext, text })
    }
  }
  visit(root, '', 0, [])
  const truncated = budgetSpent || incomplete
  return { files, truncated, bytesRead, oversizeSkipped, skipped, withheld }
}

// ---- logical router markers + GraphQL SDL ---------------------------------------------------------------------
