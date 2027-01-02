/**
 * Patch workflow repo plumbing: symlink-safe repo reads and tree copies, unified-diff construction and
 * workspace snapshot/rollback.
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import {
  closeSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
} from 'node:fs'
import { join, relative } from 'node:path'
import type { ScopedRepoPath } from '../../shared/brands.ts'
import {
  mintScopedRepoPath,
  mintScopedScratchPath,
  type ScopedRepoReadPolicy,
} from '../core/fs/scoped-path.ts'
import { isSecretWorkspaceDir } from '../core/fs/secret-workspace-path.ts'
import { err, ok, type Result } from '../core/fx/result.ts'
import { composeSafeCpFilter } from '../core/safe-cp-filter.ts'
import { parseUnifiedDiff } from '../unified-diff.ts'
import { lineAtOffset, patchText, type PatchText } from './patch-text.ts'
import { isPatchWithheldPath } from './patch-path-custody.ts'
import type { RepoRelPath } from './patch-workflow-types.ts'

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

/** H-39 secret exclusion applied by the canonical repo jail to every patch-workflow repo read. */
const PATCH_REPO_READ_POLICY: ScopedRepoReadPolicy = { isSecretPath: isPatchWithheldPath }
/** Mounted repo roots are directories: refuse one that is, or sits below, a credential store (`.ssh`, `.git`, ...). */
const PATCH_REPO_DIR_POLICY: ScopedRepoReadPolicy = { isSecretPath: isSecretWorkspaceDir }

const SKIP_SCAN_DIR_TABLE: Readonly<Record<string, true>> = {
  node_modules: true,
  '.git': true,
  dist: true,
  build: true,
  '.next': true,
  '.venv': true,
  venv: true,
  __pycache__: true,
  target: true,
  vendor: true,
}
const SKIP_SCAN_DIRS: ReadonlySet<string> = new Set(Object.keys(SKIP_SCAN_DIR_TABLE))

export function isSymlink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink()
  } catch {
    return false
  }
}

/** Why a repository file gave no text. Only `absent` says anything about the tree; `unreadable` is no answer. */
export type RepoReadFailure = 'absent' | 'not_regular' | 'unreadable'

export function readRegularFileNoFollow(path: string): Result<string, RepoReadFailure> {
  let fd: number | undefined
  try {
    if (!lstatSync(path).isFile()) return err('not_regular')
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return ok(readFileSync(fd, 'utf8'))
  } catch (cause) {
    if (cause instanceof TypeError) throw cause
    return err((cause as NodeJS.ErrnoException).code === 'ENOENT' ? 'absent' : 'unreadable')
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* ignore */
      }
    }
  }
}

/**
 * Resolve a mounted repo dir through the canonical jail (`mintScopedRepoPath`): the name must stay inside the
 * real `reposDir`, contain no `..`/NUL, cross no symlink in any segment, avoid H-39 secret paths, and name an
 * existing directory. Any rejection throws (fail closed).
 */
export function validateRepoPath(reposDir: string, repo: string): ScopedRepoPath {
  const cleanRepo = repo.replace(/^\/+|\/+$/g, '')
  const repoRoot = cleanRepo ? mintScopedRepoPath(reposDir, cleanRepo, PATCH_REPO_DIR_POLICY) : null
  if (repoRoot === null || !lstatSync(repoRoot).isDirectory()) {
    throw new Error(
      `Mounted repository not found or not patchable (needs a symlink-free, non-secret directory inside the repos root): "${repo}"`,
    )
  }
  return repoRoot
}

/**
 * Safely read a repo-relative regular file through the canonical jail (traversal, any-segment symlink, H-39 secret
 * paths all refused). The admitted path is read verbatim: no prefix is stripped and no alternate spelling probed.
 * A refused path reads as `absent`: the jail does not say whether anything is there.
 */
export function safeReadRepoFile(
  repoRoot: string,
  relFile: RepoRelPath,
): Result<string, RepoReadFailure> {
  const file = mintScopedRepoPath(repoRoot, relFile, PATCH_REPO_READ_POLICY)
  return file === null ? err('absent') : readRegularFileNoFollow(file)
}

/**
 * Copy a repo into an isolated work dir without following links (optionally excluding H-39 sensitive entries and
 * repo-root directories named in `skipRootDirs`, e.g. installed-dependency trees the caller copies separately).
 */
export function copyRepoTreeWithoutSymlinks(
  repoRoot: string,
  destRoot: string,
  options: { excludeSensitive?: boolean; skipRootDirs?: readonly string[] } = {},
): void {
  const excludeSensitive = options.excludeSensitive === true
  const skipRoot = new Set((options.skipRootDirs ?? []).map(name => join(repoRoot, name)))
  cpSync(repoRoot, destRoot, {
    recursive: true,
    dereference: false,
    verbatimSymlinks: false,
    filter: composeSafeCpFilter(repoRoot, src => {
      if (isSymlink(src) || skipRoot.has(src)) return false
      if (!excludeSensitive || src === repoRoot) return true
      const relPosix = relative(repoRoot, src).replace(/\\/g, '/')
      if (!relPosix || relPosix.startsWith('..')) return false
      return lstatSync(src).isDirectory()
        ? !isSecretWorkspaceDir(relPosix)
        : !isPatchWithheldPath(relPosix)
    }),
  })
  const stack: string[] = [destRoot]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (isSymlink(full))
        throw new Error(`Refusing patch work copy containing a symlink: ${entry.name}`)
      if (entry.isDirectory()) stack.push(full)
    }
  }
}

/**
 * Build a hunk-counted unified diff replacing `fixBefore` with `fixAfter` (mid-line snippets included). `fixBefore` must
 * occur exactly once: an ambiguous snippet throws with every matching line, never picking an occurrence.
 */
export function buildUnifiedDiffFromSnippet(
  relFile: string,
  originalContent: string,
  fixBefore: string,
  fixAfter: string,
): { diff: string; startLine: number; endLine: number } {
  const orig = patchText(originalContent),
    before = patchText(fixBefore),
    after = patchText(fixAfter)
  if (!before.lf) throw new Error(`fixBefore snippet cannot be empty for ${relFile}.`)

  const idx = orig.lf.indexOf(before.lf)
  if (idx === -1) throw new Error(`fixBefore snippet not found verbatim in ${relFile}.`)
  const matchLines: number[] = []
  for (let at = idx; at !== -1; at = orig.lf.indexOf(before.lf, at + 1))
    matchLines.push(lineAtOffset(orig, at))
  if (matchLines.length > 1)
    throw new Error(
      `fixBefore snippet matches ${matchLines.length} places in ${relFile} (lines ${matchLines.join(', ')}); ` +
        'extend it with surrounding lines until it matches exactly once.',
    )

  const updated = patchText(
    orig.lf.slice(0, idx) + after.lf + orig.lf.slice(idx + before.lf.length),
  )
  const origLines = orig.lines,
    newLines = updated.lines
  const startLine = lineAtOffset(orig, idx)
  const matchEnd = idx + before.lf.length
  const endProbe = matchEnd > idx && before.endsWithLf ? matchEnd - 1 : matchEnd
  const endLine = Math.min(origLines.length, Math.max(startLine, lineAtOffset(orig, endProbe)))
  const newEndLine = Math.max(startLine - 1, endLine + (newLines.length - origLines.length))

  const ctxStart = Math.max(0, startLine - 3)
  const oldCtxEnd = Math.min(origLines.length, endLine + 2)
  const preCtx = origLines.slice(ctxStart, startLine - 1).map(l => ' ' + l)
  const removed = origLines.slice(startLine - 1, endLine).map(l => '-' + l)
  const added = newLines.slice(startLine - 1, newEndLine).map(l => '+' + l)
  const postCtx = origLines.slice(endLine, oldCtxEnd).map(l => ' ' + l)
  return {
    diff:
      [
        `--- a/${relFile}`,
        `+++ b/${relFile}`,
        `@@ -${ctxStart + 1},${preCtx.length + removed.length + postCtx.length} +${ctxStart + 1},${preCtx.length + added.length + postCtx.length} @@`,
        ...preCtx,
        ...removed,
        ...added,
        ...postCtx,
      ].join('\n') + '\n',
    startLine,
    endLine,
  }
}

export function isFixAfterInChangedHunks(
  parsedPatches: ReturnType<typeof parseUnifiedDiff>,
  primaryRelFile: RepoRelPath,
  patched: PatchText,
  fixBefore: PatchText,
  fixAfter: PatchText,
): boolean {
  const matching = parsedPatches.filter(fp => fp.normalizedPath === primaryRelFile)
  if (!matching.length) return false
  if (fixAfter.lf.trim() === '') {
    const removed = matching.flatMap(fp =>
      fp.hunks.flatMap(h => h.entries.filter(e => e.kind === 'remove').map(e => e.text)),
    )
    const beforeNonEmpty = fixBefore.lines.filter(l => l.trim() !== '')
    const ok =
      beforeNonEmpty.length === 0
        ? removed.length > 0
        : beforeNonEmpty.every(line => removed.some(r => r.includes(line) || line.includes(r)))
    return ok && !patched.lf.includes(fixBefore.lf)
  }
  const targetAfter = fixAfter.lines.join('\n')
  const targetLines = fixAfter.lines.filter(l => l.trim() !== '')
  const beforeSet = new Set(fixBefore.lines)
  const changed = targetLines.filter(l => !beforeSet.has(l))
  const required = changed.length > 0 ? changed : targetLines
  for (const fp of matching) {
    for (const h of fp.hunks) {
      const added = h.entries.filter(e => e.kind === 'add').map(e => e.text)
      if (added.join('\n').includes(targetAfter)) return true
      const newBlock = h.entries
        .filter(e => e.kind === 'add' || e.kind === 'context')
        .map(e => e.text)
        .join('\n')
      if (
        newBlock.includes(targetAfter) &&
        required.length > 0 &&
        required.every(line => added.some(a => a === line || a.includes(line)))
      )
        return true
    }
  }
  return false
}

export function restoreWorkspaceSnapshot(targetDir: string, backupDir: string): void {
  if (!existsSync(targetDir) || !existsSync(backupDir)) return
  for (const entry of readdirSync(targetDir))
    rmSync(join(targetDir, entry), { recursive: true, force: true })
  copyRepoTreeWithoutSymlinks(backupDir, targetDir)
}

export function workspaceMatchesBackupForPaths(
  targetDir: string,
  backupDir: string,
  touchedPaths: readonly RepoRelPath[],
): boolean {
  for (const rel of touchedPaths) {
    // Scratch jail: an escaping, traversing, or symlinked touched path can never prove a clean workspace.
    const tPath = mintScopedScratchPath(targetDir, rel),
      bPath = mintScopedScratchPath(backupDir, rel)
    if (tPath === null || bPath === null) return false
    const target = readRegularFileNoFollow(tPath),
      backup = readRegularFileNoFollow(bPath)
    const same = target.ok
      ? backup.ok && target.value === backup.value
      : target.error === 'absent' && !backup.ok && backup.error === 'absent'
    if (!same) return false
  }
  return true
}

export function buildIdentityDiffForDir(
  rootDir: string,
  preferredRelFiles: readonly RepoRelPath[],
): string | null {
  const tryFile = (rel: string): string | null => {
    const file = mintScopedRepoPath(rootDir, rel, PATCH_REPO_READ_POLICY)
    const content = file === null ? null : readRegularFileNoFollow(file)
    // Any readable file serves for a no-op diff, so one that gives no text is passed over whatever the reason.
    if (!content?.ok || !content.value) return null
    const firstLine = patchText(content.value).lines[0] ?? ''
    return [
      `--- a/${rel}`,
      `+++ b/${rel}`,
      '@@ -1,1 +1,1 @@',
      `-${firstLine}`,
      `+${firstLine}`,
      '',
    ].join('\n')
  }
  for (const rel of preferredRelFiles) {
    const d = tryFile(rel)
    if (d) return d
  }
  const stack: string[] = ['']
  while (stack.length > 0) {
    const relDir = stack.pop()!,
      absDir = relDir ? join(rootDir, relDir) : rootDir
    let entries
    try {
      entries = readdirSync(absDir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      const relPosix = relDir ? `${relDir}/${entry.name}` : entry.name
      if (isSymlink(join(absDir, entry.name))) continue
      if (entry.isDirectory()) {
        if (!SKIP_SCAN_DIRS.has(entry.name)) stack.push(relPosix)
      } else if (entry.isFile()) {
        const d = tryFile(relPosix)
        if (d) return d
      }
    }
  }
  return null
}
