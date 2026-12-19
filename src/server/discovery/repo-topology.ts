/**
 * `$0` universal repo topology digest: ONE symlink-free, gitignore-aware, secret-filtered walk enumerating every
 * non-binary text file of a repository — source code AND executable template / markup / schema / spec files (view
 * templates, XML descriptors, SQL, GraphQL, protobuf, YAML) — so an agent sees the whole repo shape (including
 * parenthesized route-group directories, kept verbatim) before reading any slice. No framework or app knowledge:
 * the only classification is the file extension, and it only feeds counts.
 *
 *   repo-files.txt  every admitted repo-relative path, one per line (sorted walk order);
 *   repo-tree.md    byte-budgeted extension histogram + the folded directory tree (single-child chains collapsed into
 *                   one path line; raw subtree file / entrypoint counts; shallowest rows kept first, omissions counted).
 *
 * Ceilings: the shared route-IR walk ceilings (`DEFAULT_ROUTE_IR_BUDGET` files / depth) plus the registered digest
 * guards (`core/budgets/run-safety-budgets-repo-topology.ts`). Every dropped entry (file ceiling, depth ceiling,
 * unlistable directory, unreadable file) is counted in `truncated`; nothing is dropped silently. Pruned vendored /
 * build trees, gitignored paths, symlinks, binaries (NUL byte in the sniff window) and `isSensitiveRepoPath` paths
 * are excluded by design, not truncation. An unreadable repository root fails fast.
 */
import { closeSync, openSync, readdirSync, readFileSync, readSync } from 'node:fs'
import type { Dirent } from 'node:fs'
import { extname, join } from 'node:path'
import {
  REPO_TOPOLOGY_TEXT_SNIFF_BYTES,
  REPO_TOPOLOGY_TREE_MAX_BYTES,
} from '../core/budgets/run-safety-budgets-repo-topology.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import { isSensitiveRepoPath } from '../core/repo-sensitive-filter.ts'
import type { RouteIRBudget } from './route-ir/types.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  isIgnored,
  NOISE_DIRS,
  parseGitignore,
  PRUNED_DIRS,
  type IgnoreScope,
} from './route-ir/walker.ts'

export const REPO_FILES_DOC = 'repo-files.txt'
/** The byte-budgeted topology digest doc (`/kovo-shared/repo-tree.md` on the run-shared plane). */
export const REPO_TREE_DOC = 'repo-tree.md'
export const REPO_TOPOLOGY_DOCS: readonly string[] = [REPO_FILES_DOC, REPO_TREE_DOC]

const NO_EXT = '(none)'

export interface RepoTopologyTelemetry {
  /** Admitted text files (lines of `repo-files.txt`). */
  readonly files: number
  /** Entries dropped by a walk ceiling or an unreadable entry (lower bound: a depth-pruned dir counts once). */
  readonly truncated: number
}

export interface RepoTopologyDigest {
  readonly repoFiles: string
  readonly repoTree: string
  readonly telemetry: RepoTopologyTelemetry
}

const extOf = (rel: string): string => extname(rel).toLowerCase() || NO_EXT

/** `true` = text, `false` = binary (NUL byte in the sniff window); a read failure throws to the caller. */
export function isTextFile(abs: string): boolean {
  const fd = openSync(abs, 'r')
  try {
    const buf = Buffer.alloc(REPO_TOPOLOGY_TEXT_SNIFF_BYTES)
    const n = readSync(fd, buf, 0, buf.length, 0)
    return !buf.subarray(0, n).includes(0)
  } finally {
    closeSync(fd)
  }
}

/** Walk `repoRoot` and build the topology digest (pure: writes nothing). */
export function buildRepoTopologyDigest(
  repoRoot: string,
  budget: Pick<RouteIRBudget, 'maxFiles' | 'maxDepth'> = DEFAULT_ROUTE_IR_BUDGET,
): RepoTopologyDigest {
  try {
    readdirSync(repoRoot)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error'
    throw new Error(`repo topology: repository root is not readable (${code})`, { cause: err })
  }
  const files: string[] = []
  let truncated = 0
  const visit = (relDir: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    const abs = relDir ? join(repoRoot, relDir) : repoRoot
    let entries: Dirent[]
    let local = scopes
    try {
      entries = readdirSync(abs, { withFileTypes: true })
      if (entries.some(e => e.isFile() && e.name === '.gitignore')) {
        const rules = parseGitignore(readFileSync(join(abs, '.gitignore'), 'utf8'))
        local = [...scopes, { base: relDir, rules }]
      }
    } catch {
      truncated += 1 // unlistable dir / unreadable `.gitignore`: the subtree is dropped and counted
      return
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name
      if (isSensitiveRepoPath(rel)) continue
      if (entry.isDirectory()) {
        if (PRUNED_DIRS.has(entry.name) || NOISE_DIRS.has(entry.name)) continue
        if (isIgnored(local, rel, true)) continue
        if (depth + 1 > budget.maxDepth) truncated += 1
        else visit(rel, depth + 1, local)
        continue
      }
      if (!entry.isFile() || isIgnored(local, rel, false)) continue
      if (files.length >= budget.maxFiles) {
        truncated += 1
        continue
      }
      let text: boolean
      try {
        text = isTextFile(join(abs, entry.name))
      } catch {
        truncated += 1 // unreadable file: counted, never silently dropped
        continue
      }
      if (text) files.push(rel)
    }
  }
  visit('', 0, [])
  const telemetry: RepoTopologyTelemetry = { files: files.length, truncated }
  return {
    repoFiles: files.map(f => `${f}\n`).join(''),
    repoTree: renderRepoTree(files, telemetry, { kind: 'absent' }),
    telemetry,
  }
}

const histogram = (exts: readonly string[]): string =>
  [...countBy(exts)]
    .sort(([a, x], [b, y]) => y - x || (a < b ? -1 : 1))
    .map(([ext, n]) => `${ext}×${n}`)
    .join(' ')

function countBy(keys: readonly string[]): Map<string, number> {
  const out = new Map<string, number>()
  for (const k of keys) out.set(k, (out.get(k) ?? 0) + 1)
  return out
}

/**
 * Raw entrypoint rows per repo-relative file (the plane's `entrypoint-sink-index.jsonl`), or `absent` when no index
 * is on hand (the walk itself runs before the index is built).
 */
export type RepoTreeEntrypoints =
  | { readonly kind: 'absent' }
  | { readonly kind: 'indexed'; readonly byFile: ReadonlyMap<string, number> }

/** One directory of the folded tree: its direct files' extensions, child dirs and whole-subtree raw counts. */
interface DirNode {
  readonly exts: string[]
  readonly children: Set<string>
  files: number
  entrypoints: number
}

/** Every ancestor directory of a repo-relative file (`''` = repo root, then `a/`, `a/b/`, ...). */
function ancestorDirs(file: string): string[] {
  const out = ['']
  for (let at = file.indexOf('/'); at >= 0; at = file.indexOf('/', at + 1))
    out.push(file.slice(0, at + 1))
  return out
}

/** The directory tree over the admitted files, entrypoint rows attributed to every listed ancestor directory. */
function dirTree(files: readonly string[], entrypoints: RepoTreeEntrypoints): Map<string, DirNode> {
  const dirs = new Map<string, DirNode>()
  const node = (dir: string): DirNode => {
    const found = dirs.get(dir)
    if (found !== undefined) return found
    const made: DirNode = { exts: [], children: new Set(), files: 0, entrypoints: 0 }
    dirs.set(dir, made)
    return made
  }
  for (const f of files) {
    const chain = ancestorDirs(f)
    chain.forEach((dir, n) => {
      node(dir).files += 1
      if (n > 0) node(chain[n - 1]!).children.add(dir)
    })
    node(chain.at(-1)!).exts.push(extOf(f))
  }
  if (entrypoints.kind === 'indexed')
    for (const [file, n] of entrypoints.byFile)
      for (const dir of ancestorDirs(file)) {
        const d = dirs.get(dir)
        if (d !== undefined) d.entrypoints += n
      }
  return dirs
}

/** One rendered directory row and its visible depth (single-child chains folded, so depth counts shown rows). */
interface TreeRow {
  readonly depth: number
  readonly line: string
}

/**
 * Directory rows in path order with single-child chains folded (a directory with no direct file and exactly one child
 * directory renders as its descendant's one path line, like GitHub's tree view): `files` / `entrypoints` = whole
 * subtree, `·` histogram = files directly inside.
 */
function treeRows(dirs: ReadonlyMap<string, DirNode>, entrypoints: RepoTreeEntrypoints): TreeRow[] {
  const rows: TreeRow[] = []
  const visit = (dir: string, depth: number): void => {
    const d = dirs.get(dir)!
    const folded = dir !== '' && d.exts.length === 0 && d.children.size === 1
    if (!folded) {
      const ep = entrypoints.kind === 'indexed' ? ` entrypoints=${d.entrypoints}` : ''
      const direct = d.exts.length > 0 ? ` · ${histogram(d.exts)}` : ''
      rows.push({ depth, line: `- \`${dir || './'}\` files=${d.files}${ep}${direct}` })
    }
    for (const child of [...d.children].sort()) visit(child, folded ? depth : depth + 1)
  }
  if (dirs.has('')) visit('', 0)
  return rows
}

/**
 * Byte-budgeted Markdown: summary + extension histogram + the folded directory tree. Rows are admitted shallowest
 * first (path order within a depth) until the registered byte budget is spent and rendered in path order, so every
 * top-level subtree keeps its counts before any deeper row; omitted rows are counted and point at the full file list.
 */
export function renderRepoTree(
  files: readonly string[],
  t: RepoTopologyTelemetry,
  entrypoints: RepoTreeEntrypoints,
): string {
  const dirs = dirTree(files, entrypoints)
  const rows = treeRows(dirs, entrypoints)
  const indexed =
    entrypoints.kind === 'indexed'
      ? `entrypoints: ${[...entrypoints.byFile.values()].reduce((a, n) => a + n, 0)} (entrypoint index rows)`
      : 'entrypoints: not indexed'
  const head = [
    '# Repository topology (advisory, $0)',
    '',
    `files: ${t.files} · truncated: ${t.truncated}`,
    `directories: ${rows.length} · ${indexed} · full path list: ${REPO_FILES_DOC}`,
    '',
    '## Extensions',
    '',
    histogram(files.map(extOf)) || '(no text files)',
    '',
    '## Directories (single-child chains folded; files / entrypoints = whole subtree; · = files directly inside)',
    '',
  ]
  const footer = (omitted: number): string =>
    `\n_${omitted} deeper directory row(s) omitted (${REPO_TREE_DOC} byte budget); ` +
    `${REPO_FILES_DOC} lists every file._\n`
  const out = `${head.join('\n')}\n`
  let bytes = Buffer.byteLength(out) + Buffer.byteLength(footer(rows.length))
  const kept = new Set<number>()
  const byDepth = rows.map((r, n) => ({ ...r, n })).sort((a, b) => a.depth - b.depth || a.n - b.n)
  for (const row of byDepth) {
    bytes += Buffer.byteLength(row.line) + 1
    if (bytes > REPO_TOPOLOGY_TREE_MAX_BYTES) break
    kept.add(row.n)
  }
  const body = rows.flatMap((r, n) => (kept.has(n) ? [`${r.line}\n`] : [])).join('')
  return kept.size < rows.length ? out + body + footer(rows.length - kept.size) : out + body
}

/**
 * Recover the walk telemetry from a rendered tree's summary line (`files: <n> · truncated: <n>`), so a host that holds
 * only the published doc and `repo-files.txt` can re-render it; a tree without that line throws (never guessed).
 */
export function repoTreeTelemetry(repoTree: string): RepoTopologyTelemetry {
  const line = repoTree.split('\n').find(l => l.startsWith('files: ')) ?? ''
  const [filesPart = '', truncatedPart = ''] = line.split(' · ')
  const files = Number(filesPart.slice('files: '.length))
  const truncated = Number(truncatedPart.slice('truncated: '.length))
  if (
    !truncatedPart.startsWith('truncated: ') ||
    !Number.isSafeInteger(files) ||
    !Number.isSafeInteger(truncated)
  )
    throw new Error(
      `${REPO_TREE_DOC}: summary line 'files: <n> · truncated: <n>' missing or malformed`,
    )
  return { files, truncated }
}

/**
 * The ONE topology doc writer: `repo-files.txt` + `repo-tree.md` into `outDir` (any write failure throws). Written
 * atomically at `SHARED_FILE_MODE` regardless of host umask: `outDir` is the run-shared `/kovo-shared` plane the
 * container uid 10001 reads (a umask-0077 host would otherwise leave them 0600 => container EACCES).
 */
export function writeRepoTopologyDocs(digest: RepoTopologyDigest, outDir: string): void {
  writeFileAtomic(join(outDir, REPO_FILES_DOC), digest.repoFiles, SHARED_FILE_MODE)
  writeFileAtomic(join(outDir, REPO_TREE_DOC), digest.repoTree, SHARED_FILE_MODE)
}

/** Secret-free digest telemetry, identical for the app projector and the live execution seam's surface binding. */
export function bumpRepoTopology(
  bump: (name: string, delta?: number) => void,
  t: RepoTopologyTelemetry,
): void {
  bump('surface.repo_topology.files', t.files)
  if (t.truncated > 0) bump('surface.repo_topology.truncated', t.truncated)
}
