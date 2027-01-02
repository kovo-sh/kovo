/**
 * `$0` universal repo topology digest: ONE symlink-free, gitignore-aware, secret-filtered walk enumerating every
 * non-binary text file of a repository — source code AND executable template / markup / schema / spec files (view
 * templates, XML descriptors, SQL, GraphQL, protobuf, YAML) — so an agent sees the whole repo shape (including
 * parenthesized route-group directories, kept verbatim) before reading any slice. No framework or app knowledge:
 * the only classification is the file extension, and it only feeds counts.
 *
 *   repo-files.txt  every admitted repo-relative path, one per line (sorted walk order);
 *   repo-tree.md    byte-budgeted extension histogram + the folded directory tree (single-child chains collapsed into
 *                   one path line; raw subtree file counts; shallowest rows kept first, omissions counted).
 *
 * Ceilings: the shared route-IR walk ceilings (`DEFAULT_ROUTE_IR_BUDGET` files / depth) plus the registered digest
 * guards (`core/budgets/run-safety-budgets-repo-topology.ts`). Every dropped entry (file ceiling, depth ceiling,
 * unlistable directory, unreadable file) is counted in `truncated`; nothing is dropped silently. Pruned dependency /
 * VCS / tool-cache trees, gitignored paths (build output included), symlinks, binaries (NUL byte in the sniff window)
 * and withheld paths (`workspacePathCustodyOf`) are excluded from both docs by design, not truncation; the withheld files are
 * counted per cause and never named. The declared-spec candidates among them go to the host's spec readers only
 * (`withheldSpecPaths`, `withheldSdlPaths`). The pruned trees are listed in `repo-tree.md`, because their name
 * table (`PRUNED_DIRS` / `NOISE_DIRS`) is a Residual Heuristic (Debt) that can hide first-party source. An unreadable
 * repository root fails fast.
 */
import { createHash } from 'node:crypto'
import {
  closeSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
} from 'node:fs'
import type { Dirent } from 'node:fs'
import { extname, join } from 'node:path'
import {
  REPO_TOPOLOGY_TEXT_SNIFF_BYTES,
  REPO_TOPOLOGY_TREE_MAX_BYTES,
} from '../core/budgets/run-safety-budgets-repo-topology.ts'
import { err, ok, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../core/scratch/shared-plane-files.ts'
import {
  bumpWithheld,
  emptyWithheldTally,
  workspacePathCustodyOf,
  type WithheldTally,
} from '../core/fs/secret-workspace-path.ts'
import { isSdlSourcePath } from './route-ir/graphql-sdl.ts'
import type { RouteIRBudget } from './route-ir/types.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  isDeclaredSpecPath,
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
  /** Files kept out of the docs by custody, per cause (counts only: a withheld path is never published). */
  readonly withheld: WithheldTally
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

/** The repository root itself cannot be listed (`code`: the fs error code; `ENOENT`: it is not there). */
export interface RepoRootUnreadable {
  readonly kind: 'root_unreadable'
  readonly code: string
  readonly cause: unknown
}

/** For a caller that cannot go on without the repository. */
export const repoRootError = ({ code, cause }: RepoRootUnreadable): Error =>
  new Error(`repo topology: repository root is not readable (${code})`, { cause })

/**
 * Inode identity of everything one walk's result depends on: each listed directory, each `.gitignore` it applied and
 * each non-ignored file, stamped BEFORE it was read, so a write during or after the walk always breaks the seal.
 */
export interface RepoWalkSeal {
  readonly paths: readonly string[]
  readonly sha256: string
  /** Newest inode change (epoch ms) among `paths`. */
  readonly newestChangeMs: number
}

class WalkStamper {
  readonly paths: string[] = []
  private readonly repoRoot: string
  private readonly hash = createHash('sha256')
  private newestNs = 0n
  constructor(repoRoot: string) {
    this.repoRoot = repoRoot
  }
  /** Stamp one repo-relative path (`''` = the root, followed when it is a symlink); throws when it is gone. */
  stamp(rel: string): void {
    const st =
      rel === ''
        ? statSync(this.repoRoot, { bigint: true })
        : lstatSync(join(this.repoRoot, rel), { bigint: true })
    this.paths.push(rel)
    this.hash.update(`${st.dev}:${st.ino}:${st.mode}:${st.size}:${st.mtimeNs}:${st.ctimeNs}\n`)
    if (st.ctimeNs > this.newestNs) this.newestNs = st.ctimeNs
  }
  seal(): RepoWalkSeal {
    const newestChangeMs = Number(this.newestNs / 1_000_000n)
    return { paths: this.paths, sha256: this.hash.digest('hex'), newestChangeMs }
  }
}

/** Whether every inode of `seal` is unchanged (stats only: no listing, no read); a missing path breaks the seal. */
export function repoWalkSealHolds(repoRoot: string, seal: RepoWalkSeal): boolean {
  const now = new WalkStamper(repoRoot)
  try {
    for (const rel of seal.paths) now.stamp(rel)
  } catch {
    return false // a sealed path is gone or unreachable: the caller walks again
  }
  return now.seal().sha256 === seal.sha256
}

/** Walk `repoRoot` and build the topology digest (pure: writes nothing); an unreadable root is thrown. */
export function buildRepoTopologyDigest(
  repoRoot: string,
  budget: Pick<RouteIRBudget, 'maxFiles' | 'maxDepth'> = DEFAULT_ROUTE_IR_BUDGET,
): RepoTopologyDigest {
  return unwrapOrThrow(walkRepoTopology(repoRoot, budget), repoRootError).digest
}

/** One walk: the digest, what the digest withholds, and the seal over both. */
export interface RepoTopologyWalk {
  readonly digest: RepoTopologyDigest
  /**
   * JSON / YAML files the digest withholds by path custody (`services/credentials/openapi.yaml`).
   * For the host's declared-spec reader only, which keeps nothing but documents carrying a spec version marker; never
   * published as a file list.
   */
  readonly withheldSpecPaths: readonly string[]
  /**
   * GraphQL SDL files the digest withholds the same way (`services/credentials/schema.graphql`). For the host's SDL
   * reader only, which keeps nothing but documents declaring a root operation; never published as a file list.
   */
  readonly withheldSdlPaths: readonly string[]
  /** Tells a later caller whether the walk is still current. */
  readonly seal: RepoWalkSeal
}

/** The digest plus its withheld spec / SDL candidates and seal, for a caller that has an answer for an unreadable root. */
export function walkRepoTopology(
  repoRoot: string,
  budget: Pick<RouteIRBudget, 'maxFiles' | 'maxDepth'> = DEFAULT_ROUTE_IR_BUDGET,
): Result<RepoTopologyWalk, RepoRootUnreadable> {
  try {
    readdirSync(repoRoot)
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException).code ?? 'error'
    return err({ kind: 'root_unreadable', code, cause })
  }
  const stamper = new WalkStamper(repoRoot)
  const files: string[] = []
  const withheldSpecPaths: string[] = []
  const withheldSdlPaths: string[] = []
  const prunedDirs: string[] = []
  const withheld = emptyWithheldTally()
  let truncated = 0
  const visit = (relDir: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    const abs = relDir ? join(repoRoot, relDir) : repoRoot
    let entries: Dirent[]
    let local = scopes
    try {
      stamper.stamp(relDir)
      entries = readdirSync(abs, { withFileTypes: true })
      if (entries.some(e => e.isFile() && e.name === '.gitignore')) {
        stamper.stamp(relDir ? `${relDir}/.gitignore` : '.gitignore')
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
      const custody = workspacePathCustodyOf(rel)
      if (entry.isDirectory()) {
        if (PRUNED_DIRS.has(entry.name) || NOISE_DIRS.has(entry.name)) {
          if (custody.kind === 'admitted') prunedDirs.push(`${rel}/`)
          continue
        }
        if (isIgnored(local, rel, true)) continue
        if (depth + 1 > budget.maxDepth) truncated += 1
        else visit(rel, depth + 1, local)
        continue
      }
      if (!entry.isFile() || isIgnored(local, rel, false)) continue
      const sdl = isSdlSourcePath(rel)
      if (custody.kind === 'withheld') {
        withheld[custody.cause] += 1
        if (!sdl && !isDeclaredSpecPath(rel)) continue
      }
      const admitted = files.length + withheldSpecPaths.length + withheldSdlPaths.length
      if (admitted >= budget.maxFiles) {
        truncated += 1
        continue
      }
      let text: boolean
      try {
        stamper.stamp(rel)
        if (custody.kind === 'withheld') {
          // The spec / SDL reader opens it and reports a failed read itself.
          ;(sdl ? withheldSdlPaths : withheldSpecPaths).push(rel)
          continue
        }
        text = isTextFile(join(abs, entry.name))
      } catch {
        truncated += 1 // unreadable file: counted, never silently dropped
        continue
      }
      if (text) files.push(rel)
    }
  }
  visit('', 0, [])
  const telemetry: RepoTopologyTelemetry = { files: files.length, truncated, withheld }
  const digest: RepoTopologyDigest = {
    repoFiles: files.map(f => `${f}\n`).join(''),
    repoTree: renderRepoTree(files, telemetry, prunedDirs),
    telemetry,
  }
  return ok({ digest, withheldSpecPaths, withheldSdlPaths, seal: stamper.seal() })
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

/** One directory of the folded tree: its direct files' extensions, child dirs and whole-subtree raw file count. */
interface DirNode {
  readonly exts: string[]
  readonly children: Set<string>
  files: number
}

/** Every ancestor directory of a repo-relative file (`''` = repo root, then `a/`, `a/b/`, ...). */
function ancestorDirs(file: string): string[] {
  const out = ['']
  for (let at = file.indexOf('/'); at >= 0; at = file.indexOf('/', at + 1))
    out.push(file.slice(0, at + 1))
  return out
}

/** The directory tree over the admitted files. */
function dirTree(files: readonly string[]): Map<string, DirNode> {
  const dirs = new Map<string, DirNode>()
  const node = (dir: string): DirNode => {
    const found = dirs.get(dir)
    if (found !== undefined) return found
    const made: DirNode = { exts: [], children: new Set(), files: 0 }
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
  return dirs
}

/** One rendered directory row and its visible depth (single-child chains folded, so depth counts shown rows). */
interface TreeRow {
  readonly depth: number
  readonly line: string
}

/**
 * Directory rows in path order with single-child chains folded (a directory with no direct file and exactly one child
 * directory renders as its descendant's one path line, like GitHub's tree view): `files` = whole subtree, `·`
 * histogram = files directly inside.
 */
function treeRows(dirs: ReadonlyMap<string, DirNode>): TreeRow[] {
  const rows: TreeRow[] = []
  const visit = (dir: string, depth: number): void => {
    const d = dirs.get(dir)!
    const folded = dir !== '' && d.exts.length === 0 && d.children.size === 1
    if (!folded) {
      const direct = d.exts.length > 0 ? ` · ${histogram(d.exts)}` : ''
      rows.push({ depth, line: `- \`${dir || './'}\` files=${d.files}${direct}` })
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
 * `prunedDirs` (directories the walk skipped by name) share that budget and render as their own section.
 */
export function renderRepoTree(
  files: readonly string[],
  t: Pick<RepoTopologyTelemetry, 'files' | 'truncated'>,
  prunedDirs: readonly string[],
): string {
  const rows = treeRows(dirTree(files))
  const head = [
    '# Repository topology (advisory, $0)',
    '',
    `files: ${t.files} · truncated: ${t.truncated}`,
    `directories: ${rows.length} · full path list: ${REPO_FILES_DOC}`,
    '',
    '## Extensions',
    '',
    histogram(files.map(extOf)) || '(no text files)',
    '',
    '## Directories (single-child chains folded; files = whole subtree; · = files directly inside)',
    '',
  ]
  const footer = (omitted: number): string =>
    omitted === 0
      ? ''
      : `\n_${omitted} deeper directory row(s) omitted (${REPO_TREE_DOC} byte budget); ` +
        `${REPO_FILES_DOC} lists every file._\n`
  const prunedHead =
    prunedDirs.length === 0
      ? ''
      : `\n## Not walked: ${prunedDirs.length} vendored / build / fixture directories skipped by name ` +
        `(absent from ${REPO_FILES_DOC} and the code graph)\n\n`
  const prunedFooter = (omitted: number): string =>
    omitted === 0 ? '' : `\n_${omitted} skipped directory row(s) omitted (byte budget)._\n`
  const out = `${head.join('\n')}\n`
  let bytes = Buffer.byteLength(
    out + footer(rows.length) + prunedHead + prunedFooter(prunedDirs.length),
  )
  const prunedRows = prunedDirs.map(dir => ({
    depth: dir.split('/').length - 1,
    line: `- \`${dir}\``,
  }))
  const all: readonly TreeRow[] = [...rows, ...prunedRows]
  const kept = new Set<number>()
  const byDepth = all.map((r, n) => ({ ...r, n })).sort((a, b) => a.depth - b.depth || a.n - b.n)
  for (const row of byDepth) {
    bytes += Buffer.byteLength(row.line) + 1
    if (bytes > REPO_TOPOLOGY_TREE_MAX_BYTES) break
    kept.add(row.n)
  }
  const shown = all.flatMap((r, n) => (kept.has(n) ? [{ n, text: `${r.line}\n` }] : []))
  const tree = shown.filter(r => r.n < rows.length).map(r => r.text)
  const pruned = shown.filter(r => r.n >= rows.length).map(r => r.text)
  return (
    out +
    tree.join('') +
    footer(rows.length - tree.length) +
    prunedHead +
    pruned.join('') +
    prunedFooter(prunedDirs.length - pruned.length)
  )
}

/**
 * The ONE topology doc writer: `repo-files.txt` + `repo-tree.md` into `outDir` (any write failure throws). Written
 * atomically at `SHARED_FILE_MODE` regardless of host umask: `outDir` is the run-shared `/kovo-shared` plane the
 * container uid 10001 reads (a umask-0077 host would otherwise leave them 0600 => container EACCES).
 */
export function writeRepoTopologyDocs(
  digest: Pick<RepoTopologyDigest, 'repoFiles' | 'repoTree'>,
  outDir: string,
): void {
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
  bumpWithheld(bump, 'surface.repo_topology.withheld', t.withheld)
}
