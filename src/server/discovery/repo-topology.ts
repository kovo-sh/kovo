/**
 * `$0` universal repo topology digest: ONE symlink-free, gitignore-aware, secret-filtered walk enumerating every
 * non-binary text file of a repository — source code AND executable template / markup / schema / spec files (view
 * templates, XML descriptors, SQL, GraphQL, protobuf, YAML) — so an agent sees the whole repo shape (including
 * parenthesized route-group directories, kept verbatim) before reading any slice. No framework or app knowledge:
 * the only classification is the file extension, and it only feeds counts.
 *
 *   repo-files.txt  every admitted repo-relative path, one per line (sorted walk order);
 *   repo-tree.md    byte-budgeted extension histogram + per-directory x extension rows (omitted rows counted).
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

const REPO_FILES_DOC = 'repo-files.txt'
/** The byte-budgeted topology digest doc (`/kovo-shared/repo-tree.md` on the run-shared plane). */
export const REPO_TREE_DOC = 'repo-tree.md'
export const REPO_TOPOLOGY_DOCS: readonly string[] = [REPO_FILES_DOC, REPO_TREE_DOC]

/**
 * Server-side executable template / XML / query / schema extensions: request handling lives in these files as much as
 * in code (view templates bound to controllers, XML handler/route/config descriptors, SQL and GraphQL / protobuf
 * operation schemas), so the repo topology digest counts them as non-code (never as inert data).
 */
const SERVER_TEMPLATE_SOURCE_EXTS: ReadonlySet<string> = new Set([
  '.xml',
  '.vm',
  '.ftl',
  '.erb',
  '.ejs',
  '.hbs',
  '.jinja',
  '.j2',
  '.twig',
  '.jsp',
  '.gsp',
  '.liquid',
  '.graphql',
  '.proto',
  '.sql',
])

/** Declarative spec documents counted as non-code alongside the executable template / schema extensions. */
const SPEC_DOCUMENT_EXTS: ReadonlySet<string> = new Set(['.yaml', '.yml'])
const NO_EXT = '(none)'

export interface RepoTopologyTelemetry {
  /** Admitted text files (lines of `repo-files.txt`). */
  readonly files: number
  /** Admitted executable template / markup / schema / spec files (a subset of `files`). */
  readonly nonCodeFiles: number
  /** Entries dropped by a walk ceiling or an unreadable entry (lower bound: a depth-pruned dir counts once). */
  readonly truncated: number
}

export interface RepoTopologyDigest {
  readonly repoFiles: string
  readonly repoTree: string
  readonly telemetry: RepoTopologyTelemetry
}

const extOf = (rel: string): string => extname(rel).toLowerCase() || NO_EXT
const isNonCode = (ext: string): boolean =>
  SERVER_TEMPLATE_SOURCE_EXTS.has(ext) || SPEC_DOCUMENT_EXTS.has(ext)

/** `true` = text, `false` = binary (NUL byte in the sniff window); a read failure throws to the caller. */
function isTextFile(abs: string): boolean {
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
  const nonCodeFiles = files.filter(f => isNonCode(extOf(f))).length
  const telemetry: RepoTopologyTelemetry = { files: files.length, nonCodeFiles, truncated }
  return {
    repoFiles: files.map(f => `${f}\n`).join(''),
    repoTree: renderRepoTree(files, telemetry),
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

/** Byte-budgeted Markdown: summary + extension histogram + one row per directory (files directly inside it). */
function renderRepoTree(files: readonly string[], t: RepoTopologyTelemetry): string {
  const byDir = new Map<string, string[]>()
  for (const f of files) {
    const slash = f.lastIndexOf('/')
    const dir = slash < 0 ? '' : f.slice(0, slash + 1)
    const list = byDir.get(dir) ?? []
    list.push(extOf(f))
    byDir.set(dir, list)
  }
  const head = [
    '# Repository topology (advisory, $0)',
    '',
    `files: ${t.files} · non-code template/markup/schema/spec files: ${t.nonCodeFiles} · truncated: ${t.truncated}`,
    `directories: ${byDir.size} · full path list: ${REPO_FILES_DOC}`,
    '',
    '## Extensions',
    '',
    histogram(files.map(extOf)) || '(no text files)',
    '',
    '## Directories (files directly inside, by extension)',
    '',
  ]
  const rows = [...byDir.keys()]
    .sort()
    .map(dir => `- \`${dir || './'}\` ${histogram(byDir.get(dir)!)}`)
  const footer = (omitted: number): string =>
    `\n_${omitted} directory row(s) omitted (${REPO_TREE_DOC} byte budget); ${REPO_FILES_DOC} lists every file._\n`
  let out = `${head.join('\n')}\n`
  let bytes = Buffer.byteLength(out) + Buffer.byteLength(footer(rows.length))
  let kept = 0
  for (const row of rows) {
    const line = `${row}\n`
    bytes += Buffer.byteLength(line)
    if (bytes > REPO_TOPOLOGY_TREE_MAX_BYTES) break
    out += line
    kept += 1
  }
  return kept < rows.length ? out + footer(rows.length - kept) : out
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

/** Build the digest and write its docs into `outDir`; returns the digest telemetry. */
export function writeRepoTopologyDigest(repoRoot: string, outDir: string): RepoTopologyTelemetry {
  const digest = buildRepoTopologyDigest(repoRoot)
  writeRepoTopologyDocs(digest, outDir)
  return digest.telemetry
}

/** Secret-free digest telemetry, identical for the app projector and the live execution seam's surface binding. */
export function bumpRepoTopology(
  bump: (name: string, delta?: number) => void,
  t: RepoTopologyTelemetry,
): void {
  bump('surface.repo_topology.files', t.files)
  bump('surface.repo_topology.non_code_files', t.nonCodeFiles)
  if (t.truncated > 0) bump('surface.repo_topology.truncated', t.truncated)
}
