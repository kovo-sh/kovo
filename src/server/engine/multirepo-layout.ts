/**
 * Multi-repo white-box workspace layout (`<owner>/<repo>/...` parent dirs produced when a project links
 * several GitHub repos). Shared by the run session static surface and live adapters so every white-box consumer
 * agrees on: (1) which directories are independent repo roots and (2) a distinct per-repo service key (never
 * collapsing every repo under its `<owner>`). Deployed-app scoping lives in `discovery/workspace-scope.ts`. Zero
 * hardcoded app or domain names; no network; no code execution.
 */
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import type { Store } from '../store.ts'

export interface RepoRoot {
  /** Posix path of the repo root relative to the workspace root (`owner/repo` or `repo`). */
  readonly relRoot: string
  readonly owner?: string
  readonly name: string
  /** Distinct lowercase service key: `<repo>`, or `<owner>/<repo>` when two owners share a repo name. */
  readonly key: string
}

export interface RepoLayout {
  /** `repo_parent` when the workspace root is a parent of independent repo roots rather than a repo itself. */
  readonly kind: 'single' | 'repo_parent'
  readonly repos: readonly RepoRoot[]
}
const MAX_LAYOUT_REPOS = 256

const REPO_MARKERS: readonly string[] = [
  '.git', 'package.json', 'go.mod', 'pyproject.toml', 'requirements.txt', 'setup.py', 'Pipfile', 'Cargo.toml', 'Gemfile',
  'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'deno.json', 'deno.jsonc', 'mix.exs',
]
const LAYOUT_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules', 'dist', 'build', 'out', 'target', 'vendor', 'coverage', '__pycache__', 'venv',
])
const LAYOUT_SOURCE_EXT: readonly string[] = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs', '.php', '.cs']

function hasRepoMarker(dir: string): boolean {
  return REPO_MARKERS.some(m => existsSync(join(dir, m)))
}

function listChildDirs(dir: string): { dirs: string[]; hasSourceFile: boolean } {
  const dirs: string[] = []
  let hasSourceFile = false
  let names: string[]
  try { names = readdirSync(dir).sort() } catch { return { dirs, hasSourceFile } }
  for (const name of names) {
    if (name.startsWith('.') || LAYOUT_SKIP_DIRS.has(name.toLowerCase())) continue
    const st = lstatSync(join(dir, name), { throwIfNoEntry: false })
    if (!st || st.isSymbolicLink()) continue
    if (st.isDirectory()) dirs.push(name)
    else if (st.isFile() && LAYOUT_SOURCE_EXT.some(ext => name.toLowerCase().endsWith(ext))) hasSourceFile = true
  }
  return { dirs, hasSourceFile }
}

/**
 * Detect whether `rootDir` is a parent of independent repo roots (`<owner>/<repo>` or top-level `<repo>`
 * directories carrying a repo marker) rather than a single repo / monorepo root. A root that itself carries
 * a repo marker or loose source files is always `single`.
 */
export function detectRepoLayout(rootDir: string): RepoLayout {
  const single: RepoLayout = { kind: 'single', repos: [] }
  let root: string
  try { root = realpathSync(rootDir) } catch { return single }
  if (hasRepoMarker(root)) return single
  const top = listChildDirs(root)
  if (top.hasSourceFile) return single
  const found: Array<{ relRoot: string; owner?: string; name: string }> = []
  for (const dirName of top.dirs) {
    if (found.length >= MAX_LAYOUT_REPOS) break
    const full = join(root, dirName)
    if (hasRepoMarker(full)) { found.push({ relRoot: dirName, name: dirName }); continue }
    const children = listChildDirs(full)
    if (children.hasSourceFile) continue
    if (!children.dirs.some(c => hasRepoMarker(join(full, c)))) continue
    for (const c of children.dirs) {
      if (found.length >= MAX_LAYOUT_REPOS) break
      found.push({ relRoot: `${dirName}/${c}`, owner: dirName, name: c })
    }
  }
  if (found.length === 0) return single
  const nameCounts = new Map<string, number>()
  for (const r of found) nameCounts.set(r.name.toLowerCase(), (nameCounts.get(r.name.toLowerCase()) ?? 0) + 1)
  const repos = found.map(r => ({
    ...r, key: (nameCounts.get(r.name.toLowerCase())! > 1 && r.owner ? `${r.owner}/${r.name}` : r.name).toLowerCase(),
  }))
  return { kind: 'repo_parent', repos }
}

/** Repo root containing a workspace-relative posix path (longest-prefix match), if any. */
export function repoForRelPath(layout: RepoLayout | undefined, relPath: string): RepoRoot | undefined {
  if (!layout || layout.kind !== 'repo_parent') return undefined
  let norm = relPath.trim().split('\\').join('/')
  while (norm.startsWith('./')) norm = norm.slice(2)
  let best: RepoRoot | undefined
  for (const r of layout.repos) {
    if ((norm === r.relRoot || norm.startsWith(`${r.relRoot}/`)) && (!best || r.relRoot.length > best.relRoot.length)) best = r
  }
  return best
}

/** Resolve the run's white-box repo root: the single mounted repo directly, else the multi-repo `<owner>/<repo>` parent. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try {
    const dir = projectReposDir(storage.directory, projectId)
    const mounted = listMountedRepos(dir)
    if (mounted.length === 0) return null
    if (mounted.length === 1) {
      const rel = mounted[0]!.startsWith('/repos/') ? mounted[0]!.slice('/repos/'.length) : mounted[0]!
      return join(dir, rel)
    }
    return dir
  } catch { return null }
}
