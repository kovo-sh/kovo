/**
 * White-box git regression-prioritization hints (framework-agnostic, zero target-app vocabulary).
 *
 * Two read-only views over a mounted repo's local git history, combined into one JSON-serializable
 * `GitPrioritySurface` that Phase-0 records as the `phase0.git_priority_hints` run event:
 *
 *   1. Release-diff focus (`sinceRef..HEAD`): files added / modified since the previous release ref, ranked by
 *      workspace surface tier (`workspaceFileTier`), whether the Phase-0 program graph extracted a route from the
 *      file, change kind, and churn. Hunk-header symbols are git's own function-context lines.
 *   2. Fix-commit variant siblings: recent commits carrying a STRUCTURED fix signal (advisory identifiers, a
 *      Conventional-Commits `fix` / `security` type, or a `Fixes:` trailer -- never an English keyword list) mark
 *      their source files as previously patched; unedited files in the same directory with the same extension
 *      that share an imported module with a patched file, or share its layer role suffix
 *      (`*-filter`, `*.service`, `*Controller`), are ranked for defensive variant/regression review.
 *
 * Safety: `git` is spawned with an argv array (never a shell), hardened `-c` overrides that disable fsmonitor,
 * hooks, external diff / textconv, signature verification, pagers and every transport (no lazy partial-clone
 * fetch), no global/system config, a parent-repo discovery ceiling, a finite timeout, and a byte ceiling on
 * stdout drawn from the registered white-box scan budget (`resolveDataAccessObligationScanBudgets`). Every
 * byte-ceiling hit is reported in `truncated` (never silent); every failure returns empty hints with a
 * structured `reason` instead of throwing.
 */
import { spawn } from 'node:child_process'
import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { resolveDataAccessObligationScanBudgets } from '../run-safety-budgets.ts'
import { readBoundedText } from './bounded-read.ts'
import { workspaceFileTier } from './workspace-file-budget.ts'

/** Wall-clock ceiling for one git invocation; a timed-out command fails closed with `reason: 'git_timeout'`. */
const GIT_COMMAND_TIMEOUT_MS = 30_000

export type GitHintsReason =
  | 'not_a_git_repo'
  | 'invalid_ref'
  | 'no_release_ref'
  | 'git_unavailable'
  | 'git_timeout'
  | 'git_error'
  | 'aborted'

/** A byte-ceiling hit on one git command or on the sibling-file read pass. */
export interface GitHintsTruncation {
  readonly stage: 'release_patch' | 'release_names' | 'fix_log' | 'sibling_reads'
  readonly maxBytes: number
  readonly observedBytes: number
}

export type ReleaseDiffStatus = 'added' | 'modified' | 'renamed' | 'copied' | 'type_changed'

export interface ReleaseDiffFile {
  readonly path: string
  readonly status: ReleaseDiffStatus
  readonly previousPath?: string
  /** `workspaceFileTier`: 0 = route/surface/infra, 1 = ordinary source/config. Tier-2 noise is skipped. */
  readonly tier: 0 | 1
  /** The Phase-0 program graph extracted at least one route from this file. */
  readonly hostsRoutes: boolean
  /** `null` when the patch stream hit its byte ceiling before reaching this file. */
  readonly addedLines: number | null
  readonly removedLines: number | null
  /** Distinct git hunk-header function contexts touched in this file. */
  readonly symbols: readonly string[]
  readonly score: number
}

export interface ReleaseDiffHints {
  readonly ok: boolean
  readonly reason?: GitHintsReason
  readonly sinceRef: string | null
  /** `explicit` = caller-supplied ref; `previous_tag` = nearest tag strictly before HEAD. */
  readonly sinceRefSource: 'explicit' | 'previous_tag' | null
  readonly sinceCommit: string | null
  readonly headCommit: string | null
  readonly files: readonly ReleaseDiffFile[]
  readonly deletedFiles: readonly string[]
  readonly noiseFilesSkipped: number
  readonly truncated: readonly GitHintsTruncation[]
}

export type FixCommitSignal =
  | 'advisory_id'
  | 'conventional_security'
  | 'conventional_fix'
  | 'fixes_trailer'

export interface FixCommitHint {
  readonly commit: string
  readonly signals: readonly FixCommitSignal[]
  readonly advisoryIds: readonly string[]
  /** Non-noise files the commit touched. */
  readonly files: readonly string[]
}

export interface VariantSiblingHint {
  /** Unedited sibling file (same directory + extension as a patched file, untouched by every fix commit seen). */
  readonly path: string
  readonly fixedPaths: readonly string[]
  readonly commits: readonly string[]
  /** Normalized import specifiers shared with the patched file(s). */
  readonly sharedImports: readonly string[]
  /** Shares the patched file's layer role suffix (`*-filter`, `*.service`, `*Controller`). */
  readonly sameRole: boolean
  readonly score: number
}

export interface FixVariantHints {
  readonly ok: boolean
  readonly reason?: GitHintsReason
  readonly commitsScanned: number
  /** Root / shallow-boundary commits excluded from fix detection (their name list is the whole tree). */
  readonly parentlessCommitsSkipped: number
  readonly fixCommits: readonly FixCommitHint[]
  readonly siblings: readonly VariantSiblingHint[]
  readonly truncated: readonly GitHintsTruncation[]
}

export interface GitPrioritySurface {
  readonly schema: 'kovo.git-priority-hints/v1'
  readonly releaseDiff: ReleaseDiffHints
  readonly fixVariants: FixVariantHints
  /** Ordered review focus: release-diff files by score, then variant siblings by score (deduplicated). */
  readonly focus: readonly string[]
}

export interface GitHintsOptions {
  readonly signal?: AbortSignal
  /** Repo-relative files the program graph extracted routes from (boosts release-diff ranking). */
  readonly routeFiles?: ReadonlySet<string>
}

// ---------------------------------------------------------------------------------------------------------------
// Hardened git runner
// ---------------------------------------------------------------------------------------------------------------

const GIT_CONFIG_OVERRIDES: readonly string[] = [
  'core.fsmonitor=false',
  'core.hooksPath=/dev/null',
  'core.quotePath=false',
  'core.pager=cat',
  'color.ui=false',
  'diff.external=',
  'log.showSignature=false',
  'protocol.allow=never',
]
const GIT_HARDENING_ARGS: readonly string[] = [
  ...GIT_CONFIG_OVERRIDES.flatMap(c => ['-c', c]),
  '--no-pager',
]

interface GitResult {
  readonly ok: boolean
  readonly stdout: string
  readonly truncated: boolean
  readonly observedBytes: number
  readonly reason?: GitHintsReason
}

function gitEnv(repoDir: string): NodeJS.ProcessEnv {
  const host = defaultRuntimeEnv().env
  return {
    ...(host.PATH ? { PATH: host.PATH } : {}),
    ...(host.HOME ? { HOME: host.HOME } : {}),
    LC_ALL: 'C',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_OPTIONAL_LOCKS: '0',
    GIT_NO_LAZY_FETCH: '1',
    GIT_CEILING_DIRECTORIES: dirname(repoDir),
  }
}

function runGit(
  repoDir: string,
  args: readonly string[],
  maxBytes: number,
  signal: AbortSignal | undefined,
): Promise<GitResult> {
  if (signal?.aborted)
    return Promise.resolve({
      ok: false,
      stdout: '',
      truncated: false,
      observedBytes: 0,
      reason: 'aborted',
    })
  return new Promise(resolve => {
    const chunks: Buffer[] = []
    let kept = 0
    let observed = 0
    let truncated = false
    let timedOut = false
    let spawnFailed: GitHintsReason | null = null
    const child = spawn('git', [...GIT_HARDENING_ARGS, '-C', repoDir, ...args], {
      env: gitEnv(repoDir),
      stdio: ['ignore', 'pipe', 'ignore'],
      shell: false,
      windowsHide: true,
    })
    const kill = (): void => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
    const timer = setTimeout(() => {
      timedOut = true
      kill()
    }, GIT_COMMAND_TIMEOUT_MS)
    const onAbort = (): void => kill()
    signal?.addEventListener('abort', onAbort, { once: true })
    child.stdout.on('data', (chunk: Buffer) => {
      observed += chunk.length
      if (truncated) return
      const room = maxBytes - kept
      if (chunk.length > room) {
        if (room > 0) chunks.push(chunk.subarray(0, room))
        kept = maxBytes
        truncated = true
        kill()
        return
      }
      chunks.push(chunk)
      kept += chunk.length
    })
    child.on('error', (err: NodeJS.ErrnoException) => {
      spawnFailed = err.code === 'ENOENT' ? 'git_unavailable' : 'git_error'
    })
    child.on('close', code => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      const stdout = Buffer.concat(chunks).toString('utf8')
      const base = { stdout, truncated, observedBytes: observed }
      if (spawnFailed) resolve({ ...base, ok: false, reason: spawnFailed })
      else if (signal?.aborted) resolve({ ...base, ok: false, reason: 'aborted' })
      else if (truncated) resolve({ ...base, ok: true })
      else if (timedOut) resolve({ ...base, ok: false, reason: 'git_timeout' })
      else if (code === 0) resolve({ ...base, ok: true })
      else resolve({ ...base, ok: false, reason: 'git_error' })
    })
  })
}

interface RepoProbe {
  readonly root: string | null
  readonly reason?: GitHintsReason
}

/** The repo root must itself hold `.git` (no parent-repo discovery); returns its realpath. */
function probeRepo(repoDir: string): RepoProbe {
  let root: string
  try {
    root = realpathSync(repoDir)
  } catch {
    return { root: null, reason: 'not_a_git_repo' }
  }
  if (!existsSync(join(root, '.git'))) return { root: null, reason: 'not_a_git_repo' }
  return { root }
}

async function resolveCommit(
  root: string,
  ref: string,
  maxBytes: number,
  signal: AbortSignal | undefined,
): Promise<{ commit: string | null; reason?: GitHintsReason }> {
  if (!ref || ref.startsWith('-') || /[\0\s]/.test(ref))
    return { commit: null, reason: 'invalid_ref' }
  const res = await runGit(
    root,
    ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`],
    maxBytes,
    signal,
  )
  const commit = res.stdout.trim()
  if (res.ok && /^[0-9a-f]{40,64}$/.test(commit)) return { commit }
  return { commit: null, reason: res.reason === 'git_error' || res.ok ? 'invalid_ref' : res.reason }
}

/** Nearest tag strictly before HEAD (a tag pointing AT HEAD is the current release, so the search starts at its parent). */
async function previousReleaseTag(
  root: string,
  headCommit: string,
  maxBytes: number,
  signal: AbortSignal | undefined,
): Promise<string | null> {
  for (const start of ['HEAD', 'HEAD^']) {
    const res = await runGit(root, ['describe', '--tags', '--abbrev=0', start], maxBytes, signal)
    const tag = res.stdout.trim()
    if (!res.ok || !tag) return null
    const resolved = await resolveCommit(root, `refs/tags/${tag}`, maxBytes, signal)
    if (resolved.commit && resolved.commit !== headCommit) return `refs/tags/${tag}`
  }
  return null
}

// ---------------------------------------------------------------------------------------------------------------
// Release-diff focus
// ---------------------------------------------------------------------------------------------------------------

const STATUS_BY_CODE: Readonly<Record<string, ReleaseDiffStatus>> = {
  A: 'added',
  M: 'modified',
  R: 'renamed',
  C: 'copied',
  T: 'type_changed',
}

interface PatchStats {
  added: number
  removed: number
  symbols: Set<string>
}

/** Parses `git diff -U0` output into per-file line counts and hunk-header function contexts. */
function parsePatch(patch: string): Map<string, PatchStats> {
  const out = new Map<string, PatchStats>()
  let current: PatchStats | null = null
  let inHunk = false
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) {
      current = null
      inHunk = false
      continue
    }
    if (!inHunk && line.startsWith('+++ ')) {
      const target = line.slice(4)
      if (target.startsWith('b/')) {
        current = { added: 0, removed: 0, symbols: new Set() }
        out.set(target.slice(2), current)
      }
      continue
    }
    if (!current) continue
    const hunk = /^@@ [^@]* @@ ?(.*)$/.exec(line)
    if (hunk) {
      inHunk = true
      const ctx = hunk[1]!.trim()
      if (ctx) current.symbols.add(ctx)
      continue
    }
    if (!inHunk) continue
    if (line.startsWith('+')) current.added += 1
    else if (line.startsWith('-')) current.removed += 1
  }
  return out
}

function releaseScore(
  tier: 0 | 1,
  hostsRoutes: boolean,
  status: ReleaseDiffStatus,
  churn: number,
): number {
  return (
    (tier === 0 ? 4 : 0) +
    (hostsRoutes ? 4 : 0) +
    (status === 'added' ? 2 : 1) +
    Math.round(Math.log2(1 + churn))
  )
}

function emptyRelease(
  reason: GitHintsReason,
  partial: Partial<ReleaseDiffHints> = {},
): ReleaseDiffHints {
  return {
    ok: false,
    reason,
    sinceRef: null,
    sinceRefSource: null,
    sinceCommit: null,
    headCommit: null,
    files: [],
    deletedFiles: [],
    noiseFilesSkipped: 0,
    truncated: [],
    ...partial,
  }
}

/**
 * Files added / modified in `sinceRef..HEAD`. An empty `sinceRef` resolves to the nearest tag strictly before HEAD;
 * a missing `.git`, unknown ref, or git failure returns empty hints with a structured `reason`.
 */
export async function collectReleaseDiffHints(
  repoDir: string,
  sinceRef: string,
  opts: GitHintsOptions = {},
): Promise<ReleaseDiffHints> {
  const { signal, routeFiles } = opts
  const probe = probeRepo(repoDir)
  if (!probe.root) return emptyRelease(probe.reason ?? 'not_a_git_repo')
  const root = probe.root
  const maxBytes = resolveDataAccessObligationScanBudgets().maxTotalBytes
  const head = await resolveCommit(root, 'HEAD', maxBytes, signal)
  if (!head.commit)
    return emptyRelease(head.reason === 'invalid_ref' ? 'git_error' : (head.reason ?? 'git_error'))
  const ref = sinceRef || (await previousReleaseTag(root, head.commit, maxBytes, signal))
  if (!ref) return emptyRelease('no_release_ref', { headCommit: head.commit })
  const sinceRefSource = sinceRef ? 'explicit' : 'previous_tag'
  const since = await resolveCommit(root, ref, maxBytes, signal)
  if (!since.commit)
    return emptyRelease(since.reason ?? 'invalid_ref', {
      sinceRef: ref,
      sinceRefSource,
      headCommit: head.commit,
    })

  const diffFlags = ['diff', '--no-ext-diff', '--no-textconv', '--no-color', '-M']
  const range = [since.commit, head.commit, '--']
  const failed = (reason: GitHintsReason | undefined): ReleaseDiffHints =>
    emptyRelease(reason ?? 'git_error', { sinceRef: ref, sinceRefSource, headCommit: head.commit })
  const names = await runGit(
    root,
    [...diffFlags, '-z', '--name-status', ...range],
    maxBytes,
    signal,
  )
  if (!names.ok) return failed(names.reason)
  const patch = await runGit(root, [...diffFlags, '-U0', ...range], maxBytes, signal)
  if (!patch.ok) return failed(patch.reason)

  const truncated: GitHintsTruncation[] = []
  if (names.truncated)
    truncated.push({ stage: 'release_names', maxBytes, observedBytes: names.observedBytes })
  if (patch.truncated)
    truncated.push({ stage: 'release_patch', maxBytes, observedBytes: patch.observedBytes })
  const stats = parsePatch(patch.stdout)
  const files: ReleaseDiffFile[] = []
  const deletedFiles: string[] = []
  let noiseFilesSkipped = 0
  const fields = names.stdout.split('\0')
  // A truncated `-z` stream may end mid-record; the trailing partial field is dropped by the bounds checks below.
  for (let i = 0; i < fields.length;) {
    const code = fields[i] ?? ''
    if (!code) break
    const letter = code[0]!
    const twoPaths = letter === 'R' || letter === 'C'
    const first = fields[i + 1]
    const second = twoPaths ? fields[i + 2] : undefined
    i += twoPaths ? 3 : 2
    if (first === undefined || (twoPaths && second === undefined)) break
    const path = twoPaths ? second! : first
    if (letter === 'D') {
      deletedFiles.push(path)
      continue
    }
    const status = STATUS_BY_CODE[letter]
    if (!status) continue
    const tier = workspaceFileTier(path)
    if (tier === 2) {
      noiseFilesSkipped += 1
      continue
    }
    const stat = stats.get(path)
    const hostsRoutes = routeFiles?.has(path) ?? false
    const churn = stat ? stat.added + stat.removed : 0
    files.push({
      path,
      status,
      ...(twoPaths ? { previousPath: first } : {}),
      tier,
      hostsRoutes,
      addedLines: stat ? stat.added : patch.truncated ? null : 0,
      removedLines: stat ? stat.removed : patch.truncated ? null : 0,
      symbols: stat ? [...stat.symbols] : [],
      score: releaseScore(tier, hostsRoutes, status, churn),
    })
  }
  files.sort((a, b) => b.score - a.score || cmp(a.path, b.path))
  return {
    ok: true,
    sinceRef: ref,
    sinceRefSource,
    sinceCommit: since.commit,
    headCommit: head.commit,
    files,
    deletedFiles: deletedFiles.sort(cmp),
    noiseFilesSkipped,
    truncated,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Fix-commit variant siblings
// ---------------------------------------------------------------------------------------------------------------

/** CVE and GitHub advisory identifiers (structured registry IDs, not prose). */
const ADVISORY_ID_RE = /\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b/gi
/** Conventional-Commits header: `type(scope)!: description`. */
const CONVENTIONAL_HEADER_RE = /^([a-z]+)(?:\([^)\n]*\))?!?:\s/i
/** `Fixes:` git trailer (kernel / Gerrit convention) on its own line. */
const FIXES_TRAILER_RE = /^Fixes:\s*\S/im

const SIGNAL_WEIGHT: Readonly<Record<FixCommitSignal, number>> = {
  advisory_id: 3,
  conventional_security: 2,
  conventional_fix: 1,
  fixes_trailer: 1,
}

/** `CVE-2024-1234` upper-case; `GHSA-xxxx-xxxx-xxxx` keeps its canonical lower-case body. */
function canonicalAdvisoryId(id: string): string {
  const upper = id.toUpperCase()
  return upper.startsWith('GHSA-') ? `GHSA-${id.slice(5).toLowerCase()}` : upper
}

function fixSignals(body: string): { signals: FixCommitSignal[]; advisoryIds: string[] } {
  const signals: FixCommitSignal[] = []
  const advisoryIds = [
    ...new Set([...body.matchAll(ADVISORY_ID_RE)].map(m => canonicalAdvisoryId(m[0]))),
  ].sort(cmp)
  if (advisoryIds.length > 0) signals.push('advisory_id')
  const type = CONVENTIONAL_HEADER_RE.exec(body.trimStart())?.[1]?.toLowerCase()
  if (type === 'security') signals.push('conventional_security')
  if (type === 'fix') signals.push('conventional_fix')
  if (FIXES_TRAILER_RE.test(body)) signals.push('fixes_trailer')
  return { signals, advisoryIds }
}

interface LogCommit {
  readonly hash: string
  /** Root and shallow-clone boundary commits have no parents: their file list is the whole tree, not a patch. */
  readonly hasParent: boolean
  readonly body: string
  readonly files: readonly string[]
}

/** Parses `git log --format=%x1e%H%x00%P%x00%B%x00 --name-only`; a byte-truncated trailing record is dropped. */
function parseLog(stdout: string, truncated: boolean): LogCommit[] {
  const records = stdout.split('\x1e')
  if (truncated) records.pop()
  const commits: LogCommit[] = []
  for (const record of records) {
    if (!record) continue
    const [hash, parents, body, names] = record.split('\0')
    if (!hash || parents === undefined || body === undefined || names === undefined) continue
    const files = names.split('\n').filter(name => name.length > 0)
    commits.push({ hash, hasParent: parents.trim().length > 0, body, files })
  }
  return commits
}

/** Normalized import specifiers (JS/TS, Python, Go, JVM, .NET, PHP, Ruby, Rust syntaxes); relative ones resolve to repo paths. */
const IMPORT_SPEC_RES: readonly RegExp[] = [
  /\bfrom\s*['"]([^'"\n]+)['"]/g,
  /\bimport\s*\(?\s*['"]([^'"\n]+)['"]/g,
  /\brequire(?:_relative)?\s*\(?\s*['"]([^'"\n]+)['"]/g,
  /^\s*from\s+([\w.]+)\s+import\b/gm,
  /^\s*import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;?\s*$/gm,
  /^\s*using\s+(?:static\s+)?([\w.]+)\s*;/gm,
  /^\s*use\s+([\w\\:]+)/gm,
]
const GO_IMPORT_BLOCK_RE = /\bimport\s*\(([^)]*)\)/g
const QUOTED_RE = /"([^"\n]+)"/g
const SCRIPT_EXT_RE = /\.(?:[cm]?[jt]sx?)$/

function normalizeSpecifier(spec: string, fileDir: string): string {
  if (!spec.startsWith('./') && !spec.startsWith('../')) return spec
  return posix
    .normalize(posix.join(fileDir, spec))
    .replace(SCRIPT_EXT_RE, '')
    .replace(/\/index$/, '')
}

function importSpecifiers(text: string, fileRel: string): Set<string> {
  const dir = posix.dirname(fileRel)
  const out = new Set<string>()
  for (const re of IMPORT_SPEC_RES)
    for (const m of text.matchAll(re)) out.add(normalizeSpecifier(m[1]!, dir))
  for (const block of text.matchAll(GO_IMPORT_BLOCK_RE))
    for (const m of block[1]!.matchAll(QUOTED_RE)) out.add(m[1]!)
  return out
}

/** Layer role suffix of a basename: `a-filter.ts` -> `filter`, `a.service.ts` -> `service`, `AController.java` -> `controller`. */
function roleSuffix(name: string): string | null {
  const dot = name.lastIndexOf('.')
  const stem = dot > 0 ? name.slice(0, dot) : name
  const parts = stem.split(/[-_.]/).filter(Boolean)
  if (parts.length >= 2) return parts[parts.length - 1]!.toLowerCase()
  const humps = stem.match(/[A-Z][a-z0-9]+/g)
  return humps && humps.length >= 2 ? humps[humps.length - 1]!.toLowerCase() : null
}

function extensionOf(name: string): string {
  const dot = name.lastIndexOf('.')
  return dot > 0 ? name.slice(dot) : ''
}

interface SiblingAccumulator {
  fixedPaths: Set<string>
  commits: Set<string>
  sharedImports: Set<string>
  sameRole: boolean
  weight: number
}

function emptyFixVariants(reason: GitHintsReason): FixVariantHints {
  return {
    ok: false,
    reason,
    commitsScanned: 0,
    parentlessCommitsSkipped: 0,
    fixCommits: [],
    siblings: [],
    truncated: [],
  }
}

/**
 * Recent commits with a structured fix signal and the unedited same-directory siblings of the files they patched.
 * `commitWindow` bounds the walked history by commit count; without it the walk is bounded by the white-box byte
 * budget and a hit is reported in `truncated`.
 */
export async function collectFixVariantSiblingHints(
  repoDir: string,
  opts: GitHintsOptions & { readonly commitWindow?: number } = {},
): Promise<FixVariantHints> {
  const { signal, commitWindow } = opts
  const probe = probeRepo(repoDir)
  if (!probe.root) return emptyFixVariants(probe.reason ?? 'not_a_git_repo')
  const root = probe.root
  const budgets = resolveDataAccessObligationScanBudgets()
  const windowArgs =
    commitWindow !== undefined && commitWindow > 0
      ? [`--max-count=${Math.floor(commitWindow)}`]
      : []
  const log = await runGit(
    root,
    [
      'log',
      '--no-merges',
      '--no-color',
      '--format=%x1e%H%x00%P%x00%B%x00',
      '--name-only',
      ...windowArgs,
      'HEAD',
      '--',
    ],
    budgets.maxTotalBytes,
    signal,
  )
  if (!log.ok) return emptyFixVariants(log.reason ?? 'git_error')
  const truncated: GitHintsTruncation[] = []
  if (log.truncated)
    truncated.push({
      stage: 'fix_log',
      maxBytes: budgets.maxTotalBytes,
      observedBytes: log.observedBytes,
    })
  const commits = parseLog(log.stdout, log.truncated)

  const fixCommits: FixCommitHint[] = []
  const touchedByFix = new Set<string>()
  const patched = new Map<string, { commits: Set<string>; weight: number }>()
  let parentlessCommitsSkipped = 0
  for (const commit of commits) {
    if (!commit.hasParent) {
      parentlessCommitsSkipped += 1
      continue
    }
    const { signals, advisoryIds } = fixSignals(commit.body)
    if (signals.length === 0) continue
    const files = commit.files.filter(file => workspaceFileTier(file) !== 2)
    for (const file of commit.files) touchedByFix.add(file)
    if (files.length === 0) continue
    const weight = signals.reduce((sum, s) => sum + SIGNAL_WEIGHT[s], 0)
    fixCommits.push({ commit: commit.hash, signals, advisoryIds, files })
    for (const file of files) {
      const entry = patched.get(file) ?? { commits: new Set<string>(), weight: 0 }
      entry.commits.add(commit.hash)
      entry.weight = Math.max(entry.weight, weight)
      patched.set(file, entry)
    }
  }

  let readBytes = 0
  let readCeilingHit = false
  const importCache = new Map<string, Set<string>>()
  const importsOf = (rel: string): Set<string> => {
    const cached = importCache.get(rel)
    if (cached) return cached
    let specs = new Set<string>()
    if (readBytes < budgets.maxTotalBytes) {
      const text = readBoundedText(join(root, rel), budgets.maxFileBytes)
      if (text !== undefined) {
        readBytes += Buffer.byteLength(text)
        specs = importSpecifiers(text, rel)
      }
    } else {
      readCeilingHit = true
    }
    importCache.set(rel, specs)
    return specs
  }

  const siblings = new Map<string, SiblingAccumulator>()
  const listedDirs = new Map<string, string[]>()
  for (const [fixedRel, info] of [...patched.entries()].sort((a, b) => cmp(a[0], b[0]))) {
    const dirRel = posix.dirname(fixedRel)
    let names = listedDirs.get(dirRel)
    if (!names) {
      names = listDirFiles(join(root, dirRel))
      listedDirs.set(dirRel, names)
    }
    const fixedName = posix.basename(fixedRel)
    const ext = extensionOf(fixedName)
    const role = roleSuffix(fixedName)
    const fixedImports = importsOf(fixedRel)
    for (const name of names) {
      const rel = dirRel === '.' ? name : `${dirRel}/${name}`
      if (rel === fixedRel || touchedByFix.has(rel) || extensionOf(name) !== ext) continue
      if (workspaceFileTier(rel, name) === 2) continue
      const sameRole = role !== null && roleSuffix(name) === role
      const shared = [...importsOf(rel)].filter(spec => fixedImports.has(spec))
      if (!sameRole && shared.length === 0) continue
      const acc = siblings.get(rel) ?? {
        fixedPaths: new Set(),
        commits: new Set(),
        sharedImports: new Set(),
        sameRole: false,
        weight: 0,
      }
      acc.fixedPaths.add(fixedRel)
      for (const c of info.commits) acc.commits.add(c)
      for (const s of shared) acc.sharedImports.add(s)
      acc.sameRole ||= sameRole
      acc.weight = Math.max(acc.weight, info.weight)
      siblings.set(rel, acc)
    }
  }
  if (readCeilingHit)
    truncated.push({
      stage: 'sibling_reads',
      maxBytes: budgets.maxTotalBytes,
      observedBytes: readBytes,
    })

  const ranked: VariantSiblingHint[] = [...siblings.entries()].map(([path, acc]) => ({
    path,
    fixedPaths: [...acc.fixedPaths].sort(cmp),
    commits: [...acc.commits],
    sharedImports: [...acc.sharedImports].sort(cmp),
    sameRole: acc.sameRole,
    score: acc.sharedImports.size * 2 + (acc.sameRole ? 2 : 0) + acc.fixedPaths.size + acc.weight,
  }))
  ranked.sort((a, b) => b.score - a.score || cmp(a.path, b.path))
  return {
    ok: true,
    commitsScanned: commits.length,
    parentlessCommitsSkipped,
    fixCommits,
    siblings: ranked,
    truncated,
  }
}

function listDirFiles(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => entry.name)
      .sort(cmp)
  } catch {
    // A patched file's directory that no longer exists has no siblings to rank.
    return []
  }
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

// ---------------------------------------------------------------------------------------------------------------
// Combined surface
// ---------------------------------------------------------------------------------------------------------------

/** Release-diff focus + fix-commit variant siblings for one repo, ready to serialize as `git-priority-hints.json`. */
export async function buildGitPrioritySurface(
  repoDir: string,
  opts: GitHintsOptions & { readonly sinceRef?: string; readonly commitWindow?: number } = {},
): Promise<GitPrioritySurface> {
  const releaseDiff = await collectReleaseDiffHints(repoDir, opts.sinceRef ?? '', opts)
  const fixVariants = await collectFixVariantSiblingHints(repoDir, opts)
  const focus = [
    ...new Set([...releaseDiff.files.map(f => f.path), ...fixVariants.siblings.map(s => s.path)]),
  ]
  return { schema: 'kovo.git-priority-hints/v1', releaseDiff, fixVariants, focus }
}
