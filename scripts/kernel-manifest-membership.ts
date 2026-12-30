/**
 * Single fail-closed confirmation-kernel membership for `scripts/gen-kernel-manifest.ts`: the repo
 * root default, the kernel export-name matcher, and the strict `scripts/kernel-manifest.json` loader
 * shared by `check-kernel-review.ts`, `check-contract-change.ts`, and `check-kernel-purity.ts`.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/**
 * Semantic export-name matcher for confirmation-kernel oracle, assessor, receipt verifier,
 * and prove-handler functions in `src/server/*.ts`.
 */
export const KERNEL_EXPORT_RE =
  /^(?:assess[A-Z][A-Za-z0-9_]*|verify[A-Za-z0-9_]*Receipt|evaluate[A-Za-z0-9_]*Oracle[A-Za-z0-9_]*|evaluateV8OracleFamily)$/

export function normalizeRelPath(rootDir: string, absPath: string): string {
  return relative(rootDir, absPath).replace(/\\/g, '/')
}

// ---------------------------------------------------------------------------
// Single fail-closed kernel membership (W0-B / R3-05)
// ---------------------------------------------------------------------------

export const KERNEL_MANIFEST_REL_PATH = 'scripts/kernel-manifest.json'

/** Thrown whenever the authoritative kernel manifest is missing, unreadable, malformed, or empty. */
export class KernelManifestError extends Error {
  readonly manifestPath: string
  constructor(manifestPath: string, message: string) {
    super(`kernel-manifest: FAIL-CLOSED (${manifestPath}): ${message}`)
    this.name = 'KernelManifestError'
    this.manifestPath = manifestPath
  }
}

export interface LoadedKernelManifest {
  manifestPath: string
  /**
   * - `root`: `<rootDir>/scripts/kernel-manifest.json` (the normal case);
   * - `explicit`: a caller-supplied `manifestPath` (`--manifest <path>`);
   * - `tooling`: `rootDir` is a hermetic fixture repo that is NOT a Kovo checkout (it has no
   *   `scripts/gen-kernel-manifest.ts`), so it inherits this tooling checkout's own manifest —
   *   the same authoritative file, never a divergent hardcoded list.
   */
  origin: 'root' | 'explicit' | 'tooling'
  files: ReadonlySet<string>
}

export interface LoadKernelManifestOptions {
  /** Explicit manifest path (absolute or relative to `rootDir`); must exist and validate. */
  manifestPath?: string | null
}

/**
 * Parse + validate manifest JSON text. Throws `KernelManifestError` on malformed JSON, a non-object
 * document, `version !== 1`, an empty/absent `files` array, or any non repo-relative entry.
 */
export function parseKernelManifestText(raw: string, label: string): ReadonlySet<string> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new KernelManifestError(
      label,
      `malformed JSON (${err instanceof Error ? err.message : String(err)})`,
    )
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new KernelManifestError(
      label,
      'expected a JSON object { "version": 1, "files": string[] }',
    )
  }
  const obj = parsed as { version?: unknown; files?: unknown; entries?: unknown }
  if (obj.version !== 1) {
    throw new KernelManifestError(
      label,
      `unsupported or missing "version" (expected 1, got ${JSON.stringify(obj.version)})`,
    )
  }
  if (!Array.isArray(obj.files) || obj.files.length === 0) {
    throw new KernelManifestError(label, '"files" must be a non-empty array of repo-relative paths')
  }
  if (obj.entries !== undefined && !Array.isArray(obj.entries)) {
    throw new KernelManifestError(label, '"entries" must be an array when present')
  }
  const files = new Set<string>()
  for (const entry of obj.files) {
    if (typeof entry !== 'string' || entry.length === 0 || entry.trim() !== entry) {
      throw new KernelManifestError(label, `invalid "files" entry ${JSON.stringify(entry)}`)
    }
    if (
      entry.includes('\\') ||
      entry.startsWith('/') ||
      entry.startsWith('./') ||
      /^[A-Za-z]:/.test(entry) ||
      entry.split('/').some(seg => seg === '..' || seg === '')
    ) {
      throw new KernelManifestError(
        label,
        `"files" entry must be a normalized repo-relative path: ${JSON.stringify(entry)}`,
      )
    }
    files.add(entry)
  }
  return files
}

const strictManifestCache = new Map<
  string,
  { mtimeMs: number; size: number; files: ReadonlySet<string> }
>()

function readManifestFileStrict(manifestPath: string): ReadonlySet<string> {
  if (!existsSync(manifestPath)) {
    throw new KernelManifestError(
      manifestPath,
      'manifest missing; run "node scripts/gen-kernel-manifest.ts --write"',
    )
  }
  let mtimeMs: number
  let size: number
  let raw: string
  try {
    const st = statSync(manifestPath)
    mtimeMs = st.mtimeMs
    size = st.size
    const cached = strictManifestCache.get(manifestPath)
    if (cached && cached.mtimeMs === mtimeMs && cached.size === size) return cached.files
    raw = readFileSync(manifestPath, 'utf8')
  } catch (err) {
    throw new KernelManifestError(
      manifestPath,
      `unreadable (${err instanceof Error ? err.message : String(err)})`,
    )
  }
  const files = parseKernelManifestText(raw, manifestPath)
  strictManifestCache.set(manifestPath, { mtimeMs, size, files })
  return files
}

/**
 * Load the authoritative confirmation-kernel file set. FAILS CLOSED (throws `KernelManifestError`)
 * when the manifest is missing, unreadable, malformed, or empty — there is no hardcoded fallback.
 */
export function loadKernelManifestStrict(
  rootDir: string = REPO_ROOT,
  opts: LoadKernelManifestOptions = {},
): LoadedKernelManifest {
  const absRoot = resolve(rootDir)
  if (opts.manifestPath) {
    const manifestPath = resolve(absRoot, opts.manifestPath)
    return { manifestPath, origin: 'explicit', files: readManifestFileStrict(manifestPath) }
  }
  const own = join(absRoot, KERNEL_MANIFEST_REL_PATH)
  if (existsSync(own)) {
    return { manifestPath: own, origin: 'root', files: readManifestFileStrict(own) }
  }
  const isKovoCheckout =
    existsSync(join(absRoot, 'scripts', 'gen-kernel-manifest.ts')) ||
    existsSync(join(absRoot, 'scripts', 'check-kernel-review.ts')) ||
    existsSync(join(absRoot, 'scripts', 'check-contract-change.ts')) ||
    existsSync(join(absRoot, 'scripts', 'worker-gate.sh')) ||
    existsSync(join(absRoot, 'package.json')) ||
    existsSync(join(absRoot, 'AGENTS.md'))
  if (absRoot !== REPO_ROOT && !isKovoCheckout) {
    const tooling = join(REPO_ROOT, KERNEL_MANIFEST_REL_PATH)
    return { manifestPath: tooling, origin: 'tooling', files: readManifestFileStrict(tooling) }
  }
  throw new KernelManifestError(
    own,
    'manifest missing; run "node scripts/gen-kernel-manifest.ts --write"',
  )
}

/** One git read for `readKernelManifestAtGitRef`: any failure throws (never read as "no manifest"). */
function gitReadOrThrow(rootDir: string, args: readonly string[], label: string): string {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 16 * 1024 * 1024,
    })
  } catch (err) {
    const e = err as { stderr?: unknown; message?: unknown }
    const stderr = typeof e.stderr === 'string' ? e.stderr.trim() : ''
    const detail = stderr || (typeof e.message === 'string' ? e.message : String(err))
    throw new KernelManifestError(label, `git ${args.join(' ')} failed: ${detail}`)
  }
}

/**
 * Read the manifest committed at a git ref. Returns `null` only when the ref resolves to a commit whose
 * tree has no manifest (e.g. pre-R3-04 history); throws `KernelManifestError` when the ref does not
 * resolve, any git read fails, or the manifest exists but is not a blob or is corrupt.
 */
export function readKernelManifestAtGitRef(
  rootDir: string,
  ref: string,
): ReadonlySet<string> | null {
  const label = `${ref}:${KERNEL_MANIFEST_REL_PATH}`
  const commit = gitReadOrThrow(
    rootDir,
    ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`],
    label,
  ).trim()
  const entry = gitReadOrThrow(
    rootDir,
    ['ls-tree', '-z', commit, '--', KERNEL_MANIFEST_REL_PATH],
    label,
  )
  const row = entry.split('\0').find(r => r.endsWith(`\t${KERNEL_MANIFEST_REL_PATH}`))
  if (row === undefined) return null
  if (row.split(' ')[1] !== 'blob') throw new KernelManifestError(label, `not a blob: ${row}`)
  const raw = gitReadOrThrow(rootDir, ['show', `${commit}:${KERNEL_MANIFEST_REL_PATH}`], label)
  return parseKernelManifestText(raw, label)
}

const KERNEL_DIRS = ['src/server/kernel/', 'src/server/proof-kernel/'] as const

/** Whether a repo-relative path is confirmation-kernel code, by the manifest or its directory. */
export function kernelMembership(rootDir: string): (rel: string) => boolean {
  const { files } = loadKernelManifestStrict(rootDir)
  return rel => files.has(rel) || KERNEL_DIRS.some(dir => rel.startsWith(dir))
}
