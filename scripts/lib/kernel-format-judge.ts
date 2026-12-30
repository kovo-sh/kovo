/**
 * The proof of kernel-format-equivalence.ts (module doc there) in this process: `main`'s pinned formatter and the strict AST
 * identity. It imports no pool transport, so the pool operations that need the proof load it directly.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** The formatter pin (binary version + config) is always read from this ref, never from the branch. */
const FORMATTER_REF = 'main'
/** Any in-range edit to these fails the whole range closed (manifest scope / formatter rules). */
const RANGE_GUARD_FILES = new Set(['scripts/kernel-manifest.json', '.oxfmtrc.json'])
const TS_FILE_RE = /\.(?:ts|tsx|mts|cts)$/i
const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+$/
const OXFMT_BIN_REL = join('node_modules', '.bin', 'oxfmt')
/** The checkout this (trusted) script runs from: `scripts/lib/` -> repo root. */
const SCRIPT_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

export interface KernelFormatEquivalenceOptions {
  rootDir: string
  /** Base commit-ish; `null` (no resolvable base) keeps every file behavioral. */
  baseRef: string | null
  headRef: string
  kernelFiles: readonly string[]
}

export interface KernelFormatEquivalenceResult {
  formatEquivalent: string[]
  behavioral: string[]
  /** Why each behavioral file did not qualify (one entry per behavioral file). */
  failures: Array<{ file: string; reason: string }>
}

/** Loaded on first use: the parser is an npm package, which the merge host does not have. */
const formatAst = () =>
  createRequire(import.meta.url)(
    './kernel-format-ast.ts',
  ) as typeof import('./kernel-format-ast.ts')

export type Outcome<T> = { ok: true; value: T } | { ok: false; reason: string }

export function git(rootDir: string, args: string[]): Outcome<string> {
  const r = spawnSync('git', args, { cwd: rootDir, encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status === 0) return { ok: true, value: r.stdout }
  return {
    ok: false,
    reason: `git ${args[0]} failed: ${(r.stderr || String(r.error ?? '')).trim().split('\n')[0]}`,
  }
}

/**
 * Candidate oxfmt binaries in trust order: the checked root, the trusted script checkout, then the parent
 * of the git common dir (the primary checkout of a linked worktree). The first existing one wins; the
 * caller still enforces the exact semver pin, so a fallback can never widen what is accepted.
 */
function locateOxfmtBinary(rootDir: string): Outcome<string> {
  const candidates = [join(rootDir, OXFMT_BIN_REL), join(SCRIPT_REPO_ROOT, OXFMT_BIN_REL)]
  const common = git(rootDir, ['rev-parse', '--git-common-dir'])
  if (common.ok && common.value.trim()) {
    const dir = common.value.trim()
    candidates.push(join(dirname(isAbsolute(dir) ? dir : resolve(rootDir, dir)), OXFMT_BIN_REL))
  }
  const found = candidates.find(c => existsSync(c))
  if (found) return { ok: true, value: found }
  return {
    ok: false,
    reason: `pinned formatter missing: looked in ${[...new Set(candidates)].join(', ')}`,
  }
}

/** `main`'s pinned oxfmt: exact-semver pin in `main:package.json`, matching local binary, `main` config. */
function loadPinnedFormatter(rootDir: string): Outcome<{ bin: string; config: string }> {
  const pkg = git(rootDir, ['show', `${FORMATTER_REF}:package.json`])
  if (!pkg.ok) return pkg
  let pin: unknown
  try {
    pin = JSON.parse(pkg.value)?.devDependencies?.oxfmt
  } catch (err) {
    return { ok: false, reason: `${FORMATTER_REF}:package.json unparseable: ${String(err)}` }
  }
  if (typeof pin !== 'string' || !EXACT_SEMVER_RE.test(pin)) {
    return {
      ok: false,
      reason: `${FORMATTER_REF}:package.json must pin oxfmt to an exact version (got ${String(pin)})`,
    }
  }
  const located = locateOxfmtBinary(rootDir)
  if (!located.ok) return located
  const bin = located.value
  const ver = spawnSync(bin, ['--version'], { encoding: 'utf8' })
  const got = /(\d+\.\d+\.\d+)/.exec(`${ver.stdout ?? ''}`)?.[1] ?? null
  if (ver.status !== 0 || got !== pin) {
    return {
      ok: false,
      reason: `oxfmt version drift: binary=${got ?? 'unknown'} pinned=${pin} (${bin})`,
    }
  }
  const config = git(rootDir, ['show', `${FORMATTER_REF}:.oxfmtrc.json`])
  if (!config.ok) return config
  try {
    JSON.parse(config.value)
  } catch (err) {
    return { ok: false, reason: `${FORMATTER_REF}:.oxfmtrc.json unparseable: ${String(err)}` }
  }
  return { ok: true, value: { bin, config: config.value } }
}

/**
 * Format `sources` (repo-relative path + contents) with `main`'s pinned oxfmt in one isolated batch.
 * Returns the formatted bytes in input order; any formatter / pin failure fails the whole batch closed.
 */
function formatWithPinnedOxfmt(
  rootDir: string,
  sources: ReadonlyArray<{ path: string; content: string }>,
): Outcome<string[]> {
  const formatter = loadPinnedFormatter(rootDir)
  if (!formatter.ok) return formatter
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-kernel-fmt-eq-'))
  try {
    const configPath = join(tmp, 'oxfmtrc.json')
    writeFileSync(configPath, formatter.value.config)
    const rels = sources.map((src, i) => {
      mkdirSync(join(tmp, `f${i}`))
      const rel = join(`f${i}`, basename(src.path))
      writeFileSync(join(tmp, rel), src.content)
      return rel
    })
    const args = ['-c', configPath, '--disable-nested-config', '--write', ...rels]
    const r = spawnSync(formatter.value.bin, args, {
      cwd: tmp,
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    if (r.status !== 0) {
      const detail = `${r.stderr ?? ''}${r.stdout ?? ''}`.trim().split('\n')[0] ?? ''
      return { ok: false, reason: `oxfmt exit=${r.status ?? 'signal'}: ${detail}` }
    }
    return { ok: true, value: rels.map(rel => readFileSync(join(tmp, rel), 'utf8')) }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** The dual predicate for one file: exact formatter proof AND strict paren-tolerant AST identity. */
function verifyFormatEquivalentPair(
  file: string,
  base: string,
  head: string,
  formattedBase: string,
): Outcome<null> {
  if (head !== formattedBase)
    return { ok: false, reason: 'head is not byte-identical to pinned oxfmt(base)' }
  const ast = formatAst().verifyFormatEquivalentTsAst(file, base, head)
  return ast.ok ? { ok: true, value: null } : { ok: false, reason: `strict AST: ${ast.reason}` }
}

export type Candidate = { readonly path: string; readonly base: string; readonly head: string }
/** Per candidate, in order: why it is not format-equivalent (null = proven). */
export type FormatVerdicts = readonly (string | null)[]

export function judgeHere(
  rootDir: string,
  candidates: readonly Candidate[],
): Outcome<FormatVerdicts> {
  const formatted = formatWithPinnedOxfmt(
    rootDir,
    candidates.map(c => ({ path: c.path, content: c.base })),
  )
  if (!formatted.ok) return formatted
  const value = candidates.map((c, i) => {
    const verdict = verifyFormatEquivalentPair(c.path, c.base, c.head, formatted.value[i]!)
    return verdict.ok ? null : verdict.reason
  })
  return { ok: true, value }
}

/** Which kernel files a pool node judges, over exactly `base..head`. */
export interface KernelFormatQuestion {
  readonly base: string
  readonly head: string
  readonly files: readonly string[]
}
/** The pool node's half (kernel-format-op.mts): the same candidates, read from the commits. */
export function judgeKernelFormat(root: string, q: KernelFormatQuestion): Outcome<FormatVerdicts> {
  const candidates: Candidate[] = []
  for (const path of q.files) {
    const base = git(root, ['show', `${q.base}:${path}`])
    if (!base.ok) return base
    const head = git(root, ['show', `${q.head}:${path}`])
    if (!head.ok) return head
    candidates.push({ path, base: base.value, head: head.value })
  }
  return judgeHere(root, candidates)
}

/** Split touched kernel files into format-equivalent (review-exempt) vs. behavioral (fail-closed), as `judge` decides. */
export function partitionBy(
  opts: KernelFormatEquivalenceOptions,
  judge: (candidates: readonly Candidate[]) => Outcome<FormatVerdicts>,
): KernelFormatEquivalenceResult {
  const files = [...new Set(opts.kernelFiles)].sort()
  const failures: Array<{ file: string; reason: string }> = []
  const allBehavioral = (reason: string): KernelFormatEquivalenceResult => ({
    formatEquivalent: [],
    behavioral: files,
    failures: files.map(file => ({ file, reason })),
  })
  if (files.length === 0) return { formatEquivalent: [], behavioral: [], failures }
  if (!opts.baseRef) return allBehavioral('no base ref to prove formatting against')
  const range = git(opts.rootDir, [
    'diff',
    '--no-renames',
    '--name-status',
    opts.baseRef,
    opts.headRef,
  ])
  if (!range.ok) return allBehavioral(range.reason)
  const status = new Map<string, string>()
  for (const line of range.value.split('\n')) {
    const [code = '', path = ''] = line.split('\t')
    if (path) status.set(path, code)
  }
  const guardHit = [...status.keys()].find(p => RANGE_GUARD_FILES.has(p))
  if (guardHit) return allBehavioral(`${guardHit} edited in range`)

  const candidates: Array<{ path: string; base: string; head: string }> = []
  for (const file of files) {
    const reject = (reason: string) => failures.push({ file, reason })
    if (status.get(file) !== 'M') {
      reject(`status ${status.get(file) ?? 'unchanged'} (only in-place modifications qualify)`)
    } else if (!TS_FILE_RE.test(file)) {
      reject('only TypeScript kernel files can be proven format-equivalent')
    } else {
      const base = git(opts.rootDir, ['show', `${opts.baseRef}:${file}`])
      const head = git(opts.rootDir, ['show', `${opts.headRef}:${file}`])
      if (base.ok && head.ok) candidates.push({ path: file, base: base.value, head: head.value })
      else reject(base.ok ? (head as { reason: string }).reason : base.reason)
    }
  }
  const judged: Outcome<FormatVerdicts> =
    candidates.length === 0 ? { ok: true, value: [] } : judge(candidates)
  // Infrastructure failure (lookup / pin / formatter / pool): surface one diagnosable line, never silently.
  if (!judged.ok)
    process.stderr.write(`kernel-format-equivalence: fail-closed (formatter): ${judged.reason}\n`)
  const formatEquivalent: string[] = []
  candidates.forEach((c, i) => {
    const reason = judged.ok ? judged.value[i]! : judged.reason
    if (reason === null) formatEquivalent.push(c.path)
    else failures.push({ file: c.path, reason })
  })
  const behavioral = files.filter(f => !formatEquivalent.includes(f))
  return { formatEquivalent, behavioral, failures }
}

/** `partitionBy` with the formatter and parser of this process. */
export const partitionFormatEquivalentHere = (
  opts: KernelFormatEquivalenceOptions,
): KernelFormatEquivalenceResult =>
  partitionBy(opts, candidates => judgeHere(opts.rootDir, candidates))
