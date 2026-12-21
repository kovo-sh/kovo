#!/usr/bin/env node
/**
 * Kernel parity bedrock gate (`R2-03` / `R3-05`).
 *
 * When merge-base(<base>, HEAD)..HEAD changes a confirmation-kernel file (`scripts/kernel-manifest.json`
 * membership at HEAD, plus base membership when the manifest itself changed), the range must ALSO add or
 * modify a `tests/parity/corpus/*.json` case, OR carry one authorizing commit trailer:
 *   `Parity-case: <existing corpus id>` | `Kernel-cosmetic: <reason>` | `Contract-change: <id> <reason>`.
 * Kernel-cosmetic claims are compiler-proven by `check-kernel-review.ts` (R3-05), not here.
 *
 * Cost: ONE `git diff --name-status` decides the common case; `git log` (and the base manifest read, only
 * when the manifest changed) runs only when kernel files changed. Git-read failures fail closed (exit 3);
 * an unreadable kernel manifest fails closed (exit 1).
 *
 * Usage:
 *   node scripts/check-contract-change.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 */
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import {
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  loadKernelManifestStrict,
  readKernelManifestAtGitRef,
} from './kernel-manifest-membership.ts'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './lib/git-commit-trailers.mts'
import { gateExits } from './lib/merge-infra-verdict.mts'
import {
  GATE_GIT_MAX_BUFFER_BYTES,
  GATE_GIT_READ_FAILED_EXIT,
  GateGitReadError,
  gateGitProbe,
  gateGitRead,
  runGateFailingClosedOnGitRead,
} from './lib/gate-git.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_DIR = 'tests/parity/corpus/'
const ZERO_SHA_RE = /^0+$/
/**
 * Authorizing trailer keys. Values parse with the one trailer grammar (`git-commit-trailers.mts`): only trailer
 * paragraphs of commit BODIES count, so a trailer-shaped subject or a prose mention authorizes nothing. A value
 * needs >= 5 chars (a ticket, case id, or reason).
 */
const AUTHORIZING_TRAILER_KEYS = ['Parity-case', 'Kernel-cosmetic', 'Contract-change'] as const
const MIN_TRAILER_VALUE_CHARS = 5

export function isParityCorpusFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '')
  return norm.startsWith(CORPUS_DIR) && norm.endsWith('.json')
}

/** One `@@` hunk: removed lines numbered in the old file, added lines in the new file. */
export interface ParsedDiffHunk {
  removed: Array<{ lineNo: number; text: string }>
  added: Array<{ lineNo: number; text: string }>
}

/** A `git diff` unified patch split per file (path, deleted flag, hunks). */
export function parseUnifiedDiff(diffText: string): Array<{ file: string; deleted: boolean; hunks: ParsedDiffHunk[] }> {
  const files: Array<{ file: string; deleted: boolean; hunks: ParsedDiffHunk[] }> = []
  let hunk: ParsedDiffHunk | null = null
  let oldLine = 0
  let newLine = 0
  for (const line of diffText.split(/\r?\n/)) {
    const header = /^diff --git [abciwo]\/(.+?) [abciwo]\/(.+)$/.exec(line)
    if (line.startsWith('diff --git ')) {
      files.push({ file: header ? header[2]! : '', deleted: false, hunks: [] })
      hunk = null
      continue
    }
    const file = files[files.length - 1]
    if (!file) continue
    if (!hunk && line.startsWith('+++ /dev/null')) file.deleted = true
    if (!hunk && (line.startsWith('--- ') || line.startsWith('+++ '))) continue
    const at = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line)
    if (at) {
      oldLine = Number(at[1])
      newLine = Number(at[2])
      hunk = { removed: [], added: [] }
      file.hunks.push(hunk)
      continue
    }
    if (!hunk) continue
    if (line.startsWith('-')) hunk.removed.push({ lineNo: oldLine++, text: line.slice(1) })
    else if (line.startsWith('+')) hunk.added.push({ lineNo: newLine++, text: line.slice(1) })
    else if (line.startsWith(' ')) { oldLine += 1; newLine += 1 }
  }
  return files.filter(f => f.file.length > 0)
}

/** Pathspecs per git diff read (argv-length bound); a chunk whose stdout still overflows is bisected. */
const PATHSPEC_CHUNK_GROUPS = 256

/** `--name-status -z` output -> path groups; a rename/copy keeps BOTH sides in one group. */
function parseNameStatusGroups(nameStatusZ: string): string[][] {
  const tokens = nameStatusZ.split('\0')
  const groups: string[][] = []
  let i = 0
  while (i < tokens.length) {
    const status = tokens[i]!.trim()
    if (!status) { i += 1; continue }
    const arity = status.startsWith('R') || status.startsWith('C') ? 2 : 1
    const paths = tokens.slice(i + 1, i + 1 + arity)
    if (paths.length !== arity || paths.some(p => !p)) {
      throw new GateGitReadError(['--name-status', '-z'], `truncated name-status entry at token ${i} ("${status}")`)
    }
    groups.push(paths)
    i += 1 + arity
  }
  return groups
}

function readGroupsDiff(rootDir: string, diffArgs: readonly string[], groups: readonly string[][]): string {
  try {
    return gateGitRead(rootDir, ['--literal-pathspecs', ...diffArgs, '--', ...groups.flat()])
  } catch (err) {
    // Only a stdout overflow is split; one group past the ceiling (or any other failure) still fails closed.
    const overflow = err instanceof GateGitReadError && err.reason.includes(`(${GATE_GIT_MAX_BUFFER_BYTES} bytes)`)
    if (!overflow || groups.length < 2) throw err
    const mid = Math.ceil(groups.length / 2)
    return readGroupsDiff(rootDir, diffArgs, groups.slice(0, mid)) + readGroupsDiff(rootDir, diffArgs, groups.slice(mid))
  }
}

/**
 * Pathspec diffing for the governance gates: list changed paths first (`nameStatusArgs`, `--name-status -z`
 * with the same rename detection as `diffArgs`), then read unified diffs ONLY for groups touching a path the
 * gate inspects, in pathspec chunks. A large cleanup elsewhere cannot overflow the git stdout ceiling; a failed
 * or oversized protected read throws `GateGitReadError`, never an empty diff.
 */
export function readProtectedPathspecDiff(
  rootDir: string,
  opts: { nameStatusArgs: readonly string[]; diffArgs: readonly string[]; isProtected: (relPath: string) => boolean },
): string {
  const groups = parseNameStatusGroups(gateGitRead(rootDir, opts.nameStatusArgs))
    .filter(group => group.some(p => opts.isProtected(p.replace(/\\/g, '/').replace(/^\.\//, ''))))
  let out = ''
  for (let i = 0; i < groups.length; i += PATHSPEC_CHUNK_GROUPS) {
    out += readGroupsDiff(rootDir, opts.diffArgs, groups.slice(i, i + PATHSPEC_CHUNK_GROUPS))
  }
  return out
}

/**
 * Base resolution fails closed (`GateGitReadError` -> GATE_GIT_READ_FAILED_EXIT): an unreadable HEAD (git refusing the
 * checkout, e.g. dubious ownership) or an explicit/CI base that does not resolve never reads as "0 commits ahead" or
 * narrows the range to HEAD~1..HEAD. Soft probes remain only for the implicit auto-base candidates (local `main`,
 * `origin/main`, upstream), whose absence documentedly means "no base".
 */
export function resolveCommitBaseRef(rootDir: string, explicitBase?: string | null, checkHead?: boolean): string | null {
  const probe = (args: string[]): string | null => {
    const res = gateGitProbe(rootDir, args)
    return res.ok && res.stdout.trim() ? res.stdout.trim() : null
  }
  const read = (args: string[]): string => {
    const out = gateGitRead(rootDir, args).trim()
    if (!out) throw new GateGitReadError(args, 'empty output')
    return out
  }
  const headSha = read(['rev-parse', '--verify', 'HEAD^{commit}'])
  const parent = () => probe(['rev-parse', '--verify', 'HEAD~1^{commit}'])

  const candidateBase = (explicitBase ?? process.env.KOVO_CONTRACT_BASE ?? '').trim()
  if (candidateBase) {
    if (ZERO_SHA_RE.test(candidateBase)) return parent()
    // Unresolvable explicit/CI base (unfetched ref, shallow clone, force-pushed SHA) fails closed: falling back to
    // HEAD~1 would silently skip every earlier commit of the branch.
    const resolved = read(['rev-parse', '--verify', `${candidateBase}^{commit}`])
    if (resolved === headSha) return null
    const mb = probe(['merge-base', resolved, headSha])
    if (mb) return mb === headSha ? null : mb
    return resolved
  }

  // On feature/worktree branches, compare strictly against local main's merge-base.
  // If 0 commits ahead of main, return null (unless --check-head was explicitly requested).
  const branch = probe(['rev-parse', '--abbrev-ref', 'HEAD'])
  if (branch && branch !== 'main') {
    const mb = probe(['merge-base', 'main', 'HEAD'])
    if (mb && mb !== headSha) return mb
    if (mb && !checkHead) return null
  }
  // On main (or detached HEAD without main ref), compare against origin/main or upstream when unpushed commits exist.
  for (const remoteRef of ['origin/main', '@{upstream}']) {
    const remoteMb = probe(['merge-base', remoteRef, 'HEAD'])
    if (remoteMb && remoteMb !== headSha) return remoteMb
  }
  return checkHead ? parent() : null
}

export interface KernelParityResult {
  /** True when the range touched a confirmation-kernel file. */
  required: boolean
  ok: boolean
  kernelFilesTouched: string[]
  /** Parity corpus cases added (`A`) or modified (`M`) in the range. */
  corpusFilesTouched: string[]
  /** Valid authorizing trailers (`Key: value`) found in the range's commit messages. */
  authorizingTrailers: string[]
  /** `Parity-case:` ids naming no corpus case at HEAD (they authorize nothing). */
  unknownParityCaseIds: string[]
  reason: string | null
}

export interface ContractChangeRepoResult {
  ok: boolean
  rootDir: string
  committed: { ok: boolean; sourceLabel: string; parity: KernelParityResult }
  durationMs: number
}

function loadParityCorpusIds(rootDir: string): Set<string> {
  const dir = join(rootDir, CORPUS_DIR)
  const ids = new Set<string>()
  if (!existsSync(dir)) return ids
  for (const file of readdirSync(dir)) {
    if (!file.endsWith('.json')) continue
    // A malformed case names no id (path-parity.test.ts validates the corpus schema); it authorizes nothing.
    const parsed = (() => {
      try {
        return JSON.parse(readFileSync(join(dir, file), 'utf8')) as { id?: unknown }
      } catch {
        return null
      }
    })()
    if (typeof parsed?.id === 'string' && parsed.id.trim()) ids.add(parsed.id.trim())
  }
  return ids
}

/** A parity case parsed from JSON text: a record with a non-empty string `id`, else null (it covers nothing). */
function parseParityCase(text: string): Record<string, unknown> | null {
  const parsed: unknown = (() => {
    try {
      return JSON.parse(text)
    } catch {
      return null
    }
  })()
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const id = (parsed as { id?: unknown }).id
  return typeof id === 'string' && id.trim() ? (parsed as Record<string, unknown>) : null
}

/**
 * A touched corpus file covers the range only when its HEAD blob is a parity case (a record with an `id`) and,
 * for a modification, differs semantically from its base blob: a malformed file or a whitespace/format-only
 * rewrite of an existing case adds no parity evidence. Blob reads fail closed (`GateGitReadError`).
 */
function coversAsParityCase(rootDir: string, baseRef: string, status: string, file: string): boolean {
  const head = parseParityCase(gateGitRead(rootDir, ['show', `HEAD:${file}`]))
  if (head === null) return false
  if (status === 'A') return true
  const base = parseParityCase(gateGitRead(rootDir, ['show', `${baseRef}:${file}`]))
  return !isDeepStrictEqual(head, base)
}

/** Body trailer values per authorizing key across the range (subjects and prose never count). */
function readAuthorizingTrailers(rootDir: string, range: string): Array<{ key: string; value: string }> {
  const log = gateGitRead(rootDir, ['log', ...COMMIT_BODY_LOG_ARGS, range])
  const out: Array<{ key: string; value: string }> = []
  for (const key of AUTHORIZING_TRAILER_KEYS) {
    const commits = parseCommitTrailerLog(log, key)
    if (commits === null) throw new GateGitReadError(['log', range], 'unreadable git log (record without a commit sha)')
    for (const c of commits) {
      for (const value of c.values) if (value.length >= MIN_TRAILER_VALUE_CHARS) out.push({ key, value })
    }
  }
  return out
}

function evaluateRange(rootDir: string, headKernel: ReadonlySet<string>, baseRef: string): KernelParityResult {
  const range = `${baseRef}..HEAD`
  const fields = gateGitRead(rootDir, ['diff', '--name-status', '-z', '--no-renames', range]).split('\0')
  const changed: Array<{ status: string; file: string }> = []
  for (let i = 0; i + 1 < fields.length; i += 2) changed.push({ status: fields[i]!.trim(), file: fields[i + 1]! })
  const kernel = new Set(headKernel)
  if (changed.some(c => c.file === KERNEL_MANIFEST_REL_PATH)) {
    for (const f of readKernelManifestAtGitRef(rootDir, baseRef) ?? []) kernel.add(f)
  }
  const kernelFilesTouched = changed.filter(c => kernel.has(c.file)).map(c => c.file).sort()
  if (kernelFilesTouched.length === 0) {
    return {
      kernelFilesTouched, corpusFilesTouched: [], authorizingTrailers: [], unknownParityCaseIds: [],
      required: false, ok: true, reason: null,
    }
  }
  const corpusFilesTouched = changed
    .filter(c => c.status !== 'D' && isParityCorpusFile(c.file) && coversAsParityCase(rootDir, baseRef, c.status, c.file))
    .map(c => c.file)
    .sort()
  const base = { kernelFilesTouched, corpusFilesTouched, authorizingTrailers: [], unknownParityCaseIds: [] }
  if (corpusFilesTouched.length > 0) return { ...base, required: true, ok: true, reason: null }

  const trailers = readAuthorizingTrailers(rootDir, range)
  const parityIds = trailers.filter(t => t.key === 'Parity-case').map(t => t.value.split(/\s+/)[0]!)
  const knownIds = parityIds.length > 0 ? loadParityCorpusIds(rootDir) : new Set<string>()
  const unknownParityCaseIds = parityIds.filter(id => !knownIds.has(id))
  const authorizingTrailers = trailers
    .filter(t => t.key !== 'Parity-case' || knownIds.has(t.value.split(/\s+/)[0]!))
    .map(t => `${t.key}: ${t.value}`)
  const ok = authorizingTrailers.length > 0
  const unknownNote = unknownParityCaseIds.length > 0
    ? ` (Parity-case id(s) not in ${CORPUS_DIR}: ${unknownParityCaseIds.join(', ')})`
    : ''
  const reason = ok
    ? null
    : `${kernelFilesTouched.length} confirmation-kernel file(s) changed (${kernelFilesTouched.join(', ')}) without a ` +
      `${CORPUS_DIR}*.json case or a "Parity-case: <id>" / "Kernel-cosmetic: <reason>" / ` +
      `"Contract-change: <id> <reason>" commit trailer${unknownNote}`
  return { ...base, required: true, ok, authorizingTrailers, unknownParityCaseIds, reason }
}

export function checkGitRepo(opts: { rootDir?: string; baseRef?: string | null } = {}): ContractChangeRepoResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  // Loaded before base resolution: unknown kernel membership fails closed even for an empty range.
  const headKernel = loadKernelManifestStrict(rootDir).files
  const baseRef = resolveCommitBaseRef(rootDir, opts.baseRef)
  const range = baseRef ? `${baseRef}..HEAD` : null
  const parity: KernelParityResult = baseRef
    ? evaluateRange(rootDir, headKernel, baseRef)
    : {
      required: false, ok: true, kernelFilesTouched: [], corpusFilesTouched: [],
      authorizingTrailers: [], unknownParityCaseIds: [], reason: null,
    }
  const sourceLabel = range ? `committed (${range})` : 'committed (0 commits ahead of base)'
  return {
    ok: parity.ok,
    rootDir,
    committed: { ok: parity.ok, sourceLabel, parity },
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

export function formatContractChangeReport(result: ContractChangeRepoResult): string {
  const { sourceLabel, parity: p } = result.committed
  if (!p.required) return `contract-change [${sourceLabel}]: PASS (no confirmation-kernel files changed; ${result.durationMs}ms)`
  if (!p.ok) return `contract-change [${sourceLabel}]: FAIL (${p.reason})`
  const via = p.corpusFilesTouched.length > 0
    ? `${p.corpusFilesTouched.length} parity corpus case(s)`
    : p.authorizingTrailers.join('; ')
  return `contract-change [${sourceLabel}]: PASS (${p.kernelFilesTouched.length} confirmation-kernel file(s) covered by ${via})`
}

const usage = `Kovo kernel parity bedrock gate (contract-change)

Usage:
  node scripts/check-contract-change.ts [options]

Options:
  --base <ref>   Check committed diff merge-base(<ref>, HEAD)..HEAD (default: auto merge-base)
  --root <dir>   Repository root directory (default: repo root)
  --json         Emit structured JSON result
  -h, --help     Show this help
`

/**
 * main()'s exit vocabulary (callers grade this gate through it): 0 pass, 1 violation (unknown kernel membership fails
 * closed as one); 2 usage and GATE_GIT_READ_FAILED_EXIT (a verdict-bearing git read failed) name no verdict.
 */
export const CONTRACT_CHANGE_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2, gitRead: GATE_GIT_READ_FAILED_EXIT },
})

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let baseRef: string | null = null
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(usage)
      return 0
    }
    if (arg === '--json') { json = true; continue }
    if (arg === '--base' || arg === '--root') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write(`error: ${arg} requires a value\n`); return 2 }
      if (arg === '--base') baseRef = next
      else rootDir = resolve(next)
      i += 1
      continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }

  return runGateFailingClosedOnGitRead('contract-change', json, () => {
    let result: ContractChangeRepoResult
    try {
      result = checkGitRepo({ rootDir, baseRef })
    } catch (err) {
      if (!(err instanceof KernelManifestError)) throw err
      if (json) process.stdout.write(`${JSON.stringify({ ok: false, rootDir, error: err.message }, null, 2)}\n`)
      process.stderr.write(`contract-change: FAIL ${err.message} (confirmation-kernel membership is unknown; parity gate fails closed)\n`)
      return 1
    }
    if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    else (result.ok ? process.stdout : process.stderr).write(`${formatContractChangeReport(result)}\n`)
    return result.ok ? 0 : 1
  })
}

// Node realpaths import.meta.url: compare it to the realpath'd argv[1], so a symlinked path still runs main().
const isMain = process.argv[1] ? import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href : false
if (isMain) process.exit(main())
