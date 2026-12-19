#!/usr/bin/env node
/**
 * Kernel parity bedrock gate (`R2-03` / `R3-05`).
 *
 * When merge-base(<base>, HEAD)..HEAD changes a confirmation-kernel file (`scripts/kernel-manifest.json`
 * membership at HEAD, plus base membership when the manifest itself changed), the range must ALSO add or
 * modify a `tests/parity/corpus/*.json` case, OR carry one authorizing commit trailer:
 *   `Parity-case: <existing corpus id>` | `Kernel-cosmetic: <reason>` | `Kernel-move: <ticket>` |
 *   `Contract-change: <id> <reason>`.
 * Kernel-cosmetic / Kernel-move claims are AST-verified by `check-kernel-review.ts` (R3-05), not here.
 *
 * Cost: ONE `git diff --name-status` decides the common case; `git log` (and the base manifest read, only
 * when the manifest changed) runs only when kernel files changed. Git-read failures fail closed (exit 3);
 * an unreadable kernel manifest fails closed (exit 1).
 *
 * Usage:
 *   node scripts/check-contract-change.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  KERNEL_MANIFEST_REL_PATH,
  KernelManifestError,
  loadKernelManifestStrict,
  readKernelManifestAtGitRef,
} from './kernel-manifest-membership.ts'
import { gateGitProbe, gateGitRead, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_DIR = 'tests/parity/corpus/'
const ZERO_SHA_RE = /^0+$/
/** `<Key>: <value>` authorizing trailers; the value needs >= 5 chars (a ticket, case id, or reason). */
const AUTHORIZING_TRAILER_RE = /^[ \t]*(Parity-case|Kernel-cosmetic|Kernel-move|Contract-change):[ \t]*(\S.{4,})$/gim

export function isParityCorpusFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '')
  return norm.startsWith(CORPUS_DIR) && norm.endsWith('.json')
}

/** File headers of a `git diff` unified patch (path + deleted flag); hunk bodies are not needed by any gate. */
export function parseUnifiedDiff(diffText: string): Array<{ file: string; deleted: boolean }> {
  const files: Array<{ file: string; deleted: boolean }> = []
  for (const line of diffText.split(/\r?\n/)) {
    const header = /^diff --git [abciwo]\/(.+?) [abciwo]\/(.+)$/.exec(line)
    if (header) files.push({ file: header[2]!, deleted: false })
    else if (line.startsWith('+++ /dev/null') && files.length > 0) files[files.length - 1]!.deleted = true
  }
  return files.filter(f => f.file.length > 0)
}

// Base resolution uses soft probes only: an unresolvable ref means "no base" (documented fallbacks), never an empty diff.
export function resolveCommitBaseRef(rootDir: string, explicitBase?: string | null, checkHead?: boolean): string | null {
  const probe = (args: string[]): string | null => {
    const res = gateGitProbe(rootDir, args)
    return res.ok && res.stdout.trim() ? res.stdout.trim() : null
  }
  const headSha = probe(['rev-parse', 'HEAD'])
  if (!headSha) return null
  const parent = () => probe(['rev-parse', '--verify', 'HEAD~1^{commit}'])

  const candidateBase = (explicitBase ?? process.env.KOVO_CONTRACT_BASE ?? '').trim()
  if (candidateBase) {
    if (ZERO_SHA_RE.test(candidateBase)) return parent()
    const resolved = probe(['rev-parse', '--verify', `${candidateBase}^{commit}`])
    // Unresolvable CI base (e.g. shallow clone / force-pushed before SHA): fall back cleanly to HEAD~1 if present.
    if (!resolved) return parent()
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
  const corpusFilesTouched = changed.filter(c => c.status !== 'D' && isParityCorpusFile(c.file)).map(c => c.file).sort()
  const base = { kernelFilesTouched, corpusFilesTouched, authorizingTrailers: [], unknownParityCaseIds: [] }
  if (kernelFilesTouched.length === 0) return { ...base, required: false, ok: true, reason: null }
  if (corpusFilesTouched.length > 0) return { ...base, required: true, ok: true, reason: null }

  const messages = gateGitRead(rootDir, ['log', '--format=%B', range])
  const trailers = [...messages.matchAll(AUTHORIZING_TRAILER_RE)].map(m => ({ key: m[1]!, value: m[2]!.trim() }))
  const parityIds = trailers.filter(t => t.key.toLowerCase() === 'parity-case').map(t => t.value.split(/\s+/)[0]!)
  const knownIds = parityIds.length > 0 ? loadParityCorpusIds(rootDir) : new Set<string>()
  const unknownParityCaseIds = parityIds.filter(id => !knownIds.has(id))
  const authorizingTrailers = trailers
    .filter(t => t.key.toLowerCase() !== 'parity-case' || knownIds.has(t.value.split(/\s+/)[0]!))
    .map(t => `${t.key}: ${t.value}`)
  const ok = authorizingTrailers.length > 0
  const unknownNote = unknownParityCaseIds.length > 0
    ? ` (Parity-case id(s) not in ${CORPUS_DIR}: ${unknownParityCaseIds.join(', ')})`
    : ''
  const reason = ok
    ? null
    : `${kernelFilesTouched.length} confirmation-kernel file(s) changed (${kernelFilesTouched.join(', ')}) without a ` +
      `${CORPUS_DIR}*.json case or a "Parity-case: <id>" / "Kernel-cosmetic: <reason>" / "Kernel-move: <ticket>" / ` +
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

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) process.exit(main())
