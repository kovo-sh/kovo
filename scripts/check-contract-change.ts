#!/usr/bin/env node
/**
 * Contract-Change Diff Lint (`cq-3-merge-gate` / `R2-03`, plans/claude_quality_2.md §3).
 *
 * Inspects a git diff for edits to:
 *   1. Exported tunable/cap constants (`*_DEFAULT`, `*_DEFAULTS`, `*_BUDGET`, `*_MS`, `*_CAP`,
 *      `*_MAX_*`, `MAX_*`, `*_IN_FLIGHT`, `*_RPS`, `*_LIMIT`, plus camelCase `default*`/`max*`
 *      tunables) in `src/server/**`, `src/domain.ts` (+ `src/domain/*.ts`), or `scripts/benchmark-core.ts` — including
 *      property lines inside multi-line `export const *_DEFAULTS = { ... }` objects — OR
 *   2. Numeric literals inside `assert.*` lines of gate, precision-kernel, `tests/r2-*`,
 *      `tests/r3-*`, or `tests/*security*` test suites.
 *
 * When any such contract edit is detected in committed changes, the commit range MUST carry
 * a `Contract-change:` trailer (one dedicated `Contract-change: <id> <reason>` trailer line per
 * changed tunable/gate ID; one generic trailer cannot cover multiple IDs). In a bundled multi-commit
 * range, a generic trailer still authorizes an ID when every commit editing that ID touched only that
 * single ID and carried its own valid trailer (each commit's single-ID allowance, replayed per commit).
 *
 * Uncommitted working-tree edits only warn on the CLI so local iteration is never blocked before
 * commit (programmatic `strictUncommitted` enforces them strictly).
 */
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
// Canonical KERNEL_TEST_RE imported from scripts/test-tiers.ts (via ./contract-change-trailers.ts):
// ^tests\/.*(?:oracle|receipt|confirm-consistency|floor-recipe|verify-kernel|dispatch-funnel|contract-canary|path-parity|taxonomy-conformance).*\.test\.ts$
import { KERNEL_MANIFEST_REL_PATH, KernelManifestError } from './gen-kernel-manifest.ts'
import type {
  CheckGitRepoOptions,
  CommitParitySlice,
  ContractChangeEvalResult,
  ContractChangeRepoResult,
  ParityCorpusCaseMeta,
  ParityGateEvalResult,
} from './contract-change-types.ts'
import {
  REPO_ROOT,
  isGateOrKernelTestFile,
  isParityCorpusFile,
  isTunableSourceFile,
  loadKernelManifestFiles,
  normalizeRel,
} from './contract-change-trailers.ts'
import { evaluateContractChange, evaluateParityGate } from './contract-change-gate.ts'
import {
  GATE_GIT_MAX_BUFFER_BYTES,
  GateGitReadError,
  gateGitProbe,
  gateGitRead,
  runGateFailingClosedOnGitRead,
} from './lib/gate-git.mts'


// Public surface re-exported from the sibling modules so callers keep importing this entry point.
export type {
  CheckGitRepoOptions,
  CommitParityEvalResult,
  CommitParitySlice,
  ContractChangeEvalResult,
  ContractChangeHit,
  ContractChangeKind,
  ContractChangeRepoResult,
  MissingLooseningSide,
  ParityCorpusCaseMeta,
  ParityCorpusCovers,
  ParityGateEvalResult,
  ParsedDiffFile,
  ParsedDiffHunk,
} from './contract-change-types.ts'
export {
  EXTENDED_CONTRACT_TEST_RE,
  hasContractChangeTrailer,
  isConfirmationKernelFile,
  isGateOrKernelTestFile,
  isKernelLooseningChange,
  isParityCorpusFile,
  isTunableSourceFile,
  loadKernelManifestFiles,
  loadParityCorpusCases,
  loadParityCorpusIds,
  parseContractChangeTrailers,
  parseKernelChangeTrailers,
  parseKernelGateOverrideTrailers,
  parseParityCaseTrailers,
  parseReviewedByTrailers,
} from './contract-change-trailers.ts'
export {
  detectContractChanges,
  extractCodeNumericLiterals,
  parseUnifiedDiff,
  stripStringsAndLineComment,
} from './contract-change-diff.ts'
export { evaluateContractChange, evaluateParityGate } from './contract-change-gate.ts'

const ZERO_SHA_RE = /^0+$/

// Base resolution uses soft probes only: an unresolvable ref means "no base" (documented fallbacks), never an empty diff.
export function resolveCommitBaseRef(rootDir: string, explicitBase?: string | null, checkHead?: boolean): string | null {
  const headSha = gateGitProbe(rootDir, ['rev-parse', 'HEAD']).stdout.trim()
  if (!headSha) return null

  const candidateBase = (explicitBase ?? process.env.KOVO_CONTRACT_BASE ?? '').trim()
  if (candidateBase) {
    if (ZERO_SHA_RE.test(candidateBase)) {
      const parent = gateGitProbe(rootDir, ['rev-parse', '--verify', 'HEAD~1^{commit}'])
      if (parent.ok && parent.stdout.trim()) return parent.stdout.trim()
      return null
    }
    const verified = gateGitProbe(rootDir, ['rev-parse', '--verify', `${candidateBase}^{commit}`])
    if (verified.ok && verified.stdout.trim()) {
      const resolved = verified.stdout.trim()
      if (resolved === headSha) return null
      const mb = gateGitProbe(rootDir, ['merge-base', resolved, headSha])
      if (mb.ok && mb.stdout.trim()) {
        return mb.stdout.trim() === headSha ? null : mb.stdout.trim()
      }
      return resolved
    }
    // Unresolvable CI base (e.g. shallow clone / force-pushed before SHA): fall back cleanly to HEAD~1 if present.
    const parent = gateGitProbe(rootDir, ['rev-parse', '--verify', 'HEAD~1^{commit}'])
    if (parent.ok && parent.stdout.trim()) return parent.stdout.trim()
    return null
  }

  const branch = gateGitProbe(rootDir, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim()

  // On feature/worktree branches, compare strictly against local main's merge-base.
  // If 0 commits ahead of main, return null (unless --check-head was explicitly requested).
  if (branch && branch !== 'main') {
    const mb = gateGitProbe(rootDir, ['merge-base', 'main', 'HEAD'])
    if (mb.ok && mb.stdout.trim()) {
      if (mb.stdout.trim() !== headSha) return mb.stdout.trim()
      if (!checkHead) return null
    }
  }
  // On main (or detached HEAD without main ref), compare against origin/main or upstream when unpushed commits exist.
  for (const remoteRef of ['origin/main', '@{upstream}']) {
    const remoteMb = gateGitProbe(rootDir, ['merge-base', remoteRef, 'HEAD'])
    if (remoteMb.ok && remoteMb.stdout.trim() && remoteMb.stdout.trim() !== headSha) {
      return remoteMb.stdout.trim()
    }
  }
  if (checkHead) {
    const parent = gateGitProbe(rootDir, ['rev-parse', '--verify', 'HEAD~1^{commit}'])
    if (parent.ok && parent.stdout.trim()) return parent.stdout.trim()
  }
  return null
}

/** Pathspecs per git diff read (argv-length bound); a chunk whose stdout still overflows is bisected. */
const PATHSPEC_CHUNK_GROUPS = 256

/**
 * `--name-status -z` output -> path groups. A rename/copy entry keeps BOTH sides in one group so a
 * pathspec-limited read reproduces the same rename pairing as the unfiltered diff.
 */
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

function isGitStdoutOverflow(err: unknown): boolean {
  return err instanceof GateGitReadError && err.reason.includes(`(${GATE_GIT_MAX_BUFFER_BYTES} bytes)`)
}

function readGroupsDiff(rootDir: string, diffArgs: readonly string[], groups: readonly string[][]): string {
  try {
    return gateGitRead(rootDir, ['--literal-pathspecs', ...diffArgs, '--', ...groups.flat()])
  } catch (err) {
    // Only a stdout overflow is split; one group past the ceiling (or any other failure) still fails closed.
    if (!isGitStdoutOverflow(err) || groups.length < 2) throw err
    const mid = Math.ceil(groups.length / 2)
    return readGroupsDiff(rootDir, diffArgs, groups.slice(0, mid)) + readGroupsDiff(rootDir, diffArgs, groups.slice(mid))
  }
}

/**
 * Pathspec diffing for the governance gates: list the changed paths first (`nameStatusArgs`, which
 * must emit `--name-status -z` with the same rename detection as `diffArgs`), then read unified diffs
 * ONLY for groups touching a path the gate inspects, in pathspec chunks. A large cleanup outside the
 * protected paths can no longer overflow the git stdout ceiling; every protected byte is still read
 * (a failed or oversized protected read throws `GateGitReadError`, never an empty diff).
 */
export function readProtectedPathspecDiff(
  rootDir: string,
  opts: {
    nameStatusArgs: readonly string[]
    diffArgs: readonly string[]
    isProtected: (relPath: string) => boolean
  },
): string {
  const groups = parseNameStatusGroups(gateGitRead(rootDir, opts.nameStatusArgs))
    .filter(group => group.some(p => opts.isProtected(normalizeRel(p))))
  let out = ''
  for (let i = 0; i < groups.length; i += PATHSPEC_CHUNK_GROUPS) {
    out += readGroupsDiff(rootDir, opts.diffArgs, groups.slice(i, i + PATHSPEC_CHUNK_GROUPS))
  }
  return out
}

/**
 * Paths the contract-change + parity gates inspect: tunable sources, gate/kernel tests, parity corpus,
 * the kernel manifest, and every `src/` file (kernel membership at any historical ref, plus Kernel-move
 * source/destination files). Dropping any other path can only make Kernel-move verification stricter.
 */
function contractDiffPathPredicate(rootDir: string): (relPath: string) => boolean {
  const kernelFiles = loadKernelManifestFiles(rootDir)
  return relPath =>
    relPath.startsWith('src/') ||
    kernelFiles.has(relPath) ||
    relPath === KERNEL_MANIFEST_REL_PATH ||
    isParityCorpusFile(relPath) ||
    isTunableSourceFile(relPath) ||
    isGateOrKernelTestFile(relPath, { rootDir })
}

const NO_PREFIX_CONFIG = ['-c', 'diff.mnemonicPrefix=false', '-c', 'diff.noprefix=false'] as const

function readSingleCommitDiffAndMsg(rootDir: string, sha: string): CommitParitySlice {
  const shortSha = sha.slice(0, 7)
  const diffText = readProtectedPathspecDiff(rootDir, {
    nameStatusArgs: ['diff-tree', '--no-commit-id', '--name-status', '-z', '-r', '--root', '--no-renames', sha],
    diffArgs: [
      ...NO_PREFIX_CONFIG,
      'diff-tree', '--no-commit-id', '-p', '-r', '--root', '--no-ext-diff', '--no-renames', '--unified=3', sha,
    ],
    isProtected: contractDiffPathPredicate(rootDir),
  })
  const commitMessage = gateGitRead(rootDir, ['log', '-1', '--format=%B', sha])
  // Probe: a root commit has no parent.
  const parentRes = gateGitProbe(rootDir, ['rev-parse', '--verify', `${sha}^`])
  return {
    sha: shortSha,
    diffText,
    commitMessage,
    baseRef: parentRes.ok && parentRes.stdout.trim() ? parentRes.stdout.trim() : null,
    headRef: sha,
  }
}

function readRangeDiff(rootDir: string, range: string): string {
  return readProtectedPathspecDiff(rootDir, {
    nameStatusArgs: ['diff', '--name-status', '-z', '--no-renames', range],
    diffArgs: [...NO_PREFIX_CONFIG, 'diff', '--no-ext-diff', '--no-renames', '--unified=3', range],
    isProtected: contractDiffPathPredicate(rootDir),
  })
}

/**
 * Read per-commit `{ sha, diffText, commitMessage }` slices for every non-merge commit in
 * `range` (e.g. `baseRef..HEAD`). For a merge-only range, returns the range diff as a slice.
 */
export function readCommitRangeParitySlices(rootDir: string, range: string): CommitParitySlice[] {
  const shas = gateGitRead(rootDir, ['rev-list', '--no-merges', '--reverse', range])
    .split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  if (shas.length > 0) {
    return shas.map(sha => readSingleCommitDiffAndMsg(rootDir, sha))
  }
  const [rangeBase, rangeHead] = range.split('..')
  return [{
    sha: range,
    diffText: readRangeDiff(rootDir, range),
    commitMessage: gateGitRead(rootDir, ['log', '--format=%B', range]),
    baseRef: rangeBase || null,
    headRef: rangeHead || 'HEAD',
  }]
}

/**
 * Replay the per-commit parity gate directly against any historical git commit (regular OR
 * merge commit — for merge commits `M`, evaluates every non-merge commit in `M^1..M`).
 */
export function evaluateSingleCommitParityGate(
  rootDir: string,
  commitRef: string,
  opts?: {
    mode?: 'strict' | 'warn'
    knownParityCases?: ReadonlyMap<string, ParityCorpusCaseMeta>
    enforceCovers?: boolean
    requireReviewedByOnLoosening?: boolean
  },
): ParityGateEvalResult {
  const absRoot = resolve(rootDir)
  const tokens = gateGitRead(absRoot, ['rev-list', '--parents', '-n', '1', commitRef]).trim().split(/\s+/).filter(Boolean)
  const sha = tokens[0] ?? commitRef
  const isMerge = tokens.length >= 3
  const commits: CommitParitySlice[] = isMerge
    ? readCommitRangeParitySlices(absRoot, `${sha}^1..${sha}`)
    : [readSingleCommitDiffAndMsg(absRoot, sha)]
  return evaluateParityGate({
    diffText: commits.map(c => c.diffText).join('\n'),
    commitMessages: commits.map(c => c.commitMessage).join('\n'),
    commits,
    mode: opts?.mode ?? 'strict',
    rootDir: absRoot,
    knownParityCases: opts?.knownParityCases,
    enforceCovers: opts?.enforceCovers,
    requireReviewedByOnLoosening: opts?.requireReviewedByOnLoosening,
  })
}

export function checkGitRepo(opts: CheckGitRepoOptions = {}): ContractChangeRepoResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)

  const baseRef = resolveCommitBaseRef(rootDir, opts.baseRef)
  let committed: ContractChangeEvalResult
  if (baseRef) {
    const range = `${baseRef}..HEAD`
    const diffText = readRangeDiff(rootDir, range)
    const commitMessages = gateGitRead(rootDir, ['log', '--format=%B', range])
    const commits = readCommitRangeParitySlices(rootDir, range)
    committed = evaluateContractChange({
      diffText,
      commitMessages,
      commits,
      mode: 'strict',
      sourceLabel: `committed (${range})`,
      requirePerId: true,
      rootDir,
    })
  } else {
    committed = {
      ok: true,
      mode: 'strict',
      sourceLabel: 'committed (0 commits ahead of base)',
      hits: [],
      trailerPresent: false,
      trailerValue: null,
      trailers: [],
      missingTrailerIds: [],
      warned: false,
    }
  }

  // Probe: without a HEAD commit (unborn branch / not a repo) there is no working-tree-vs-HEAD diff to read.
  const hasHead = gateGitProbe(rootDir, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']).ok
  const uncommitted = evaluateContractChange({
    diffText: hasHead ? readRangeDiff(rootDir, 'HEAD') : '',
    commitMessages: '',
    mode: opts.strictUncommitted ? 'strict' : 'warn',
    sourceLabel: 'working tree (uncommitted)',
    requirePerId: true,
    rootDir,
    baseRef: 'HEAD',
    headRef: 'WORKTREE',
  })

  return {
    ok: committed.ok && uncommitted.ok,
    rootDir,
    committed,
    uncommitted,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

export function formatContractChangeReport(result: ContractChangeRepoResult): string {
  const lines: string[] = []
  const sections = [result.committed, ...(result.uncommitted ? [result.uncommitted] : [])]
  for (const sec of sections) {
    if (sec.hits.length > 0) {
      const contractOk = sec.missingTrailerIds.length === 0
      if (contractOk && !(sec.mode === 'warn' && !sec.trailerPresent)) {
        lines.push(
          `contract-change [${sec.sourceLabel}]: PASS (${sec.hits.length} edit(s) authorized by ${sec.trailers.length} trailer(s): Contract-change: ${sec.trailerValue})`,
        )
      } else if (sec.mode === 'warn') {
        lines.push(
          `contract-change [${sec.sourceLabel}]: WARN (${sec.hits.length} uncommitted contract edit(s) — add one "Contract-change: <id> <reason>" trailer per changed ID when committing):`,
        )
        for (const h of sec.hits) {
          const sym = h.symbol ? ` ${h.symbol}` : ''
          lines.push(`  ${h.file}:${h.line} [${h.kind}]${sym}: ${h.before} -> ${h.after}`)
        }
      } else {
        const missingNote = sec.missingTrailerIds.length > 0
          ? ` — missing per-ID trailers for: ${sec.missingTrailerIds.join(', ')}`
          : ''
        lines.push(
          `contract-change [${sec.sourceLabel}]: FAIL (${sec.hits.length} contract edit(s) require one "Contract-change: <id> <reason>" commit trailer per changed tunable/gate ID${missingNote}):`,
        )
        for (const h of sec.hits) {
          const sym = h.symbol ? ` ${h.symbol}` : ''
          lines.push(`  ${h.file}:${h.line} [${h.kind}]${sym}: ${h.before} -> ${h.after}`)
        }
      }
    }
    const p = sec.parity
    if (p?.required) {
      if (p.overridden && p.ok) {
        lines.push(`parity-gate [${sec.sourceLabel}]: OVERRIDE (${p.kernelFilesTouched.length} confirmation-kernel file(s) overridden via Kernel-gate-override: ${p.overrideTrailer})`)
      } else if (p.kernelMoveVerified && p.ok) {
        lines.push(`parity-gate [${sec.sourceLabel}]: PASS (pure kernel move verified by AST; Kernel-move: ${p.kernelMoveTicket}; ${p.kernelFilesTouched.length} kernel file(s); tunable-constant rules still enforced)`)
      } else if (p.cosmeticVerified && p.ok) {
        lines.push(`parity-gate [${sec.sourceLabel}]: PASS (cosmetic/non-behavioral kernel diff verified by AST; ${p.kernelFilesTouched.length} file(s))`)
      } else if (p.ok && !p.warned) {
        const via = p.corpusFilesTouched.length > 0
          ? `corpus diff (${p.corpusFilesTouched.length} file(s))`
          : `Parity-case: ${p.validParityCaseIds.join(', ')}`
        lines.push(`parity-gate [${sec.sourceLabel}]: PASS (${p.kernelFilesTouched.length} confirmation-kernel file(s) covered by ${via})`)
      } else if (p.warned) {
        lines.push(`parity-gate [${sec.sourceLabel}]: WARN (${p.reason})`)
      } else {
        lines.push(`parity-gate [${sec.sourceLabel}]: FAIL (${p.reason})`)
      }
    }
  }
  if (lines.length === 0) {
    lines.push(
      `contract-change: PASS (${result.committed.sourceLabel}, 0 un-trailered tunable/assert edits in ${result.durationMs}ms)`,
    )
  }
  return lines.join('\n')
}


const usage = `Kovo Contract-Change Diff Lint

Usage:
  node scripts/check-contract-change.ts [options]

Options:
  --base <ref>             Check committed diff merge-base(<ref>, HEAD)..HEAD strictly (default: auto merge-base)
  --root <dir>             Repository root directory (default: repo root)
  --json                   Emit structured JSON result
  -h, --help               Show this help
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
    if (arg === '--base') {
      const next = argv[i + 1]
      if (next === undefined) { process.stderr.write('error: --base requires a git ref\n'); return 2 }
      baseRef = next; i += 1; continue
    }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write('error: --root requires a directory\n'); return 2 }
      rootDir = resolve(next); i += 1; continue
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
    if (json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    } else {
      const report = `${formatContractChangeReport(result)}\n`
      if (result.ok) process.stdout.write(report)
      else process.stderr.write(report)
    }
    return result.ok ? 0 : 1
  })
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
