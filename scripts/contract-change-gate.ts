/** Contract-Change Diff Lint: commit-range parity gate and contract-change trailer evaluation. */
import { join } from 'node:path'
import type { KernelMoveFilePair } from './lib/kernel-move-ast.ts'
import { KERNEL_MANIFEST_REL_PATH, readKernelManifestAtGitRef } from './gen-kernel-manifest.ts'
import type {
  CommitParityEvalResult,
  CommitParitySlice,
  ContractChangeEvalResult,
  ParityCorpusCaseMeta,
  ParityGateEvalResult,
} from './contract-change-types.ts'
import {
  KERNEL_TEST_FILE_RE,
  REPO_ROOT,
  isParityCorpusFile,
  loadKernelManifestFiles,
  loadParityCorpusCases,
  matchPerIdTrailers,
  normalizeRel,
  parseContractChangeTrailers,
} from './contract-change-trailers.ts'
import { detectContractChanges, parseUnifiedDiff } from './contract-change-diff.ts'
import { evaluateSingleDiffParityGate } from './contract-change-parity.ts'

/**
 * Multi-merge range authorization (CI run 47090725396 false red): when a pushed range bundles several
 * individually-gated commits, an ID is authorized per-commit iff EVERY non-merge commit in the range
 * whose own diff edits that ID touched ONLY that single ID and carried a valid `Contract-change:`
 * trailer (generic, or naming that ID — never one explicitly targeting a different ID). Fail-closed:
 * any commit touching >=2 IDs, any untrailed touching commit, or an ID with no attributable commit
 * (squash/merge-only/working-tree slices) leaves the ID to strict range-level per-ID matching.
 */
function authorizeIdsPerCommit(
  requiredIds: ReadonlySet<string>,
  commits: ReadonlyArray<CommitParitySlice>,
  rootDir: string | undefined,
): Set<string> {
  const touching = new Map<string, boolean[]>()
  for (const commit of commits) {
    const commitHits = detectContractChanges(commit.diffText, { rootDir })
    const commitIds = new Set(commitHits.map(h => h.id))
    if (commitIds.size === 0) continue
    const eligible =
      commitIds.size === 1 &&
      matchPerIdTrailers(commitHits, parseContractChangeTrailers(commit.commitMessage), true).ok
    for (const id of commitIds) {
      if (!requiredIds.has(id)) continue
      const list = touching.get(id) ?? []
      list.push(eligible)
      touching.set(id, list)
    }
  }
  const authorized = new Set<string>()
  for (const [id, verdicts] of touching) {
    if (verdicts.length > 0 && verdicts.every(Boolean)) authorized.add(id)
  }
  return authorized
}

/** Manifest committed at `ref`, or null when absent/unreadable/malformed (callers fall back fail-closed). */
function readCommitKernelManifest(rootDir: string, ref: string): ReadonlySet<string> | null {
  try {
    return readKernelManifestAtGitRef(rootDir, ref)
  } catch {
    return null
  }
}

/** Keep only the `diff --git` sections of a unified diff whose file satisfies `keep`. */
function filterDiffSections(diffText: string, keep: (relPath: string) => boolean): string {
  const out: string[] = []
  let section: string[] | null = null
  const flush = () => {
    if (!section) return
    const file = parseUnifiedDiff(section.join('\n'))[0]?.file
    if (file && keep(normalizeRel(file))) out.push(...section)
    section = null
  }
  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith('diff --git ')) {
      flush()
      section = [line]
    } else if (section) {
      section.push(line)
    }
  }
  flush()
  return out.join('\n')
}

/**
 * Range-level binding for files that entered the confirmation kernel INSIDE the evaluated range
 * (fail-closed counterpart of per-commit historical manifests). A file touched by a commit while it
 * was outside that commit's kernel membership, but inside the range-final manifest, is re-judged
 * once over the whole range against the final manifest: its net range diff must be covered by the
 * parity corpus / trailers of the commits that touch it, register it in the manifest, or touch the
 * corpus. With no such coverage the range FAILS exactly as the old final-manifest evaluation did.
 */
function evaluateDeferredKernelRange(opts: {
  slices: ReadonlyArray<CommitParitySlice>
  sliceManifests: ReadonlyArray<{
    baseRef: string | null
    headRef: string
    head?: ReadonlySet<string>
    base?: ReadonlySet<string>
  }>
  finalKernelFiles: ReadonlySet<string>
  mode: 'strict' | 'warn'
  rootDir: string
  corpusById: ReadonlyMap<string, ParityCorpusCaseMeta>
  corpusByFile: ReadonlyMap<string, ParityCorpusCaseMeta>
  corpusUsesCovers: boolean
  requireReviewedByOnLoosening: boolean
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
}): CommitParityEvalResult | null {
  const deferred = new Set<string>()
  const sliceFiles = opts.slices.map(slice =>
    parseUnifiedDiff(slice.diffText).map(f => normalizeRel(f.file)),
  )
  sliceFiles.forEach((files, i) => {
    const { head, base } = opts.sliceManifests[i]!
    for (const f of files) {
      if (KERNEL_TEST_FILE_RE.test(f) || !opts.finalKernelFiles.has(f)) continue
      if (head?.has(f) || base?.has(f)) continue
      deferred.add(f)
    }
  })
  if (deferred.size === 0) return null

  const isRelevant = (f: string) =>
    deferred.has(f) || isParityCorpusFile(f) || f === KERNEL_MANIFEST_REL_PATH
  const diffParts: string[] = []
  const messages: string[] = []
  opts.slices.forEach((slice, i) => {
    if (!sliceFiles[i]!.some(isRelevant)) return
    diffParts.push(filterDiffSections(slice.diffText, isRelevant))
    messages.push(slice.commitMessage)
  })
  const first = opts.slices[0]!
  const last = opts.slices[opts.slices.length - 1]!
  const res = evaluateSingleDiffParityGate({
    sha: `range(${first.sha}..${last.sha})`,
    diffText: diffParts.join('\n'),
    commitMessages: messages.join('\n'),
    mode: opts.mode,
    rootDir: opts.rootDir,
    baseRef: opts.sliceManifests[0]!.baseRef,
    headRef: opts.sliceManifests[opts.slices.length - 1]!.headRef,
    corpusById: opts.corpusById,
    corpusByFile: opts.corpusByFile,
    corpusUsesCovers: opts.corpusUsesCovers,
    requireReviewedByOnLoosening: opts.requireReviewedByOnLoosening,
    moveFilePairs: opts.moveFilePairs,
    headKernelFiles: opts.finalKernelFiles,
  })
  if (!res.required) return null
  return res
}

export function evaluateParityGate(opts: {
  diffText: string
  commitMessages: string
  mode: 'strict' | 'warn'
  rootDir?: string
  baseRef?: string | null
  headRef?: string | null
  filePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
  knownParityCaseIds?: ReadonlySet<string>
  knownParityCases?: ReadonlyMap<string, ParityCorpusCaseMeta>
  commits?: ReadonlyArray<CommitParitySlice>
  enforceCovers?: boolean
  requireReviewedByOnLoosening?: boolean
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
}): ParityGateEvalResult {
  const rootDir = opts.rootDir ?? REPO_ROOT
  // Fail closed up front (even for diffs that touch no files): kernel membership must be knowable.
  loadKernelManifestFiles(rootDir)
  let corpusById: Map<string, ParityCorpusCaseMeta>
  if (opts.knownParityCases) {
    corpusById = new Map(opts.knownParityCases)
  } else if (opts.knownParityCaseIds) {
    corpusById = new Map()
    for (const id of opts.knownParityCaseIds) {
      corpusById.set(id, { id, file: '', side: null })
    }
  } else {
    corpusById = loadParityCorpusCases(rootDir)
  }
  const corpusByFile = new Map<string, ParityCorpusCaseMeta>()
  let corpusUsesCovers = opts.enforceCovers === true
  for (const meta of corpusById.values()) {
    if (meta.file) corpusByFile.set(normalizeRel(meta.file), meta)
    if (meta.covers) corpusUsesCovers = true
  }
  const requireReviewedByOnLoosening = opts.requireReviewedByOnLoosening ?? false

  const slices: ReadonlyArray<CommitParitySlice> =
    opts.commits && opts.commits.length > 0
      ? opts.commits
      : [
          {
            sha: 'diff',
            diffText: opts.diffText,
            commitMessage: opts.commitMessages,
            baseRef: opts.baseRef ?? null,
            headRef: opts.headRef ?? 'HEAD',
            filePairs: opts.filePairs,
          },
        ]

  // Kernel membership a commit is judged against: the manifest in force at the commit's parent
  // UNION the manifest it commits — never the range-final manifest, which would falsely flag an
  // earlier commit that created/edited a file a LATER commit in the same range registers.
  // Explicit `headKernelFiles` (callers replaying history against a pinned membership) and
  // non-commit diffs (single range/staged/worktree slice) keep the final manifest for every slice.
  const finalKernelFiles = opts.headKernelFiles ?? loadKernelManifestFiles(rootDir)
  const useCommitManifests = !!(opts.commits && opts.commits.length > 0) && !opts.headKernelFiles
  const sliceManifests = slices.map(slice => {
    const baseRef = slice.baseRef ?? opts.baseRef ?? null
    const headRef = slice.headRef ?? opts.headRef ?? 'HEAD'
    // Fail closed: an unreadable/absent manifest at the commit falls back to the final manifest.
    const head = useCommitManifests
      ? (readCommitKernelManifest(rootDir, headRef) ?? finalKernelFiles)
      : opts.headKernelFiles
    const base =
      opts.baseKernelFiles ??
      (useCommitManifests && baseRef
        ? (readKernelManifestAtGitRef(rootDir, baseRef) ?? undefined)
        : undefined)
    return { baseRef, headRef, head, base }
  })

  const commitResults = slices.map((slice, i) =>
    evaluateSingleDiffParityGate({
      sha: slice.sha,
      diffText: slice.diffText,
      commitMessages: slice.commitMessage,
      mode: opts.mode,
      rootDir,
      baseRef: sliceManifests[i]!.baseRef,
      headRef: sliceManifests[i]!.headRef,
      filePairs: slice.filePairs ?? opts.filePairs,
      corpusById,
      corpusByFile,
      corpusUsesCovers,
      requireReviewedByOnLoosening,
      moveFilePairs: opts.moveFilePairs,
      baseKernelFiles: sliceManifests[i]!.base,
      headKernelFiles: sliceManifests[i]!.head,
    }),
  )

  if (useCommitManifests) {
    const rangeResult = evaluateDeferredKernelRange({
      slices,
      sliceManifests,
      finalKernelFiles,
      mode: opts.mode,
      rootDir,
      corpusById,
      corpusByFile,
      corpusUsesCovers,
      requireReviewedByOnLoosening,
      moveFilePairs: opts.moveFilePairs,
    })
    if (rangeResult) commitResults.push(rangeResult)
  }

  const kernelFilesTouched = [...new Set(commitResults.flatMap(r => r.kernelFilesTouched))].sort()
  const corpusFilesTouched = [...new Set(commitResults.flatMap(r => r.corpusFilesTouched))].sort()
  const parityCaseTrailers = commitResults.flatMap(r => r.parityCaseTrailers)
  const validParityCaseIds = [...new Set(commitResults.flatMap(r => r.validParityCaseIds))]
  const invalidParityCaseIds = [...new Set(commitResults.flatMap(r => r.invalidParityCaseIds))]
  const uncoveredKernelFiles = [
    ...new Set(commitResults.flatMap(r => r.uncoveredKernelFiles)),
  ].sort()
  const loosening = commitResults.some(r => r.loosening)
  const missingLooseningSides = commitResults.flatMap(r => r.missingLooseningSides)
  const reviewedByTrailers = commitResults.flatMap(r => r.reviewedByTrailers)
  const overriddenResult = commitResults.find(r => r.overridden) ?? null
  const requiredResults = commitResults.filter(r => r.required)
  const cosmeticVerified =
    requiredResults.length > 0 && requiredResults.every(r => r.cosmeticVerified === true)
  const cosmeticReason = cosmeticVerified
    ? (requiredResults.find(r => r.cosmeticReason)?.cosmeticReason ?? null)
    : null
  const kernelMoveVerified =
    requiredResults.length > 0 &&
    requiredResults.every(r => r.kernelMoveVerified === true || r.cosmeticVerified === true) &&
    requiredResults.some(r => r.kernelMoveVerified === true)
  const kernelMoveTicket = kernelMoveVerified
    ? (requiredResults.find(r => r.kernelMoveTicket)?.kernelMoveTicket ?? null)
    : null
  const required = requiredResults.length > 0
  const ok = commitResults.every(r => r.ok)
  const warned = commitResults.some(r => r.warned)
  const failures = commitResults.filter(r => r.reason !== null)
  const reason =
    failures.length === 0
      ? null
      : failures.length === 1 && slices.length === 1
        ? failures[0]!.reason
        : failures.map(f => `[${f.sha}] ${f.reason}`).join(' | ')

  return {
    required,
    ok,
    warned,
    kernelFilesTouched,
    corpusFilesTouched,
    parityCaseTrailers,
    validParityCaseIds,
    invalidParityCaseIds,
    uncoveredKernelFiles,
    loosening,
    missingLooseningSides,
    reviewedByTrailers,
    overridden: overriddenResult !== null && ok,
    overrideTrailer: overriddenResult?.overrideTrailer ?? null,
    ...(cosmeticVerified ? { cosmeticVerified: true, cosmeticReason } : {}),
    ...(kernelMoveVerified ? { kernelMoveVerified: true, kernelMoveTicket } : {}),
    ...(opts.commits && opts.commits.length > 0 ? { commitResults } : {}),
    reason,
  }
}

export function evaluateContractChange(opts: {
  diffText: string
  commitMessages: string
  mode: 'strict' | 'warn'
  sourceLabel: string
  /**
   * Enforce one `Contract-change:` trailer line per changed tunable/gate ID.
   * - `false` (default for legacy direct callers): any valid trailer authorizes the diff.
   * - `true` (default in `checkGitRepo` / CLI): enforces 1 dedicated trailer per ID whenever
   *   >1 ID changed, and rejects mismatched explicit target IDs on single-ID changes.
   * - `'strict'`: requires explicit ID mention even on single-ID changes.
   */
  requirePerId?: boolean | 'strict'
  rootDir?: string
  baseRef?: string | null
  headRef?: string | null
  filePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
  knownParityCaseIds?: ReadonlySet<string>
  knownParityCases?: ReadonlyMap<string, ParityCorpusCaseMeta>
  commits?: ReadonlyArray<CommitParitySlice>
  enforceCovers?: boolean
  requireReviewedByOnLoosening?: boolean
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
}): ContractChangeEvalResult {
  const hits = detectContractChanges(opts.diffText, { rootDir: opts.rootDir })
  const trailers = parseContractChangeTrailers(opts.commitMessages)
  const parity = evaluateParityGate({
    diffText: opts.diffText,
    commitMessages: opts.commitMessages,
    mode: opts.mode,
    rootDir: opts.rootDir,
    baseRef: opts.baseRef,
    headRef: opts.headRef,
    filePairs: opts.filePairs,
    knownParityCaseIds: opts.knownParityCaseIds,
    knownParityCases: opts.knownParityCases,
    commits: opts.commits,
    enforceCovers: opts.enforceCovers,
    requireReviewedByOnLoosening: opts.requireReviewedByOnLoosening,
    moveFilePairs: opts.moveFilePairs,
    baseKernelFiles: opts.baseKernelFiles,
    headKernelFiles: opts.headKernelFiles,
  })
  if (hits.length === 0) {
    return {
      ok: parity.ok,
      mode: opts.mode,
      sourceLabel: opts.sourceLabel,
      hits: [],
      trailerPresent: false,
      trailerValue: null,
      trailers,
      missingTrailerIds: [],
      warned: parity.warned,
      parity,
    }
  }
  const firstTrailer = trailers[0] ?? null
  const perIdMode = opts.requirePerId ?? false
  const distinctIds = new Set(hits.map(h => h.id))
  let authorized = perIdMode
    ? matchPerIdTrailers(hits, trailers, perIdMode)
    : { ok: trailers.length > 0, missingIds: trailers.length > 0 ? [] : [...distinctIds] }
  if (
    !authorized.ok &&
    perIdMode === true &&
    distinctIds.size >= 2 &&
    opts.commits &&
    opts.commits.length >= 2
  ) {
    // Per-commit fallback for bundled multi-merge ranges. IDs NOT authorized per-commit still need a
    // dedicated per-ID trailer ('strict': the single-ID generic allowance must never apply to leftovers).
    const perCommitIds = authorizeIdsPerCommit(distinctIds, opts.commits, opts.rootDir)
    if (perCommitIds.size > 0) {
      const remaining = hits.filter(h => !perCommitIds.has(h.id))
      authorized = matchPerIdTrailers(remaining, trailers, 'strict')
    }
  }

  if (authorized.ok) {
    return {
      ok: parity.ok,
      mode: opts.mode,
      sourceLabel: opts.sourceLabel,
      hits,
      trailerPresent: true,
      trailerValue: firstTrailer,
      trailers,
      missingTrailerIds: [],
      warned: parity.warned,
      parity,
    }
  }
  if (opts.mode === 'warn') {
    return {
      ok: parity.ok,
      mode: opts.mode,
      sourceLabel: opts.sourceLabel,
      hits,
      trailerPresent: trailers.length > 0,
      trailerValue: firstTrailer,
      trailers,
      missingTrailerIds: authorized.missingIds,
      warned: true,
      parity,
    }
  }
  return {
    ok: false,
    mode: opts.mode,
    sourceLabel: opts.sourceLabel,
    hits,
    trailerPresent: trailers.length > 0,
    trailerValue: firstTrailer,
    trailers,
    missingTrailerIds: authorized.missingIds,
    warned: false,
    parity,
  }
}
