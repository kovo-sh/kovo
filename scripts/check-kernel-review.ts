#!/usr/bin/env node
/**
 * Independent Kernel Review Lane Gate (`R3-05`, plans/claude_quality_3.md §5).
 *
 * Inspects a commit range (`--base <ref>`, default `HEAD~1`) to determine whether any file in
 * the confirmation-kernel set is touched. Membership comes ONLY from `scripts/kernel-manifest.json`
 * (W0-B single fail-closed source; union with the base ref's committed manifest so a branch cannot
 * shrink its own review scope). A missing/corrupt/empty manifest FAILS CLOSED — there is no
 * hardcoded fallback list or regex.
 *
 * All trailers are read from git trailer paragraphs only (`lib/kernel-post-review.ts` `gitTrailerLines`); an
 * indented or body-prose mention of a trailer never counts.
 *
 * When a confirmation-kernel file IS touched (and no valid operator-signed
 * `Expedited-kernel-fix: <operator-id> <reason>` override trailer is present — signed means the trailer's commit has
 * git `%G?` = `G` from a key in the verifying host's trust store and `<operator-id>` names that signer
 * (`lib/override-attestation.ts`; unsigned/untrusted/mismatched overrides FAIL); every expedited commit registers an
 * implicit `expedited-<sha12>` post-review that `--fail-on-pending` keeps open until independently closed):
 *   1. Requires a `Reviewed-by: <reviewer-model-id> <bypass-case-id>` trailer.
 *   2. Verifies `<reviewer-model-id>` is a CONCRETE non-placeholder model identifier (known or
 *      routed family token plus a version digit, e.g. `claude-opus-5-5`; bare family aliases like
 *      `claude`/`opus`, template placeholders like `<reviewer-model-id>`, and `self`/`tbd` fail).
 *      Operator policy (Opus-first): an independent FRESH-SESSION reviewer of the SAME model family
 *      as the author (e.g. `claude-opus-5-5` reviewing `claude-opus-5-5`) is accepted; a
 *      different-family reviewer is optional. `Author-model:` trailers are still parsed and the
 *      PASS report flags same-family reviews for audit.
 *   3. Verifies `<bypass-case-id>` resolves to a rejecting FP corpus case
 *      (`tests/parity/corpus/*.json` with `expected.confirmed === false` and `side === "fp"`, read at HEAD)
 *      added or updated in the diff.
 *
 * AST-verified exemptions (no independent review needed):
 *   - Format-equivalent kernel files (`lib/kernel-format-equivalence.ts`: head === main's pinned oxfmt(base)
 *     AND strict paren-tolerant AST identity) are dropped from `kernelFilesTouched` BEFORE any trailer
 *     check — no trailer needed; the remaining behavioral files keep the full requirement below;
 *   - Type-only (emitted JS token-identical) and dead-export-deletion (0 TS-LS references, no dynamic access
 *     path) kernel files (`lib/kernel-emit-equivalence.ts`) are dropped the same way, after format-equivalence;
 *   - `Kernel-cosmetic: <reason>` — comment/format/copy-only edits (`lib/kernel-cosmetic-ast.ts`);
 *   - `Kernel-move: <ticket>` — pure within-kernel / into-kernel top-level declaration moves verified
 *     by `lib/kernel-move-ast.ts`. Any behavioral edit or D5=B demotion (declaration leaving the
 *     manifest) fails verification and falls back to the full Reviewed-by + bypass-case requirement.
 *
 * Optimistic post-merge review (`PACE-RULES: a`):
 *   - `Post-review: pending <review-id>` (concrete slug `^[a-z0-9][a-z0-9._-]{2,63}$`, no placeholders such
 *     as `tbd`/`none`/`xxx`) PASSES the merge-time check for a kernel diff that carries NO `Reviewed-by:`
 *     trailer at all (an attempted-but-invalid `Reviewed-by:` still fails closed). The pass is reported as
 *     `postReviewPending: [<review-id>]`; async Red-Blue hardening must later land a commit carrying BOTH
 *     `Closes-post-review: <review-id>` AND a concrete `Reviewed-by: <model-id> <bypass-case-id>` whose case
 *     is a rejecting FP corpus case (`"side": "fp"`, `"expected": { "confirmed": false }`) at HEAD.
 *   - `--fail-on-pending` / `--list-pending` scan history (default: the larger of the last 500 commits and
 *     everything since the latest reachable semver tag) for unclosed post-reviews.
 *     `--fail-on-pending` exits 1 while ANY is open; it hard-gates default-ON flips
 *     (`scripts/verify-flip-gates.sh`) and `release-kovo` cuts. A closing commit that is a strict ancestor of
 *     the pending commit never counts (no pre-dated / reused-ID closures). `--base <ref> --range-only` narrows the
 *     scan to `<ref>..HEAD` (obligations opened AND closed in the branch) for the kovo-dispatch own-branch gate.
 *   - Range mode (`--base`) also fails when the range deletes, renames away, or flips a corpus case cited by a
 *     closure accepted at base, unless the review still closes at HEAD (e.g. a new closure lands in the range).
 *
 * Non-corpus, non-kernel diffs pass cleanly in milliseconds.
 *
 * Usage:
 *   node scripts/check-kernel-review.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 *   node scripts/check-kernel-review.ts (--fail-on-pending | --list-pending) [--base <ref> --range-only] [--root <dir>] [--json]
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isParityCorpusFile,
  parseUnifiedDiff,
  resolveCommitBaseRef,
} from './check-contract-change.ts'
import {
  parseKernelCosmeticTrailer,
  verifyCosmeticKernelDiff,
} from './lib/kernel-cosmetic-ast.ts'
import { parseKernelReviewCli } from './lib/kernel-review-cli.ts'
import { partitionFormatEquivalentKernelFiles } from './lib/kernel-format-equivalence.ts'
import { gateGitProbe, gateGitRead, GateGitReadError, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'
import { partitionEmitEquivalentKernelFiles } from './lib/kernel-emit-equivalence.ts'
import {
  formatKernelMoveViolations,
  parseKernelMoveTrailer,
  verifyKernelMoveAst,
  verifyKernelMoveGit,
} from './lib/kernel-move-ast.ts'
import type { KernelMoveFilePair, KernelMoveResult } from './lib/kernel-move-ast.ts'
import {
  expeditedPostReviewId,
  gitTrailerLines,
  isRejectingFpCase,
  parseClosesPostReviewTrailers,
  parseExpeditedOverrideTrailer,
  parsePostReviewPendingTrailers,
  REVIEW_ID_RE,
  trailerValues,
} from './lib/kernel-post-review.ts'
import {
  authenticateExpeditedOverride,
  extractModelFamily,
  isConcreteReviewerModelId,
  readExpeditedSignatureAttestations,
} from './lib/override-attestation.ts'
import type { AuthenticatedExpeditedOverride, ExpeditedSignatureAttestation } from './lib/override-attestation.ts'
import { kernelDeltaLineCount, type MemoSpawnSync } from './lib/kernel-review-memo.mts'
import { deltaSessionChainProblems, readReviewerSessions, reviewChainGit } from './lib/kernel-reviewer-sessions.mts'

export { extractModelFamily, isConcreteReviewerModelId }
import {
  KernelManifestError,
  loadKernelManifestStrict,
  parseKernelManifestText,
  readKernelManifestAtGitRef,
} from './gen-kernel-manifest.ts'

/**
 * @deprecated Historical R3-05 snapshot of the original kernel set (verify/floor, verify/rpc, verify/script, verify-prove-handlers since deleted), kept ONLY as a frozen
 * export for legacy assertions. It is NEVER consulted for membership: `scripts/kernel-manifest.json`
 * is the single fail-closed source (W0-B).
 */
export const FALLBACK_CONFIRMATION_KERNEL_FILES: readonly string[] = Object.freeze([
  'src/server/composite-receipt.ts',
  'src/server/composite-terminal.ts',
  'src/server/verify/inline/exec-verify.ts',
  'src/server/host-fact-log.ts',
  'src/server/oracle-invariants.ts',
  'src/server/proof-receipt.ts',
  'src/server/verify/replay/replay-verifier.ts',
  'src/server/terminal-oracle-registry.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/v8-oracle-hydrate.ts',
  'src/server/verify-claims.ts',
])

export interface KernelManifestInfo {
  source: 'scripts/kernel-manifest.json'
  origin: 'root' | 'explicit' | 'tooling' | 'override'
  manifestPath: string
  files: ReadonlySet<string>
}

export interface KernelMoveInfo {
  ticket: string
  verifiedFiles: string[]
  movedDeclarations: KernelMoveResult['movedDeclarations']
}

export interface ReviewedByTrailer {
  reviewerModelId: string
  reviewerFamily: string
  bypassCaseId: string
  raw: string
}

export interface CosmeticOverrideInfo {
  reason: string
  verifiedFiles: string[]
}

export interface BypassCaseValidation {
  caseId: string
  ok: boolean
  corpusFile: string | null
  expectedConfirmed: boolean | null
  side: string | null
  reason: string | null
}

export interface KernelReviewEvalResult {
  ok: boolean
  required: boolean
  manifestSource: 'scripts/kernel-manifest.json'
  /** Set when the manifest could not be loaded (the result then always fails closed). */
  manifestError?: string | null
  sourceLabel: string
  kernelFilesTouched: string[]
  corpusFilesInDiff: string[]
  /** Set only for an override authenticated by a trusted operator signature (`lib/override-attestation.ts`). */
  expeditedOverride: AuthenticatedExpeditedOverride | null
  cosmeticOverride: CosmeticOverrideInfo | null
  /** Touched kernel files proven format-equivalent (pinned oxfmt + strict AST); exempt from review. */
  formatEquivalentFiles?: string[]
  /** Touched kernel files whose emitted JS is token-identical (type-space-only edit); exempt from review. */
  typeOnlyEquivalentFiles?: string[]
  /** Touched kernel files that only drop exports with 0 TS-LS references and no dynamic access path; exempt. */
  deadExportDeletions?: Array<{ file: string; exports: string[] }>
  /** Why each still-behavioral kernel file did not qualify for the emit-equivalence exemptions. */
  emitEquivalenceFailures?: Array<{ file: string; reason: string }>
  kernelMove?: KernelMoveInfo | null
  /** Kernel-move verification failures (present when the trailer was given but did not verify). */
  kernelMoveFailures?: string[]
  authorModels: Array<{ modelId: string; family: string }>
  reviewedByTrailers: ReviewedByTrailer[]
  acceptedReview: ReviewedByTrailer | null
  /** True when the accepted reviewer shares a model family with an `Author-model:` (allowed; audit flag). */
  sameFamilyReview?: boolean
  bypassCase: BypassCaseValidation | null
  /** Concrete `Post-review: pending <review-id>` IDs in the range (the merge-time pass when no `Reviewed-by:`). */
  postReviewPending?: string[]
  violations: string[]
  durationMs: number
}

export interface EvaluateKernelReviewOptions {
  diffText?: string
  changedFiles?: readonly string[]
  addedOrModifiedCorpusFiles?: readonly string[]
  commitMessages: string
  rootDir?: string
  baseRef?: string | null
  headRef?: string | null
  kernelFilePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
  sourceLabel?: string
  corpusFileContents?: ReadonlyMap<string, string>
  kernelFilesOverride?: ReadonlySet<string>
  /** Explicit manifest path (fail-closed if missing/corrupt). */
  manifestPath?: string | null
  /** In-memory base/head contents of EVERY touched file, for `Kernel-move:` verification without git. */
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
  /** Kernel manifest at base / head for `Kernel-move:` demotion checks (default: the loaded manifest). */
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
  /**
   * git-attested signatures of the commits carrying `Expedited-kernel-fix:` (`readExpeditedSignatureAttestations`).
   * Absent / empty = no signed override, so any expedited trailer fails closed instead of skipping review.
   */
  expeditedSignatures?: readonly ExpeditedSignatureAttestation[]
}

export interface CheckKernelReviewRepoOptions {
  manifestPath?: string | null
  /** Add trusted merge-train lane paths to the manifest for this review. */
  widen?: readonly string[]
  rootDir?: string
  baseRef?: string | null
  /** A proposed host `pass=delta` reviewer-session record (JSON) whose chain must verify at HEAD (fail closed). */
  deltaSession?: string
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function normalizePath(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Load the confirmation-kernel file set from `scripts/kernel-manifest.json`. FAILS CLOSED: throws
 * `KernelManifestError` when the manifest is missing, unreadable, malformed, or empty.
 */
export function loadConfirmationKernelManifest(
  rootDir: string = REPO_ROOT,
  opts: { manifestPath?: string | null } = {},
): KernelManifestInfo {
  const loaded = loadKernelManifestStrict(rootDir, { manifestPath: opts.manifestPath ?? null })
  return { source: 'scripts/kernel-manifest.json', origin: loaded.origin, manifestPath: loaded.manifestPath, files: loaded.files }
}

export function isKernelReviewProtectedFile(relPath: string, manifestFiles: ReadonlySet<string>): boolean {
  const norm = normalizePath(relPath)
  if (/(?:\.test|\.spec)\.[^./]+$/i.test(norm)) return false
  return manifestFiles.has(norm)
}

function manifestFailureResult(err: unknown, sourceLabel: string, startedAt: number): KernelReviewEvalResult {
  const message = err instanceof Error ? err.message : String(err)
  return {
    ok: false,
    required: true,
    manifestSource: 'scripts/kernel-manifest.json',
    manifestError: message,
    sourceLabel,
    kernelFilesTouched: [],
    corpusFilesInDiff: [],
    expeditedOverride: null,
    cosmeticOverride: null,
    authorModels: [],
    reviewedByTrailers: [],
    acceptedReview: null,
    bypassCase: null,
    violations: [`${message} (kernel membership is unknown, so the review lane fails closed)`],
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

export function parseReviewedByTrailers(commitMessages: string): {
  parsed: ReviewedByTrailer[]
  malformed: string[]
} {
  const parsed: ReviewedByTrailer[] = []
  const malformed: string[] = []
  for (const raw of trailerValues(commitMessages, 'Reviewed-by')) {
    if (!raw) continue
    const tokens = raw.split(/\s+/).filter(Boolean)
    if (tokens.length < 2) {
      malformed.push(raw)
      continue
    }
    const reviewerModelId = tokens[0]!.replace(/[,;:]+$/, '')
    const bypassCaseId = tokens[1]!.replace(/[,;:]+$/, '')
    if (reviewerModelId.length < 2 || bypassCaseId.length < 2) {
      malformed.push(raw)
      continue
    }
    parsed.push({
      reviewerModelId,
      reviewerFamily: extractModelFamily(reviewerModelId),
      bypassCaseId,
      raw,
    })
  }
  return { parsed, malformed }
}

export function parseAuthorModels(commitMessages: string): Array<{ modelId: string; family: string }> {
  const seen = new Set<string>()
  const out: Array<{ modelId: string; family: string }> = []
  const add = (rawId: string) => {
    const modelId = rawId.trim().replace(/[,;:]+$/, '')
    if (!modelId || seen.has(modelId.toLowerCase())) return
    seen.add(modelId.toLowerCase())
    out.push({ modelId, family: extractModelFamily(modelId) })
  }
  for (const raw of trailerValues(commitMessages, 'Author-model')) {
    const modelId = raw.split(/\s+/)[0]
    if (modelId) add(modelId)
  }
  return out
}

function validateBypassCaseId(opts: {
  caseId: string
  corpusFilesInDiff: readonly string[]
  rootDir?: string
  corpusFileContents?: ReadonlyMap<string, string>
}): BypassCaseValidation {
  for (const relPath of opts.corpusFilesInDiff) {
    const norm = normalizePath(relPath)
    let rawText: string | null = opts.corpusFileContents?.get(norm) ?? null
    if (rawText === null && opts.rootDir) {
      const abs = join(opts.rootDir, norm)
      if (existsSync(abs)) {
        try {
          rawText = readFileSync(abs, 'utf8')
        } catch {
          rawText = null
        }
      }
    }
    if (rawText === null) continue
    let parsed: { id?: unknown; side?: unknown; expected?: { confirmed?: unknown } }
    try {
      parsed = JSON.parse(rawText) as { id?: unknown; side?: unknown; expected?: { confirmed?: unknown } }
    } catch {
      continue
    }
    if (typeof parsed.id !== 'string' || parsed.id.trim() !== opts.caseId) continue

    const expectedConfirmed =
      typeof parsed.expected?.confirmed === 'boolean' ? parsed.expected.confirmed : null
    const side = typeof parsed.side === 'string' ? parsed.side.trim().toLowerCase() : null
    const ok = isRejectingFpCase(parsed)
    return {
      caseId: opts.caseId,
      ok,
      corpusFile: norm,
      expectedConfirmed,
      side,
      reason: ok
        ? null
        : `Bypass case "${opts.caseId}" (${norm}) must be a rejecting case ("side": "fp" with "expected.confirmed": false), `
          + `got side=${String(side)} expected.confirmed=${String(expectedConfirmed)}.`,
    }
  }

  return {
    caseId: opts.caseId,
    ok: false,
    corpusFile: null,
    expectedConfirmed: null,
    side: null,
    reason: `Bypass case "${opts.caseId}" was not found among newly added/updated rejecting FP corpus cases in tests/parity/corpus/*.json in this diff.`,
  }
}

export function evaluateKernelReview(opts: EvaluateKernelReviewOptions): KernelReviewEvalResult {
  const startedAt = performance.now()
  let manifest: KernelManifestInfo
  try {
    manifest = opts.kernelFilesOverride
      ? { source: 'scripts/kernel-manifest.json', origin: 'override', manifestPath: '(override)', files: opts.kernelFilesOverride }
      : loadConfirmationKernelManifest(opts.rootDir ?? REPO_ROOT, { manifestPath: opts.manifestPath ?? null })
  } catch (err) {
    if (err instanceof KernelManifestError) return manifestFailureResult(err, opts.sourceLabel ?? 'diff', startedAt)
    throw err
  }

  const parsedFiles = opts.diffText ? parseUnifiedDiff(opts.diffText) : []
  const changedFiles = opts.changedFiles
    ? [...new Set(opts.changedFiles.map(normalizePath).filter(Boolean))]
    : [...new Set(parsedFiles.map(f => normalizePath(f.file)).filter(Boolean))]

  const corpusFilesInDiff = opts.addedOrModifiedCorpusFiles
    ? [...new Set(opts.addedOrModifiedCorpusFiles.map(normalizePath).filter(isParityCorpusFile))]
    : [...new Set(parsedFiles.filter(f => !f.deleted).map(f => normalizePath(f.file)).filter(isParityCorpusFile))]

  // Format-equivalent kernel files never need review; only the behavioral remainder is gated below.
  const formatSplit = partitionFormatEquivalentKernelFiles({
    rootDir: opts.rootDir ?? REPO_ROOT,
    baseRef: opts.baseRef ?? null,
    headRef: opts.headRef ?? 'HEAD',
    kernelFiles: changedFiles.filter(f => isKernelReviewProtectedFile(f, manifest.files)),
  })
  // Then type-only (emit-equivalent) and dead-export-deletion files (`lib/kernel-emit-equivalence.ts`).
  const emitSplit = partitionEmitEquivalentKernelFiles({
    rootDir: opts.rootDir ?? REPO_ROOT,
    baseRef: opts.baseRef ?? null,
    headRef: opts.headRef ?? 'HEAD',
    kernelFiles: formatSplit.behavioral,
  })
  const kernelFilesTouched = emitSplit.behavioral
  const fmtEq = {
    ...(formatSplit.formatEquivalent.length ? { formatEquivalentFiles: formatSplit.formatEquivalent } : {}),
    ...(emitSplit.typeOnlyEquivalent.length ? { typeOnlyEquivalentFiles: emitSplit.typeOnlyEquivalent } : {}),
    ...(emitSplit.deadExportDeletion.length ? { deadExportDeletions: emitSplit.deadExportDeletion } : {}),
    ...(emitSplit.failures.length ? { emitEquivalenceFailures: emitSplit.failures } : {}),
  }
  const sourceLabel = opts.sourceLabel ?? 'diff'

  if (kernelFilesTouched.length === 0) {
    return {
      ok: true,
      required: false,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched: [],
      corpusFilesInDiff,
      expeditedOverride: null,
      cosmeticOverride: null,
      ...fmtEq,
      authorModels: [],
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  // One trailer grammar: the AST-exemption trailers are read from git trailer paragraphs only (never body prose).
  const trailerText = gitTrailerLines(opts.commitMessages).join('\n')
  const authorModels = parseAuthorModels(opts.commitMessages)
  const expedited = parseExpeditedOverrideTrailer(opts.commitMessages)
  // K-03: the override skips review only when a trusted operator signature authenticates it; otherwise it is a
  // violation (fail closed), never a silent fall-through.
  const expeditedAuth = expedited.valid ? authenticateExpeditedOverride(opts.expeditedSignatures ?? []) : null
  if (expeditedAuth?.ok) {
    return {
      ok: true,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: expeditedAuth.override,
      cosmeticOverride: null,
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const cosmetic = parseKernelCosmeticTrailer(trailerText)
  if (cosmetic.present) {
    const cosmeticViolations: string[] = []
    if (cosmetic.malformed) {
      cosmeticViolations.push(
        `Malformed "Kernel-cosmetic:" trailer ("${cosmetic.malformed}"); expected "Kernel-cosmetic: <reason (min 6 chars)>".`,
      )
    } else {
      const astRes = verifyCosmeticKernelDiff({
        rootDir: opts.rootDir ?? REPO_ROOT,
        baseRef: opts.baseRef ?? null,
        headRef: opts.headRef ?? 'HEAD',
        kernelFiles: kernelFilesTouched,
        filePairs: opts.kernelFilePairs,
      })
      if (astRes.ok) {
        return {
          ok: true,
          required: true,
          manifestSource: manifest.source,
          sourceLabel,
          kernelFilesTouched,
          corpusFilesInDiff,
          ...fmtEq,
          expeditedOverride: null,
          cosmeticOverride: {
            reason: cosmetic.reason!,
            verifiedFiles: astRes.checkedFiles,
          },
          authorModels,
          reviewedByTrailers: [],
          acceptedReview: null,
          bypassCase: null,
          violations: [],
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        }
      }
      for (const failed of astRes.failedFiles) {
        cosmeticViolations.push(
          `Kernel-cosmetic AST verification failed for ${failed.file}: ${failed.reason}`,
        )
      }
    }
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: cosmeticViolations,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  // Kernel-move: AST-verified pure move (D5=B). Failure falls through to the full review requirement.
  const move = parseKernelMoveTrailer(trailerText)
  let kernelMoveFailures: string[] = []
  if (move.present) {
    if (move.malformed) {
      kernelMoveFailures = [`Malformed "Kernel-move:" trailer ("${move.malformed}"); expected "Kernel-move: <ticket>" (e.g. Kernel-move: ARCH-W4-01).`]
    } else {
      const moveRes = runKernelMoveVerification(opts, changedFiles, manifest.files)
      if (moveRes.ok) {
        return {
          ok: true,
          required: true,
          manifestSource: manifest.source,
          sourceLabel,
          kernelFilesTouched,
          corpusFilesInDiff,
          ...fmtEq,
          expeditedOverride: null,
          cosmeticOverride: null,
          kernelMove: { ticket: move.ticket!, verifiedFiles: moveRes.checkedFiles, movedDeclarations: moveRes.movedDeclarations },
          authorModels,
          reviewedByTrailers: [],
          acceptedReview: null,
          bypassCase: null,
          violations: [],
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        }
      }
      kernelMoveFailures = formatKernelMoveViolations(moveRes).map(v => `Kernel-move AST verification failed: ${v}`)
      if (kernelMoveFailures.length === 0) kernelMoveFailures = ['Kernel-move AST verification failed (fail-closed).']
    }
  }

  const violations: string[] = []
  if (expeditedAuth && !expeditedAuth.ok) {
    violations.push(`Unauthenticated "Expedited-kernel-fix: ${expedited.valid?.raw}" override: ${expeditedAuth.reason}.`)
  }
  if (expedited.malformed) {
    violations.push(
      `Malformed "Expedited-kernel-fix:" trailer ("${expedited.malformed}"); expected "Expedited-kernel-fix: <operator-id> <reason (min 6 chars)>".`,
    )
  }

  const { parsed: reviewedByTrailers, malformed: malformedReviewedBy } = parseReviewedByTrailers(
    opts.commitMessages,
  )

  const postReview = parsePostReviewPendingTrailers(opts.commitMessages)
  if (postReview.malformed.length > 0) {
    violations.push(
      `Malformed "Post-review:" trailer (${postReview.malformed.join('; ')}); expected "Post-review: pending <review-id>" with a concrete review ID matching ${REVIEW_ID_RE.source} (placeholders such as tbd/todo/none/xxx fail closed).`,
    )
  }
  const postReviewPending = postReview.pending.length > 0 ? { postReviewPending: postReview.pending } : {}

  // Optimistic post-merge review: a concrete `Post-review: pending <id>` stands in for a synchronous review
  // ONLY when no `Reviewed-by:` was attempted (an invalid attempted review still fails closed below).
  if (
    reviewedByTrailers.length === 0 &&
    malformedReviewedBy.length === 0 &&
    postReview.pending.length > 0 &&
    violations.length === 0
  ) {
    return {
      ok: true,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      cosmeticOverride: null,
      ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      postReviewPending: postReview.pending,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  if (reviewedByTrailers.length === 0) {
    if (malformedReviewedBy.length > 0) {
      violations.push(
        `Malformed "Reviewed-by:" trailer (${malformedReviewedBy.join('; ')}); confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires "Reviewed-by: <reviewer-model-id> <bypass-case-id>".`,
      )
    } else {
      violations.push(
        `Confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires an independent "Reviewed-by: <reviewer-model-id> <bypass-case-id>" trailer (or AST-verified "Kernel-cosmetic: <reason>" / operator-signed "Expedited-kernel-fix: <operator-id> <reason>").`,
      )
    }
    violations.push(...kernelMoveFailures)
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      cosmeticOverride: null,
      ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      ...postReviewPending,
      violations,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const authorFamilies = new Set(authorModels.map(a => a.family).filter(f => f !== 'invalid'))
  let sameFamilyReview = false
  let acceptedReview: ReviewedByTrailer | null = null
  let lastBypassValidation: BypassCaseValidation | null = null
  const candidateErrors: string[] = []

  for (const review of reviewedByTrailers) {
    if (review.reviewerFamily === 'invalid' || !isConcreteReviewerModelId(review.reviewerModelId)) {
      candidateErrors.push(
        `Reviewed-by reviewer model "${review.reviewerModelId}" is invalid, a placeholder, or not a concrete versioned model ID; specify the concrete reviewer model ID (e.g. claude-opus-5-5, gemini-4-neon-high).`,
      )
      continue
    }
    const bypass = validateBypassCaseId({
      caseId: review.bypassCaseId,
      corpusFilesInDiff,
      rootDir: opts.rootDir,
      corpusFileContents: opts.corpusFileContents,
    })
    lastBypassValidation = bypass
    if (!bypass.ok) {
      candidateErrors.push(bypass.reason ?? `Bypass case "${review.bypassCaseId}" validation failed.`)
      continue
    }
    acceptedReview = review
    sameFamilyReview = authorFamilies.has(review.reviewerFamily)
    break
  }

  if (!acceptedReview) {
    violations.push(...candidateErrors, ...kernelMoveFailures)
  }

  return {
    ok: violations.length === 0 && acceptedReview !== null,
    required: true,
    manifestSource: manifest.source,
    sourceLabel,
    kernelFilesTouched,
    corpusFilesInDiff,
    ...fmtEq,
    expeditedOverride: null,
    cosmeticOverride: null,
    ...(move.present ? { kernelMove: null, kernelMoveFailures } : {}),
    authorModels,
    reviewedByTrailers,
    acceptedReview,
    sameFamilyReview,
    bypassCase: lastBypassValidation,
    ...postReviewPending,
    violations,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

function runKernelMoveVerification(
  opts: EvaluateKernelReviewOptions,
  changedFiles: readonly string[],
  manifestFiles: ReadonlySet<string>,
): KernelMoveResult {
  if (opts.moveFilePairs) {
    return verifyKernelMoveAst({
      files: opts.moveFilePairs,
      baseKernelFiles: opts.baseKernelFiles ?? manifestFiles,
      headKernelFiles: opts.headKernelFiles ?? manifestFiles,
    })
  }
  if (!opts.baseRef) {
    return {
      ok: false,
      checkedFiles: [],
      ignoredFiles: [],
      baseDeclarationCount: 0,
      headDeclarationCount: 0,
      movedDeclarations: [],
      demotions: [],
      removedExports: [],
      violations: [{ kind: 'unresolved_file', file: null, names: [], detail: 'no base ref or in-memory file pairs to verify the move against (fail-closed)' }],
    }
  }
  return verifyKernelMoveGit({
    rootDir: opts.rootDir ?? REPO_ROOT,
    baseRef: opts.baseRef,
    headRef: opts.headRef ?? 'HEAD',
    changedFiles,
    baseKernelFiles: opts.baseKernelFiles,
    headKernelFiles: opts.headKernelFiles,
  })
}

export function checkKernelReviewRepo(opts: CheckKernelReviewRepoOptions = {}): KernelReviewEvalResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const requestedBase = opts.baseRef ?? 'HEAD~1'
  const baseRef = resolveCommitBaseRef(rootDir, requestedBase, true)
  let manifest: KernelManifestInfo
  let protectedFiles: ReadonlySet<string>
  let baseManifestFiles: ReadonlySet<string> | null = null
  let headManifestFiles: ReadonlySet<string> | null = null
  try {
    manifest = loadConfirmationKernelManifest(rootDir, { manifestPath: opts.manifestPath ?? null })
    if (opts.widen?.length) {
      const extra = parseKernelManifestText(JSON.stringify({ version: 1, files: opts.widen }), '--widen')
      manifest = { ...manifest, files: new Set([...manifest.files, ...extra]) }
    }
    // Union with the base ref's committed manifest: a branch cannot drop a file from the manifest
    // and edit it in the same range without review.
    baseManifestFiles = baseRef ? readKernelManifestAtGitRef(rootDir, baseRef) : null
    protectedFiles = baseManifestFiles ? new Set([...manifest.files, ...baseManifestFiles]) : manifest.files
    headManifestFiles = readKernelManifestAtGitRef(rootDir, 'HEAD')
  } catch (err) {
    if (err instanceof KernelManifestError) return manifestFailureResult(err, `committed (${requestedBase})`, startedAt)
    throw err
  }

  if (!baseRef) {
    const delta = opts.deltaSession === undefined ? [] : ['--delta-session needs a base commit behind HEAD.']
    return {
      ok: delta.length === 0,
      required: false,
      manifestSource: manifest.source,
      sourceLabel: `committed (0 commits ahead of ${requestedBase})`,
      kernelFilesTouched: [],
      corpusFilesInDiff: [],
      expeditedOverride: null,
      cosmeticOverride: null,
      authorModels: [],
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: delta,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const range = `${baseRef}..HEAD`
  // --no-renames: a rename must surface BOTH the old (possibly kernel) path and the new path.
  // Verdict-bearing reads (name-status, log, corpus blobs) throw GateGitReadError; main() exits fail-closed.
  const nameStatus = gateGitRead(rootDir, ['diff', '--no-renames', '--name-status', range])
  const changedFiles: string[] = []
  const addedOrModifiedCorpusFiles: string[] = []
  let corpusFileRemovedOrModified = false

  for (const line of nameStatus.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const parts = trimmed.split('\t')
    const status = parts[0] ?? ''
    const file = normalizePath(parts[parts.length - 1] ?? '')
    if (!file) continue
    changedFiles.push(file)
    if (!status.startsWith('D') && isParityCorpusFile(file)) {
      addedOrModifiedCorpusFiles.push(file)
    }
    if (!status.startsWith('A') && isParityCorpusFile(file)) corpusFileRemovedOrModified = true
  }

  const commitMessages = gateGitRead(rootDir, ['log', '--format=%B', range])

  // Committed bytes only: the reviewed range ends at HEAD, so an uncommitted working-tree edit never satisfies it.
  const corpusFileContents = new Map<string, string>()
  for (const corpusFile of addedOrModifiedCorpusFiles) {
    corpusFileContents.set(corpusFile, gateGitRead(rootDir, ['show', `HEAD:${corpusFile}`]))
  }

  const evalRes = evaluateKernelReview({
    changedFiles,
    addedOrModifiedCorpusFiles,
    commitMessages,
    rootDir,
    baseRef,
    headRef: 'HEAD',
    sourceLabel: `committed (${range})`,
    corpusFileContents,
    kernelFilesOverride: protectedFiles,
    baseKernelFiles: baseManifestFiles ?? undefined,
    headKernelFiles: headManifestFiles ?? manifest.files,
    expeditedSignatures: readExpeditedSignatureAttestations(rootDir, range),
  })
  // Only a range that deletes / renames / edits an existing corpus file can invalidate an accepted closure.
  const reopened = corpusFileRemovedOrModified ? findReopenedPostReviewClosures(rootDir, baseRef) : []
  const chain =
    opts.deltaSession === undefined
      ? []
      : deltaChainViolations(rootDir, baseRef, opts.deltaSession, protectedFiles, evalRes.kernelFilesTouched)
  return {
    ...evalRes,
    ok: evalRes.ok && reopened.length === 0 && chain.length === 0,
    violations: [...evalRes.violations, ...reopened.map(formatReopenedClosureViolation), ...chain],
    manifestSource: manifest.source,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

/** `--delta-session`: the host-custody delta re-review chain of a proposed record (kernel-reviewer-sessions.mts). */
function deltaChainViolations(
  rootDir: string,
  baseRef: string,
  proposed: string,
  kernel: ReadonlySet<string>,
  required: readonly string[],
): string[] {
  const spawn: MemoSpawnSync = (cmd, args, o) => spawnSync(cmd, args, o)
  return deltaSessionChainProblems({
    git: reviewChainGit(rootDir),
    isKernel: p => isKernelReviewProtectedFile(p, kernel),
    kernelLines: (from, to) => kernelDeltaLineCount({ repoRoot: rootDir, spawnSync: spawn, kernel }, from, to),
    ledger: readReviewerSessions(process.env),
    proposed,
    base: baseRef,
    head: gateGitRead(rootDir, ['rev-parse', 'HEAD']).trim(),
    required,
  }).map(p => `Delta re-review chain: ${p}.`)
}

// ------------------------------------------------------------------------------------------------
// Post-merge review backlog (`--fail-on-pending` / `--list-pending`)
// ------------------------------------------------------------------------------------------------

/** Default history window: the larger of this many commits and everything since the latest semver tag. */
export const DEFAULT_POST_REVIEW_SCAN_COMMITS = 500

export interface PostReviewEntry {
  reviewId: string
  commit: string
  committedAt: string
  ageHours: number
  closed: boolean
  closedBy: string | null
  /** Why candidate closing commits for this ID were rejected (empty when closed or never attempted). */
  closeFailures: string[]
}

export interface PostReviewScanResult {
  ok: boolean
  window: string
  scannedCommits: number
  open: PostReviewEntry[]
  closed: PostReviewEntry[]
  /** Malformed `Post-review:` / `Closes-post-review:` / `Expedited-kernel-fix:` trailers (informational). */
  malformed: Array<{ commit: string; trailer: string }>
  violations: string[]
  durationMs: number
}

export interface ScanPostReviewsOptions {
  rootDir?: string
  /** Scan `<since>..HEAD` instead of the default window. */
  since?: string | null
  nowMs?: number
}

interface ScannedCommit {
  sha: string
  committedAtSec: number
  message: string
}

function resolvePostReviewWindow(rootDir: string, opts: ScanPostReviewsOptions): { args: string[]; label: string } | { error: string } {
  if (opts.since) {
    const verify = gateGitProbe(rootDir, ['rev-parse', '--verify', '--quiet', `${opts.since}^{commit}`])
    if (!verify.ok) return { error: `--since ref "${opts.since}" does not resolve to a commit; post-review scan fails closed` }
    return { args: [`${opts.since}..HEAD`], label: `${opts.since}..HEAD` }
  }
  const maxCommits = DEFAULT_POST_REVIEW_SCAN_COMMITS
  const tag = gateGitProbe(rootDir, ['describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*', 'HEAD'])
  const tagName = tag.ok ? tag.stdout.trim() : ''
  let covers = ''
  if (tagName) {
    const count = gateGitProbe(rootDir, ['rev-list', '--count', `${tagName}..HEAD`])
    const sinceTag = count.ok ? Number(count.stdout.trim()) : Number.NaN
    if (Number.isFinite(sinceTag) && sinceTag > maxCommits) {
      return { args: [`${tagName}..HEAD`], label: `${tagName}..HEAD (${sinceTag} commits since latest semver tag)` }
    }
    if (Number.isFinite(sinceTag)) covers = ` (covers ${tagName}..HEAD)`
  }
  return { args: ['-n', String(maxCommits), 'HEAD'], label: `last ${maxCommits} commits of HEAD${covers}` }
}

interface CorpusCaseAtHead {
  file: string
  /** `isRejectingFpCase` verdict for the committed JSON. */
  rejectingFp: boolean
}

/**
 * Reads every tracked `tests/parity/corpus/*.json` at `ref` (git objects, not the working tree). `strict: false`
 * (backlog scan): an unreadable corpus yields no closures, so open reviews stay open. `strict: true` (range guard,
 * where an empty base corpus would hide every accepted closure): git read failures throw `GateGitReadError`.
 */
function readCorpusAt(rootDir: string, ref: string, strict: boolean): Map<string, CorpusCaseAtHead> {
  const out = new Map<string, CorpusCaseAtHead>()
  const lsArgs = ['ls-tree', '-r', '--name-only', ref, '--', 'tests/parity/corpus']
  const ls = strict ? { ok: true, stdout: gateGitRead(rootDir, lsArgs) } : gateGitProbe(rootDir, lsArgs)
  if (!ls.ok) return out
  const files = ls.stdout.split('\n').map(f => f.trim()).filter(isParityCorpusFile)
  if (files.length === 0) return out
  let batch: Buffer
  try {
    batch = execFileSync('git', ['cat-file', '--batch'], {
      cwd: rootDir,
      input: files.map(f => `${ref}:${f}`).join('\n') + '\n',
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
    })
  } catch (err) {
    if (strict) throw new GateGitReadError(['cat-file', '--batch'], err instanceof Error ? err.message : String(err))
    return out
  }
  let offset = 0
  for (const file of files) {
    const headerEnd = batch.indexOf(0x0a, offset)
    if (headerEnd < 0) break
    const header = batch.subarray(offset, headerEnd).toString('utf8').split(' ')
    offset = headerEnd + 1
    if (header[1] !== 'blob') continue
    const size = Number(header[2])
    const text = batch.subarray(offset, offset + size).toString('utf8')
    offset += size + 1
    try {
      const parsed = JSON.parse(text) as { id?: unknown }
      if (typeof parsed.id !== 'string') continue
      out.set(parsed.id.trim(), { file, rejectingFp: isRejectingFpCase(parsed) })
    } catch {
      // Unparseable corpus JSON never satisfies a closure.
    }
  }
  return out
}

/** Why a closing commit's `Reviewed-by:` trailers fail to close a post-review (empty array = valid closure). */
function closureReviewFailures(
  message: string,
  corpus: ReadonlyMap<string, CorpusCaseAtHead>,
): string[] {
  const { parsed, malformed } = parseReviewedByTrailers(message)
  if (parsed.length === 0) {
    return [malformed.length > 0
      ? `malformed Reviewed-by (${malformed.join('; ')})`
      : 'no "Reviewed-by: <model-id> <bypass-case-id>" trailer in the closing commit']
  }
  const failures: string[] = []
  for (const review of parsed) {
    if (!isConcreteReviewerModelId(review.reviewerModelId)) {
      failures.push(`reviewer "${review.reviewerModelId}" is not a concrete versioned model ID`)
      continue
    }
    const entry = corpus.get(review.bypassCaseId)
    if (!entry) {
      failures.push(`bypass case "${review.bypassCaseId}" not found in tests/parity/corpus/*.json at HEAD`)
      continue
    }
    if (!entry.rejectingFp) {
      failures.push(`bypass case "${review.bypassCaseId}" (${entry.file}) must be "side": "fp" with "expected": { "confirmed": false }`)
      continue
    }
    return []
  }
  return failures
}

/** `true` when `maybeAncestor` strictly precedes `commit`; a git error (e.g. shallow history) also counts as `true` (fail-closed). */
function isStrictAncestorOrUnknown(rootDir: string, maybeAncestor: string, commit: string): boolean {
  if (maybeAncestor === commit) return false
  const res = spawnSync('git', ['merge-base', '--is-ancestor', maybeAncestor, commit], { cwd: rootDir, stdio: 'ignore' })
  return res.status !== 1
}

/**
 * Scans commit history for `Post-review: pending <review-id>` trailers (plus the implicit `expedited-<sha12>`
 * obligation of every `Expedited-kernel-fix:` trailer commit) and reports which remain open. An ID closes ONLY via
 * a commit (not a strict ancestor of the pending commit) carrying BOTH
 * `Closes-post-review: <review-id>` AND a concrete `Reviewed-by:` citing a rejecting FP corpus case at HEAD.
 */
export function scanPostReviews(opts: ScanPostReviewsOptions = {}): PostReviewScanResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const nowMs = opts.nowMs ?? Date.now()
  const done = (partial: Omit<PostReviewScanResult, 'durationMs'>): PostReviewScanResult => ({
    ...partial,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  })
  const empty = { open: [], closed: [], malformed: [], scannedCommits: 0 }

  if (!gateGitProbe(rootDir, ['rev-parse', '--verify', '--quiet', 'HEAD']).ok) {
    if (!gateGitProbe(rootDir, ['rev-parse', '--git-dir']).ok) {
      return done({ ok: false, window: '(none)', ...empty, violations: [`${rootDir} is not a git repository; post-review scan fails closed`] })
    }
    return done({ ok: true, window: '(no commits)', ...empty, violations: [] })
  }
  const window = resolvePostReviewWindow(rootDir, opts)
  if ('error' in window) return done({ ok: false, window: '(unresolved)', ...empty, violations: [window.error] })

  let ledger: PostReviewLedger
  try {
    ledger = readPostReviewLedger(rootDir, window.args)
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return done({ ok: false, window: window.label, ...empty, violations: [`${err.message}; post-review scan fails closed`] })
  }
  const { pendings, closers, malformed } = ledger
  const corpus = pendings.some(p => closers.has(p.reviewId)) ? readCorpusAt(rootDir, 'HEAD', false) : new Map()
  const open: PostReviewEntry[] = []
  const closed: PostReviewEntry[] = []
  for (const { reviewId, commit } of pendings) {
    const { closedBy, closeFailures } = resolvePostReviewClosure(rootDir, commit.sha, closers.get(reviewId) ?? [], corpus)
    const entry: PostReviewEntry = {
      reviewId,
      commit: commit.sha,
      committedAt: new Date(commit.committedAtSec * 1000).toISOString(),
      ageHours: Math.max(0, Math.round(((nowMs / 1000 - commit.committedAtSec) / 3600) * 10) / 10),
      closed: closedBy !== null,
      closedBy: closedBy?.sha ?? null,
      closeFailures: closedBy ? [] : closeFailures,
    }
    ;(closedBy ? closed : open).push(entry)
  }

  const scannedCommits = ledger.commits.length
  return done({ ok: open.length === 0, window: window.label, scannedCommits, open, closed, malformed, violations: [] })
}

interface PostReviewLedger {
  commits: ScannedCommit[]
  pendings: Array<{ reviewId: string; commit: ScannedCommit }>
  closers: Map<string, ScannedCommit[]>
  malformed: PostReviewScanResult['malformed']
}

/** Pending obligations and candidate closers of the commits `git log <logArgs>` lists (throws `GateGitReadError`). */
function readPostReviewLedger(rootDir: string, logArgs: readonly string[]): PostReviewLedger {
  const logText = gateGitRead(rootDir, ['log', '-z', '--format=%H%x1f%ct%x1f%B', ...logArgs])
  const commits: ScannedCommit[] = []
  for (const record of logText.split('\0')) {
    const [sha, ct, message] = record.replace(/^\n+/, '').split('\x1f')
    if (!sha || !/^[0-9a-f]{7,64}$/.test(sha.trim())) continue
    commits.push({ sha: sha.trim(), committedAtSec: Number(ct), message: message ?? '' })
  }
  const malformed: PostReviewScanResult['malformed'] = []
  const pendings: PostReviewLedger['pendings'] = []
  const closers = new Map<string, ScannedCommit[]>()
  for (const commit of commits) {
    const pending = parsePostReviewPendingTrailers(commit.message)
    for (const reviewId of pending.pending) pendings.push({ reviewId, commit })
    // An expedited override skipped synchronous review: it owes the same independent closure (24h SLA).
    const expedited = parseExpeditedOverrideTrailer(commit.message)
    if (expedited.valid) pendings.push({ reviewId: expeditedPostReviewId(commit.sha), commit })
    if (expedited.malformed) malformed.push({ commit: commit.sha, trailer: `Expedited-kernel-fix: ${expedited.malformed}` })
    const closes = parseClosesPostReviewTrailers(commit.message)
    for (const reviewId of closes.ids) closers.set(reviewId, [...(closers.get(reviewId) ?? []), commit])
    for (const trailer of pending.malformed) malformed.push({ commit: commit.sha, trailer: `Post-review: ${trailer}` })
    for (const trailer of closes.malformed) malformed.push({ commit: commit.sha, trailer: `Closes-post-review: ${trailer}` })
  }
  return { commits, pendings, closers, malformed }
}

/** First candidate that validly closes the post-review registered by `pendingSha` against `corpus`, plus every rejection. */
function resolvePostReviewClosure(
  rootDir: string,
  pendingSha: string,
  candidates: readonly ScannedCommit[],
  corpus: ReadonlyMap<string, CorpusCaseAtHead>,
): { closedBy: ScannedCommit | null; closeFailures: string[] } {
  const closeFailures: string[] = []
  for (const closer of candidates) {
    if (isStrictAncestorOrUnknown(rootDir, closer.sha, pendingSha)) {
      closeFailures.push(
        `${closer.sha.slice(0, 12)}: closing commit predates (is an ancestor of) the pending commit, or ancestry is unknown`,
      )
      continue
    }
    const failures = closureReviewFailures(closer.message, corpus)
    if (failures.length === 0) return { closedBy: closer, closeFailures }
    closeFailures.push(...failures.map(f => `${closer.sha.slice(0, 12)}: ${f}`))
  }
  return { closedBy: null, closeFailures }
}

const POST_REVIEW_TRAILER_GREP = '^(Post-review|Closes-post-review|Expedited-kernel-fix):'

/** A post-review closure accepted at the range base that no longer closes the review at HEAD. */
export interface ReopenedPostReviewClosure {
  reviewId: string
  pendingCommit: string
  closingCommit: string
  /** `Reviewed-by:` bypass cases that are rejecting FP corpus cases at base but deleted / renamed / flipped at HEAD. */
  removedCaseIds: string[]
}

/**
 * Range guard (merge-gate `--base` mode): every post-review closure accepted at `baseRef` (same closure rules as
 * `--fail-on-pending`, over ALL of base's history: an accepted closure stays citable after it leaves the backlog
 * window) must still close its review at HEAD, through the base closers or a new closure landed in
 * `baseRef..HEAD`. A range that deletes or renames away a cited `Reviewed-by:` bypass case otherwise re-opens the
 * review only at a later backlog scan. Git read failures throw `GateGitReadError` (fail closed).
 */
export function findReopenedPostReviewClosures(rootDir: string, baseRef: string): ReopenedPostReviewClosure[] {
  // `--grep` only pre-selects candidate commits; `readPostReviewLedger` still reads trailers via `gitTrailerLines`.
  const base = readPostReviewLedger(rootDir, ['-i', '-E', `--grep=${POST_REVIEW_TRAILER_GREP}`, baseRef])
  if (!base.pendings.some(p => base.closers.has(p.reviewId))) return []
  const baseCorpus = readCorpusAt(rootDir, baseRef, true)
  const headCorpus = readCorpusAt(rootDir, 'HEAD', true)
  const range = readPostReviewLedger(rootDir, [`${baseRef}..HEAD`])
  const reopened: ReopenedPostReviewClosure[] = []
  for (const { reviewId, commit } of base.pendings) {
    const baseClosers = base.closers.get(reviewId) ?? []
    const { closedBy } = resolvePostReviewClosure(rootDir, commit.sha, baseClosers, baseCorpus)
    if (!closedBy) continue
    const headCandidates = [...(range.closers.get(reviewId) ?? []), ...baseClosers]
    if (resolvePostReviewClosure(rootDir, commit.sha, headCandidates, headCorpus).closedBy) continue
    const removedCaseIds = parseReviewedByTrailers(closedBy.message).parsed
      .map(r => r.bypassCaseId)
      .filter(id => baseCorpus.get(id)?.rejectingFp === true && headCorpus.get(id)?.rejectingFp !== true)
    reopened.push({ reviewId, pendingCommit: commit.sha, closingCommit: closedBy.sha, removedCaseIds })
  }
  return reopened
}

/** One merge-gate violation per re-opened closure, naming the case id(s), the review id, and the closing commit. */
export function formatReopenedClosureViolation(r: ReopenedPostReviewClosure): string {
  const cases = r.removedCaseIds.length > 0 ? r.removedCaseIds.map(id => `"${id}"`).join(', ') : '(cited case no longer valid)'
  return `Corpus case ${cases} is cited by the accepted "Reviewed-by:" closure of kernel post-review "${r.reviewId}" `
    + `(closing commit ${r.closingCommit.slice(0, 12)}, pending commit ${r.pendingCommit.slice(0, 12)}) and is deleted, renamed away, `
    + `or no longer a rejecting FP case at HEAD. Restore the case, or land a new "Closes-post-review: ${r.reviewId}" `
    + `+ "Reviewed-by: <model-id> <bypass-case-id>" closure citing a rejecting FP case in this range.`
}

export function formatPostReviewReport(result: PostReviewScanResult): string {
  const head = `check-kernel-review --pending [${result.window}; ${result.scannedCommits} commit(s)]`
  if (result.violations.length > 0) return [`${head}: FAIL`, ...result.violations.map(v => `  - ${v}`)].join('\n')
  const lines = [result.open.length === 0
    ? `${head}: PASS (0 open kernel post-reviews; ${result.closed.length} closed)`
    : `${head}: FAIL (${result.open.length} open kernel post-review(s) block default-ON flips and release cuts):`]
  for (const e of result.open) {
    lines.push(`  - OPEN ${e.reviewId} (commit ${e.commit.slice(0, 12)}, age ${e.ageHours}h${e.ageHours > 24 ? ', OVERDUE >24h' : ''})`)
    for (const f of e.closeFailures) lines.push(`      rejected closure ${f}`)
  }
  for (const e of result.closed) lines.push(`  - closed ${e.reviewId} (commit ${e.commit.slice(0, 12)} -> ${e.closedBy!.slice(0, 12)})`)
  for (const m of result.malformed) lines.push(`  - warning: malformed trailer in ${m.commit.slice(0, 12)}: ${m.trailer}`)
  if (result.open.length > 0) {
    lines.push('  Close each with a commit carrying "Closes-post-review: <review-id>" + "Reviewed-by: <model-id> <bypass-case-id>" (rejecting FP corpus case).')
  }
  return lines.join('\n')
}

export function formatKernelReviewReport(result: KernelReviewEvalResult): string {
  if (!result.ok && !result.required) {
    const head = `check-kernel-review [${result.sourceLabel}]: FAIL (0 confirmation-kernel files touched):`
    return [head, ...result.violations.map(v => `  - ${v}`)].join('\n')
  }
  const fmtEqFiles = result.formatEquivalentFiles ?? []
  const exempt = ([
    ['format-equivalent', fmtEqFiles, 'head === pinned oxfmt(base) + strict AST'],
    ['type-only emit-equivalent', result.typeOnlyEquivalentFiles ?? [], 'emitted JS token-identical'],
    ['dead-export deletion', (result.deadExportDeletions ?? []).map(d => `${d.file} (${d.exports.join(', ')})`), '0 TS-LS references, no dynamic access'],
  ] as const).filter(([, files]) => files.length > 0)
  if (!result.required && exempt.length > 0) {
    const proofs = exempt.map(([label, files, proof]) => `${files.length} kernel file(s) ${label}: ${proof}`).join('; ')
    return `check-kernel-review [${result.sourceLabel}]: PASS (${proofs}; no review required: ${exempt.flatMap(e => e[1]).join(', ')})`
  }
  if (!result.required) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (0 confirmation-kernel files touched; manifest=${result.manifestSource}; ${result.durationMs}ms)`
  }
  if (result.ok && result.expeditedOverride) {
    return `check-kernel-review [${result.sourceLabel}]: PASS — EXPEDITED OVERRIDE (${result.kernelFilesTouched.length} kernel file(s); `
      + `operator=${result.expeditedOverride.operatorId} `
      + `(signed ${result.expeditedOverride.commit.slice(0, 12)} by "${result.expeditedOverride.signer}"); `
      + `post-merge independent review required within 24h: the commit registers `
      + `post-review "expedited-<commit-sha12>", open in --fail-on-pending until "Closes-post-review: expedited-<commit-sha12>" `
      + `+ concrete "Reviewed-by: <model-id> <bypass-case-id>" (rejecting FP corpus case) lands)`
  }
  if (result.ok && result.kernelMove) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (pure kernel move verified by AST; Kernel-move: ${result.kernelMove.ticket}; ${result.kernelMove.movedDeclarations.length} moved declaration(s) across ${result.kernelMove.verifiedFiles.length} file(s); 0 demotions)`
  }
  if (result.ok && result.cosmeticOverride) {
    return `check-kernel-review [${result.sourceLabel}]: PASS (cosmetic/non-behavioral kernel diff verified by AST; ${result.kernelFilesTouched.length} file(s))`
  }
  if (result.ok && result.postReviewPending?.length && !result.acceptedReview) {
    return `check-kernel-review [${result.sourceLabel}]: PASS — OPTIMISTIC POST-MERGE REVIEW (${result.kernelFilesTouched.length} kernel file(s); postReviewPending: [${result.postReviewPending.join(', ')}]). REQUIRED next: async Red-Blue hardening (scripts/kernel-redblue-loop.mjs) landing "Closes-post-review: <review-id>" + concrete "Reviewed-by: <model-id> <bypass-case-id>" + a rejecting FP corpus pin within 24h; "check-kernel-review.ts --fail-on-pending" blocks every default-ON flip and release cut until then.`
  }
  if (result.ok && result.acceptedReview) {
    const bypassNote = `${result.acceptedReview.bypassCaseId} (${result.bypassCase?.corpusFile ?? 'corpus'})`
    const pendingNote = result.postReviewPending?.length ? `; postReviewPending: [${result.postReviewPending.join(', ')}] still needs Closes-post-review` : ''
    return `check-kernel-review [${result.sourceLabel}]: PASS (${result.kernelFilesTouched.length} kernel file(s) reviewed by ${result.acceptedReview.reviewerModelId} [${result.acceptedReview.reviewerFamily}${result.sameFamilyReview ? ', same-family fresh session' : ''}], rejecting bypass case=${bypassNote}${pendingNote}; ${result.durationMs}ms)`
  }
  const lines = [
    `check-kernel-review [${result.sourceLabel}]: FAIL (${result.kernelFilesTouched.length} confirmation-kernel file(s) touched: ${result.kernelFilesTouched.join(', ')}):`,
    ...exempt.map(([label, files]) => `  (exempt, ${label}: ${files.join(', ')})`),
    ...(result.emitEquivalenceFailures ?? []).map(f => `  (not emit-exempt, ${f.file}: ${f.reason})`),
  ]
  for (const v of result.violations) {
    lines.push(`  - ${v}`)
  }
  return lines.join('\n')
}

export function main(argv: string[] = process.argv.slice(2)): number {
  const args = parseKernelReviewCli(argv, REPO_ROOT, DEFAULT_POST_REVIEW_SCAN_COMMITS)
  if (args.kind === 'exit') return args.code
  const { rootDir, json } = args
  if (args.kind === 'pending') {
    const { pendingMode, since } = args
    // --range-only: only `<base>..HEAD` obligations (closed in-range) count; without it the scan stays GLOBAL.
    const scan = scanPostReviews({ rootDir, since })
    const report = json ? `${JSON.stringify(scan, null, 2)}\n` : `${formatPostReviewReport(scan)}\n`
    const exitCode = scan.violations.length > 0 ? 1 : pendingMode === 'fail' && !scan.ok ? 1 : 0
    if (exitCode === 0 || json) process.stdout.write(report)
    else process.stderr.write(report)
    return exitCode
  }

  return runGateFailingClosedOnGitRead('check-kernel-review', json, () => {
    const { baseRef, deltaSession, widen } = args
    const result = checkKernelReviewRepo({ rootDir, baseRef, deltaSession, widen })
    if (json) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    } else {
      const report = `${formatKernelReviewReport(result)}\n`
      if (result.ok) process.stdout.write(report)
      else process.stderr.write(report)
    }
    return result.ok ? 0 : 1
  })
}

function resolveMainPath(argv1: string): string {
  try {
    return realpathSync(resolve(argv1))
  } catch {
    return resolve(argv1)
  }
}

// realpath: a symlinked invocation path must still run the gate (never a silent exit 0 with no verdict).
const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolveMainPath(process.argv[1])).href : false
if (isMain) {
  process.exitCode = main()
}
