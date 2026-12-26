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
 *   1. Requires a `Reviewed-by: <reviewer-model-id> <case-id>` trailer.
 *   2. Verifies `<reviewer-model-id>` is a CONCRETE non-placeholder model identifier (known or
 *      routed family token plus a version digit, e.g. `claude-opus-5-6`; bare family aliases like
 *      `claude`/`opus`, template placeholders like `<reviewer-model-id>`, and `self`/`tbd` fail).
 *      Operator policy (Opus-first): an independent FRESH-SESSION reviewer of the SAME model family
 *      as the author (e.g. `claude-opus-5-6` reviewing `claude-opus-5-5`) is accepted; a
 *      different-family reviewer is optional. `Author-model:` trailers are still parsed and the
 *      PASS report flags same-family reviews for audit.
 *   3. Verifies `<case-id>` resolves to a rejecting FP corpus case
 *      (`tests/parity/corpus/*.json` with `expected.confirmed === false` and `side === "fp"`, read at HEAD)
 *      added or updated in the diff.
 *
 * Compiler-proven exemptions (no independent review, no trailer needed):
 *   - Format-equivalent kernel files (`lib/kernel-format-equivalence.ts`: head === main's pinned oxfmt(base)
 *     AND strict paren-tolerant AST identity) are dropped from `kernelFilesTouched` BEFORE any trailer
 *     check; the remaining behavioral files keep the full requirement below;
 *   - Type-only (emitted JS token-identical: comments, JSDoc, types) and dead-export-deletion (0 TS-LS references,
 *     no dynamic access path) kernel files (`lib/kernel-emit-equivalence.ts`) are dropped the same way.
 *   - `Kernel-cosmetic: <reason>` stays accepted as a claim, but it is backed ONLY by those two proofs
 *     (`lib/kernel-cosmetic-claim.ts`): a claim over a still-behavioral file fails closed unless the review lane below covers it.
 *
 * Optimistic post-merge review (`PACE-RULES: a`):
 *   - `Post-review: pending <review-id>` (concrete slug `^[a-z0-9][a-z0-9._-]{2,63}$`, no placeholders such
 *     as `tbd`/`none`/`xxx`) PASSES the merge-time check for a kernel diff that carries NO `Reviewed-by:`
 *     trailer at all (an attempted-but-invalid `Reviewed-by:` still fails closed). The pass is reported as
 *     `postReviewPending: [<review-id>]`; async independent kernel-review hardening must later land a commit carrying BOTH
 *     `Closes-post-review: <review-id>` AND a concrete `Reviewed-by: <model-id> <case-id>` whose case
 *     is a rejecting FP corpus case (`"side": "fp"`, `"expected": { "confirmed": false }`) at HEAD.
 *   - `--fail-on-pending` / `--list-pending` scan HEAD's full history (no commit-count window, so an open
 *     marker never ages out) for unclosed post-reviews.
 *     `--fail-on-pending` exits 1 while ANY is open; it hard-gates `release-kovo` cuts. A closing commit that
 *     is a strict ancestor of the pending commit never counts (no pre-dated / reused-ID closures).
 *     `--base <ref> --range-only` narrows the scan to `<ref>..HEAD` (obligations opened AND closed in the branch) for the kovo-dispatch own-branch gate.
 *   - Range mode (`--base`) also fails when the range deletes, renames away, or flips a corpus case cited by a
 *     closure accepted at base, unless the review still closes at HEAD (e.g. a new closure lands in the range).
 *     Diff-scoped: only the rejecting FP case IDs the range loses are traced (`lib/kernel-post-review-scan.ts`).
 *
 * TP-twin parity (`lib/kernel-review-tp-twin.ts`, range mode): a rejecting FP pin added beside a behavioral kernel,
 * policy-corroboration, coding-prove or lead-admission change needs a confirming TP twin on the same boundary.
 *
 * Non-corpus, non-kernel diffs pass cleanly in milliseconds.
 *
 * Usage:
 *   node scripts/check-kernel-review.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 *   node scripts/check-kernel-review.ts (--fail-on-pending | --list-pending) [--base <ref> --range-only] [--root <dir>] [--json]
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isParityCorpusFile,
  parseUnifiedDiff,
  resolveCommitBaseRef,
} from './check-contract-change.ts'
import { MALFORMED_COSMETIC_HINT, parseKernelCosmeticTrailer } from './lib/kernel-cosmetic-claim.ts'
import { parseKernelReviewCli } from './lib/kernel-review-cli.ts'
import { partitionFormatEquivalentKernelFiles } from './lib/kernel-format-equivalence.ts'
import {
  GATE_GIT_READ_FAILED_EXIT,
  GateGitReadError,
  gateGitRead,
  runGateFailingClosedOnGitRead,
} from './lib/gate-git.mts'
import { gateExits } from './lib/merge-infra-verdict.mts'
import { partitionEmitEquivalentKernelFiles } from './lib/kernel-emit-equivalence.ts'
import {
  gitTrailerLines,
  isRejectingFpCase,
  parseExpeditedOverrideTrailer,
  parsePostReviewPendingTrailers,
  REVIEW_ID_RE,
  trailerValues,
} from './lib/kernel-post-review.ts'
import {
  catFileBlobs,
  findReopenedPostReviewClosures,
  formatPostReviewReport,
  formatReopenedClosureViolation,
  parseReviewedByTrailers,
  scanPostReviewWindow,
} from './lib/kernel-post-review-scan.ts'
import type {
  PostReviewScanResult,
  ReviewedByTrailer,
  ScanPostReviewsOptions,
} from './lib/kernel-post-review-scan.ts'
import {
  authenticateExpeditedOverride,
  extractModelFamily,
  isConcreteReviewerModelId,
  readExpeditedSignatureAttestations,
} from './lib/override-attestation.ts'
import type { AuthenticatedExpeditedOverride, ExpeditedSignatureAttestation } from './lib/override-attestation.ts'
import { kernelDeltaLineCount, type MemoSpawnSync } from './lib/kernel-review-memo.mts'
import { deltaSessionChainProblems, readReviewerSessions, reviewChainGit } from './lib/kernel-reviewer-sessions.mts'
import { checkTpTwins } from './lib/kernel-review-tp-twin-range.ts'
import { acceptedReviewPassLine, optimisticPostMergePassLine } from './lib/kernel-review-pass-summary.mts'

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
  /** Touched kernel files proven format-equivalent (pinned oxfmt + strict AST); exempt from review. */
  formatEquivalentFiles?: string[]
  /** Touched kernel files whose emitted JS is token-identical (type-space-only edit); exempt from review. */
  typeOnlyEquivalentFiles?: string[]
  /** Touched kernel files that only drop exports with 0 TS-LS references and no dynamic access path; exempt. */
  deadExportDeletions?: Array<{ file: string; exports: string[] }>
  /** Why each still-behavioral kernel file did not qualify for the emit-equivalence exemptions. */
  emitEquivalenceFailures?: Array<{ file: string; reason: string }>
  authorModels: Array<{ modelId: string; family: string }>
  reviewedByTrailers: ReviewedByTrailer[]
  acceptedReview: ReviewedByTrailer | null
  /** True when the accepted reviewer shares a model family with an `Author-model:` (allowed; audit flag). */
  sameFamilyReview?: boolean
  bypassCase: BypassCaseValidation | null
  /** Concrete `Post-review: pending <review-id>` IDs in the range (the merge-time pass when no `Reviewed-by:`). */
  postReviewPending?: string[]
  violations: string[]
  /** Non-blocking findings (a missing TP twin under an authenticated expedited override). */
  warnings?: string[]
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
  sourceLabel?: string
  corpusFileContents?: ReadonlyMap<string, string>
  kernelFilesOverride?: ReadonlySet<string>
  /** Explicit manifest path (fail-closed if missing/corrupt). */
  manifestPath?: string | null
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
    authorModels: [],
    reviewedByTrailers: [],
    acceptedReview: null,
    bypassCase: null,
    violations: [`${message} (kernel membership is unknown, so the review lane fails closed)`],
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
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
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  // `Kernel-cosmetic:` only CLAIMS a no-op; format-/emit-equivalent files already left `kernelFilesTouched` above,
  // so a claim over any remaining (behavioral) file is false by construction. The review lane is consulted FIRST:
  // a branch it covers (concrete `Post-review: pending` or accepted `Reviewed-by:`) is reviewed in full, so a stray
  // claim on a sub-commit (e.g. a follow-up `style: oxfmt`) is moot; without that coverage the claim fails closed.
  const cosmetic = parseKernelCosmeticTrailer(trailerText)
  const settle = (lane: KernelReviewEvalResult): KernelReviewEvalResult => {
    if (lane.ok || cosmetic.kind === 'absent') return lane
    const emitWhy = new Map(emitSplit.failures.map(f => [f.file, f.reason]))
    return {
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      authorModels,
      reviewedByTrailers: [],
      acceptedReview: null,
      bypassCase: null,
      violations:
        cosmetic.kind === 'malformed'
          ? [`Malformed "Kernel-cosmetic:" trailer ("${cosmetic.raw}"); ${MALFORMED_COSMETIC_HINT}.`]
          : kernelFilesTouched.map(
              f =>
                `Kernel-cosmetic claim rejected for ${f}: not format-equivalent (pinned oxfmt + strict AST) and not `
                + `emit-equivalent (${emitWhy.get(f) ?? 'unproven'}); a behavioral kernel edit needs the review lane.`,
            ),
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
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
    return settle({
      ok: true,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      postReviewPending: postReview.pending,
      violations: [],
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    })
  }

  if (reviewedByTrailers.length === 0) {
    if (malformedReviewedBy.length > 0) {
      violations.push(
        `Malformed "Reviewed-by:" trailer (${malformedReviewedBy.join('; ')}); confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires "Reviewed-by: <reviewer-model-id> <bypass-case-id>".`,
      )
    } else {
      violations.push(
        `Confirmation-kernel diff (${kernelFilesTouched.join(', ')}) requires an independent "Reviewed-by: <reviewer-model-id> <bypass-case-id>" trailer (or an optimistic "Post-review: pending <review-id>" / operator-signed "Expedited-kernel-fix: <operator-id> <reason>").`,
      )
    }
    return settle({
      ok: false,
      required: true,
      manifestSource: manifest.source,
      sourceLabel,
      kernelFilesTouched,
      corpusFilesInDiff,
      ...fmtEq,
      expeditedOverride: null,
      authorModels,
      reviewedByTrailers,
      acceptedReview: null,
      bypassCase: null,
      ...postReviewPending,
      violations,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    })
  }

  const authorFamilies = new Set(authorModels.map(a => a.family).filter(f => f !== 'invalid'))
  let sameFamilyReview = false
  let acceptedReview: ReviewedByTrailer | null = null
  let lastBypassValidation: BypassCaseValidation | null = null
  const candidateErrors: string[] = []

  for (const review of reviewedByTrailers) {
    if (review.reviewerFamily === 'invalid' || !isConcreteReviewerModelId(review.reviewerModelId)) {
      candidateErrors.push(
        `Reviewed-by reviewer model "${review.reviewerModelId}" is invalid, a placeholder, or not a concrete versioned model ID; specify the concrete reviewer model ID (e.g. claude-opus-5-6, gemini-4-neon-high).`,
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
    violations.push(...candidateErrors)
  }

  return settle({
    ok: violations.length === 0 && acceptedReview !== null,
    required: true,
    manifestSource: manifest.source,
    sourceLabel,
    kernelFilesTouched,
    corpusFilesInDiff,
    ...fmtEq,
    expeditedOverride: null,
    authorModels,
    reviewedByTrailers,
    acceptedReview,
    sameFamilyReview,
    bypassCase: lastBypassValidation,
    ...postReviewPending,
    violations,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  })
}

export function checkKernelReviewRepo(opts: CheckKernelReviewRepoOptions = {}): KernelReviewEvalResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const requestedBase = opts.baseRef ?? 'HEAD~1'
  let manifest: KernelManifestInfo
  let protectedFiles: ReadonlySet<string>
  let baseManifestFiles: ReadonlySet<string> | null = null
  let baseRef: string | null = null
  try {
    // Loaded before base resolution: unknown kernel membership fails closed even when git reads fault.
    manifest = loadConfirmationKernelManifest(rootDir, { manifestPath: opts.manifestPath ?? null })
    if (opts.widen?.length) {
      const extra = parseKernelManifestText(JSON.stringify({ version: 1, files: opts.widen }), '--widen')
      manifest = { ...manifest, files: new Set([...manifest.files, ...extra]) }
    }
    baseRef = resolveCommitBaseRef(rootDir, requestedBase, true)
    // Union with the base ref's committed manifest: a branch cannot drop a file from the manifest
    // and edit it in the same range without review.
    baseManifestFiles = baseRef ? readKernelManifestAtGitRef(rootDir, baseRef) : null
    protectedFiles = baseManifestFiles ? new Set([...manifest.files, ...baseManifestFiles]) : manifest.files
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
  const corpusChanges = { removedOrModified: [] as string[], added: [] as string[] }

  for (const line of nameStatus.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const parts = trimmed.split('\t')
    const status = parts[0] ?? ''
    const file = normalizePath(parts[parts.length - 1] ?? '')
    if (!file) continue
    changedFiles.push(file)
    if (!isParityCorpusFile(file)) continue
    if (!status.startsWith('D')) addedOrModifiedCorpusFiles.push(file)
    ;(status.startsWith('A') ? corpusChanges.added : corpusChanges.removedOrModified).push(file)
  }

  const commitMessages = gateGitRead(rootDir, ['log', '--format=%B', range])

  // Committed bytes only (one `git cat-file --batch`): the reviewed range ends at HEAD, so an uncommitted
  // working-tree edit never satisfies it. A listed blob that cannot be read fails closed.
  const corpusTexts = catFileBlobs(rootDir, addedOrModifiedCorpusFiles.map(f => `HEAD:${f}`))
  const corpusFileContents = new Map<string, string>()
  addedOrModifiedCorpusFiles.forEach((file, i) => {
    const text = corpusTexts[i]
    if (text == null) throw new GateGitReadError(['cat-file', '--batch'], `HEAD:${file} is not a readable blob`)
    corpusFileContents.set(file, text)
  })

  const expeditedSignatures = readExpeditedSignatureAttestations(rootDir, range)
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
    expeditedSignatures,
  })
  // Only a rejecting FP case the range deletes / renames away / flips can invalidate an accepted closure.
  const reopened = findReopenedPostReviewClosures(rootDir, baseRef, corpusChanges)
  const twins = checkTpTwins({
    rootDir,
    baseRef,
    changedFiles,
    commitMessages,
    behavioralKernelFiles: evalRes.kernelFilesTouched,
    exemptKernelFiles: [
      ...(evalRes.formatEquivalentFiles ?? []),
      ...(evalRes.typeOnlyEquivalentFiles ?? []),
      ...(evalRes.deadExportDeletions ?? []).map(d => d.file),
    ],
    expedited: authenticateExpeditedOverride(expeditedSignatures).ok,
  })
  const chain =
    opts.deltaSession === undefined
      ? []
      : deltaChainViolations(rootDir, baseRef, opts.deltaSession, protectedFiles, evalRes.kernelFilesTouched)
  return {
    ...evalRes,
    ok: evalRes.ok && reopened.length === 0 && chain.length === 0 && twins.violations.length === 0,
    violations: [...evalRes.violations, ...reopened.map(formatReopenedClosureViolation), ...chain, ...twins.violations],
    ...(twins.warnings.length ? { warnings: twins.warnings } : {}),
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

/** `--fail-on-pending` / `--list-pending` backlog scan over HEAD's full history (`lib/kernel-post-review-scan.ts`). */
export function scanPostReviews(opts: ScanPostReviewsOptions = {}): PostReviewScanResult {
  return scanPostReviewWindow(opts)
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
  if (result.ok && result.postReviewPending?.length && !result.acceptedReview) {
    return optimisticPostMergePassLine({ sourceLabel: result.sourceLabel, kernelFileCount: result.kernelFilesTouched.length,
      postReviewPending: result.postReviewPending })
  }
  if (result.ok && result.acceptedReview) {
    const bypassNote = `${result.acceptedReview.bypassCaseId} (${result.bypassCase?.corpusFile ?? 'corpus'})`
    const pendingNote = result.postReviewPending?.length ? `; postReviewPending: [${result.postReviewPending.join(', ')}] still needs Closes-post-review` : ''
    return acceptedReviewPassLine({ sourceLabel: result.sourceLabel, kernelFileCount: result.kernelFilesTouched.length,
      reviewerModelId: result.acceptedReview.reviewerModelId, reviewerFamily: result.acceptedReview.reviewerFamily,
      sameFamilyReview: Boolean(result.sameFamilyReview), caseNote: bypassNote, pendingNote, durationMs: result.durationMs })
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

/**
 * This gate's exit vocabulary (every mode: range, `--fail-on-pending`, `--range-only`): 0 ok, 1 violation / pending
 * post-review. 2 (usage, kernel-review-cli.ts) and 3 (gate-git.mts: a verdict-bearing git read failed) name no
 * verdict; callers grade the exit through this declaration, never a local 0 / nonzero guess.
 */
export const CHECK_KERNEL_REVIEW_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2, gitRead: GATE_GIT_READ_FAILED_EXIT },
})

export function main(argv: string[] = process.argv.slice(2)): number {
  const args = parseKernelReviewCli(argv, REPO_ROOT)
  if (args.kind === 'exit') return args.code
  const { rootDir, json } = args
  if (args.kind === 'pending') {
    const { pendingMode, since } = args
    // A failed git read in the scan is exit 3 (no verdict), never an uncaught throw's exit 1 (a red gate).
    return runGateFailingClosedOnGitRead('check-kernel-review', json, () => {
      // --range-only: only `<base>..HEAD` obligations (closed in-range) count; without it the scan stays GLOBAL.
      const scan = scanPostReviews({ rootDir, since })
      const report = json ? `${JSON.stringify(scan, null, 2)}\n` : `${formatPostReviewReport(scan)}\n`
      const exitCode = scan.violations.length > 0 ? 1 : pendingMode === 'fail' && !scan.ok ? 1 : 0
      if (exitCode === 0 || json) process.stdout.write(report)
      else process.stderr.write(report)
      return exitCode
    })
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
      for (const w of result.warnings ?? []) process.stderr.write(`check-kernel-review: WARN ${w}\n`)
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
