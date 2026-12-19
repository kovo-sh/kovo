/** Contract-Change Diff Lint: single-diff confirmation-kernel parity gate (`Parity-case:` / Kernel-* trailers). */
import { existsSync, readFileSync } from 'node:fs'
import { join, posix, resolve } from 'node:path'
import ts from 'typescript-v6'
import { parseKernelCosmeticTrailer, verifyCosmeticKernelDiff } from './lib/kernel-cosmetic-ast.ts'
import { partitionFormatEquivalentKernelFiles } from './lib/kernel-format-equivalence.ts'
import {
  formatKernelMoveViolations,
  parseKernelMoveTrailer,
  verifyKernelMoveAst,
  verifyKernelMoveGit,
} from './lib/kernel-move-ast.ts'
import type { KernelMoveFilePair, KernelMoveResult } from './lib/kernel-move-ast.ts'
import { readKernelManifestAtGitRef } from './gen-kernel-manifest.ts'
import {
  expandPathAliases,
  inspectReexportShim,
  loadRepoMoveLedger,
  type PathMoveLedger,
} from './lib/path-aliases.ts'
import type {
  CommitParityEvalResult,
  MissingLooseningSide,
  ParityCorpusCaseMeta,
  ParsedDiffFile,
} from './contract-change-types.ts'
import {
  KERNEL_TEST_FILE_RE,
  isKernelLooseningChange,
  isParityCorpusFile,
  loadKernelManifestFiles,
  normalizeRel,
  parseCorpusCaseObject,
  parseKernelGateOverrideTrailers,
  parseParityCaseTrailers,
  parseReviewedByTrailers,
} from './contract-change-trailers.ts'
import { parseUnifiedDiff } from './contract-change-diff.ts'
import { gitTrailerLines } from './lib/kernel-post-review.ts'
import { gateOverrideReviewFailures } from './lib/override-attestation.ts'

function parseCorpusCaseFromDiffFile(
  fileEntry: ParsedDiffFile,
  rootDir: string,
): ParityCorpusCaseMeta | null {
  const fullPath = join(rootDir, fileEntry.file)
  if (existsSync(fullPath)) {
    try {
      const parsed = JSON.parse(readFileSync(fullPath, 'utf8')) as unknown
      const meta = parseCorpusCaseObject(parsed, fileEntry.file)
      if (meta) return meta
    } catch {
      // Fall through to diff reconstruction.
    }
  }
  const addedText = fileEntry.hunks
    .flatMap(h => h.added.map(a => a.text))
    .join('\n')
    .trim()
  if (addedText.startsWith('{')) {
    try {
      const parsed = JSON.parse(addedText) as unknown
      const meta = parseCorpusCaseObject(parsed, fileEntry.file)
      if (meta) return meta
    } catch {
      // Partial diff hunk on an existing file not present on disk.
    }
  }
  return null
}

interface SingleDiffParityGateOptions {
  sha: string
  diffText: string
  commitMessages: string
  mode: 'strict' | 'warn'
  rootDir: string
  baseRef?: string | null
  headRef?: string | null
  filePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
  corpusById: ReadonlyMap<string, ParityCorpusCaseMeta>
  corpusByFile: ReadonlyMap<string, ParityCorpusCaseMeta>
  corpusUsesCovers: boolean
  requireReviewedByOnLoosening: boolean
  moveFilePairs?: ReadonlyMap<string, KernelMoveFilePair>
  baseKernelFiles?: ReadonlySet<string>
  headKernelFiles?: ReadonlySet<string>
}

/**
 * `Kernel-move: <ticket>` exemption (W0-B / D5=B): an AST-verified pure within-kernel or into-kernel
 * declaration move needs no corpus touch / Parity-case trailer. Verification failure (behavioral
 * edit, demotion, parse error) leaves the normal parity requirements in force.
 */
export function evaluateSingleDiffParityGate(
  opts: SingleDiffParityGateOptions,
): CommitParityEvalResult {
  const res = evaluateSingleDiffParityGateCore(opts)
  if (!res.required || res.overridden || res.cosmeticVerified === true) return res
  const move = parseKernelMoveTrailer(opts.commitMessages)
  if (!move.present) return res
  let failure: string
  if (move.malformed) {
    failure = `Malformed Kernel-move trailer ("${move.malformed}"); expected "Kernel-move: <ticket>".`
  } else {
    const changedFiles = parseUnifiedDiff(opts.diffText).map(f => normalizeRel(f.file))
    let moveRes: KernelMoveResult | null = null
    if (opts.moveFilePairs) {
      const manifest = loadKernelManifestFiles(opts.rootDir)
      moveRes = verifyKernelMoveAst({
        files: opts.moveFilePairs,
        baseKernelFiles: opts.baseKernelFiles ?? manifest,
        headKernelFiles: opts.headKernelFiles ?? manifest,
      })
    } else if (opts.baseRef) {
      moveRes = verifyKernelMoveGit({
        rootDir: opts.rootDir,
        baseRef: opts.baseRef,
        headRef: opts.headRef ?? 'HEAD',
        changedFiles,
        baseKernelFiles: opts.baseKernelFiles,
        headKernelFiles: opts.headKernelFiles,
      })
    }
    if (moveRes?.ok) {
      return {
        ...res,
        ok: true,
        warned: false,
        uncoveredKernelFiles: [],
        missingLooseningSides: [],
        kernelMoveVerified: true,
        kernelMoveTicket: move.ticket,
        reason: null,
      }
    }
    const detail = moveRes
      ? formatKernelMoveViolations(moveRes).join('; ')
      : 'no base ref or in-memory file pairs to verify against (fail-closed)'
    failure = `Kernel-move AST verification failed: ${detail || 'fail-closed'}`
  }
  if (res.ok)
    return {
      ...res,
      kernelMoveVerified: false,
      kernelMoveTicket: move.ticket,
      kernelMoveFailure: failure,
    }
  return {
    ...res,
    kernelMoveVerified: false,
    kernelMoveTicket: move.ticket,
    kernelMoveFailure: failure,
    reason: res.reason ? `${res.reason} | ${failure}` : failure,
  }
}

function resolveRelativeModulePath(fromRel: string, specifier: string): string | null {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return null
  const normalized = posix.normalize(posix.join(posix.dirname(normalizeRel(fromRel)), specifier))
  if (!normalized || normalized === '..' || normalized.startsWith('../')) return null
  return normalized
}

function isStaticValueImportStmt(stmt: ts.Statement): string | null {
  if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
    const clause = stmt.importClause
    if (!clause) return stmt.moduleSpecifier.text
    if (clause.isTypeOnly) return null
    if (clause.name) return stmt.moduleSpecifier.text
    const nb = clause.namedBindings
    if (
      nb &&
      (ts.isNamespaceImport(nb) ||
        (ts.isNamedImports(nb) && nb.elements.some(el => !el.isTypeOnly)))
    ) {
      return stmt.moduleSpecifier.text
    }
    return null
  }
  if (
    ts.isExportDeclaration(stmt) &&
    !stmt.isTypeOnly &&
    stmt.moduleSpecifier &&
    ts.isStringLiteral(stmt.moduleSpecifier)
  ) {
    if (
      !stmt.exportClause ||
      !ts.isNamedExports(stmt.exportClause) ||
      stmt.exportClause.elements.some(el => !el.isTypeOnly)
    ) {
      return stmt.moduleSpecifier.text
    }
  }
  return null
}

function collectStaticValueImports(
  rootDir: string,
  fileRel: string,
  ledger: PathMoveLedger,
): Set<string> {
  const absPath = resolve(rootDir, fileRel)
  if (!existsSync(absPath)) return new Set()
  let text: string
  try {
    text = readFileSync(absPath, 'utf8')
  } catch {
    return new Set()
  }
  const sf = ts.createSourceFile(
    absPath,
    text,
    ts.ScriptTarget.Latest,
    true,
    /\.tsx$/i.test(absPath) ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  )
  const out = new Set<string>()
  for (const stmt of sf.statements) {
    const spec = isStaticValueImportStmt(stmt)
    if (!spec) continue
    const resolved = resolveRelativeModulePath(fileRel, spec)
    if (!resolved) continue
    out.add(resolved)
    for (const alias of expandPathAliases(resolved, ledger)) out.add(normalizeRel(alias))
  }
  return out
}

/**
 * W4 demotion parity-gate binding (R3-05 fail-closed): a base-manifest file that leaves the kernel in
 * this diff can no longer be named in `covers.files` (live manifest members only), so it is bound by
 * this commit's corpus ONLY when:
 *   1. `scripts/path-moves.json` records move/split destination(s) `targets` from `kf`;
 *   2. every recorded destination exists on disk;
 *   3. `kf` on disk is genuinely vacated (deleted OR a pure re-export shim whose specifiers resolve
 *      strictly into `targets`); AND
 *   4. at least one recorded destination is itself in `touchedLiveCovered` OR statically value-imports /
 *      value-re-exports a live-manifest kernel file in `touchedLiveCovered` (blocking unrelated-file piggybacking).
 */
function isVacatedMoveSourceBoundByCorpus(opts: {
  rootDir: string
  kf: string
  ledger: PathMoveLedger
  touchedLiveCovered: ReadonlySet<string>
}): boolean {
  const moves = opts.ledger.moves.filter(m => normalizeRel(m.from) === opts.kf)
  if (moves.length === 0) return false
  const targets = new Set(moves.map(m => normalizeRel(m.to)))
  for (const target of targets) {
    if (!existsSync(resolve(opts.rootDir, target))) return false
  }
  const absKf = resolve(opts.rootDir, opts.kf)
  if (existsSync(absKf)) {
    const shim = inspectReexportShim(absKf)
    if (!shim.ok || shim.specifiers.length === 0) return false
    for (const spec of shim.specifiers) {
      const resolved = resolveRelativeModulePath(opts.kf, spec)
      if (!resolved || !targets.has(resolved)) return false
    }
  }
  for (const target of targets) {
    if (opts.touchedLiveCovered.has(target)) return true
    for (const imp of collectStaticValueImports(opts.rootDir, target, opts.ledger)) {
      if (opts.touchedLiveCovered.has(imp)) return true
    }
  }
  return false
}

function evaluateSingleDiffParityGateCore(
  opts: SingleDiffParityGateOptions,
): CommitParityEvalResult {
  const parsedFiles = parseUnifiedDiff(opts.diffText)
  const headManifest = opts.headKernelFiles ?? loadKernelManifestFiles(opts.rootDir)
  const baseManifest =
    opts.baseKernelFiles ??
    (opts.baseRef ? readKernelManifestAtGitRef(opts.rootDir, opts.baseRef) : null)
  const protectedKernelFiles = baseManifest
    ? new Set([...headManifest, ...baseManifest])
    : headManifest
  // Format-equivalent kernel files (pinned oxfmt(base) === head + strict AST) need no parity coverage.
  const kernelFilesTouched = partitionFormatEquivalentKernelFiles({
    rootDir: opts.rootDir,
    baseRef: opts.baseRef ?? null,
    headRef: opts.headRef ?? 'HEAD',
    kernelFiles: parsedFiles
      .map(f => normalizeRel(f.file))
      .filter(f => !KERNEL_TEST_FILE_RE.test(f) && protectedKernelFiles.has(f)),
  }).behavioral
  const nonDeletedCorpusEntries = parsedFiles.filter(f => !f.deleted && isParityCorpusFile(f.file))
  const corpusFilesTouched = [
    ...new Set(nonDeletedCorpusEntries.map(f => normalizeRel(f.file))),
  ].sort()
  const parityCaseTrailers = parseParityCaseTrailers(opts.commitMessages)
  const loosening = isKernelLooseningChange(opts.commitMessages)
  const reviewedByTrailers = parseReviewedByTrailers(opts.commitMessages)
  // The override is read from git trailer paragraphs only: an indented / body-prose mention is not an override.
  const trailerText = gitTrailerLines(opts.commitMessages).join('\n')
  const overrideTrailers = parseKernelGateOverrideTrailers(trailerText)
  const rawOverrideLinePresent = /^Kernel-gate-override:/im.test(trailerText)
  // A-9: an audited override still needs an independent concrete `Reviewed-by:` citing an FP corpus case.
  const overrideReviewFailures =
    overrideTrailers.length > 0
      ? gateOverrideReviewFailures(opts.commitMessages, id => opts.corpusById.get(id)?.side ?? null)
      : []

  if (kernelFilesTouched.length === 0) {
    return {
      sha: opts.sha,
      required: false,
      ok: true,
      warned: false,
      kernelFilesTouched: [],
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds: [],
      invalidParityCaseIds: [],
      uncoveredKernelFiles: [],
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      reason: null,
    }
  }

  if (overrideTrailers.length > 0 && overrideReviewFailures.length === 0) {
    return {
      sha: opts.sha,
      required: true,
      ok: true,
      warned: false,
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds: [],
      invalidParityCaseIds: [],
      uncoveredKernelFiles: [],
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: true,
      overrideTrailer: overrideTrailers[0]!,
      reason: null,
    }
  }

  if (rawOverrideLinePresent) {
    const reason =
      overrideTrailers.length > 0
        ? `Unreviewed Kernel-gate-override: ${overrideReviewFailures.join('; ')}.`
        : 'Malformed Kernel-gate-override trailer (requires "<ticket> <justification>" with >= 2 tokens and >= 12 chars).'
    return {
      sha: opts.sha,
      required: true,
      ok: opts.mode === 'warn',
      warned: opts.mode === 'warn',
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds: [],
      invalidParityCaseIds: [],
      uncoveredKernelFiles: kernelFilesTouched,
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      reason,
    }
  }

  const cosmetic = parseKernelCosmeticTrailer(opts.commitMessages)
  if (cosmetic.present) {
    if (cosmetic.malformed) {
      return {
        sha: opts.sha,
        required: true,
        ok: false,
        warned: false,
        kernelFilesTouched,
        corpusFilesTouched,
        parityCaseTrailers,
        validParityCaseIds: [],
        invalidParityCaseIds: [],
        uncoveredKernelFiles: kernelFilesTouched,
        loosening,
        missingLooseningSides: [],
        reviewedByTrailers,
        overridden: false,
        overrideTrailer: null,
        cosmeticVerified: false,
        cosmeticReason: null,
        reason: `Malformed Kernel-cosmetic trailer ("${cosmetic.malformed}"); expected "Kernel-cosmetic: <reason (min 6 chars)>".`,
      }
    }
    const astRes = verifyCosmeticKernelDiff({
      rootDir: opts.rootDir,
      baseRef: opts.baseRef ?? null,
      headRef: opts.headRef ?? 'HEAD',
      kernelFiles: kernelFilesTouched,
      filePairs: opts.filePairs,
    })
    if (astRes.ok) {
      return {
        sha: opts.sha,
        required: true,
        ok: true,
        warned: false,
        kernelFilesTouched,
        corpusFilesTouched,
        parityCaseTrailers,
        validParityCaseIds: [],
        invalidParityCaseIds: [],
        uncoveredKernelFiles: [],
        loosening,
        missingLooseningSides: [],
        reviewedByTrailers,
        overridden: false,
        overrideTrailer: null,
        cosmeticVerified: true,
        cosmeticReason: cosmetic.reason,
        reason: null,
      }
    }
    const detail = astRes.failedFiles.map(f => `${f.file}: ${f.reason}`).join('; ')
    return {
      sha: opts.sha,
      required: true,
      ok: false,
      warned: false,
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds: [],
      invalidParityCaseIds: [],
      uncoveredKernelFiles: kernelFilesTouched,
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      cosmeticVerified: false,
      cosmeticReason: null,
      reason: `Kernel-cosmetic AST verification failed: ${detail}`,
    }
  }

  // Merge any corpus files added/edited in this commit into the lookup maps for this commit.
  const effectiveById = new Map<string, ParityCorpusCaseMeta>(opts.corpusById)
  const effectiveByFile = new Map<string, ParityCorpusCaseMeta>(opts.corpusByFile)
  let effectiveUsesCovers = opts.corpusUsesCovers
  const touchedCases: ParityCorpusCaseMeta[] = []
  for (const entry of nonDeletedCorpusEntries) {
    const rel = normalizeRel(entry.file)
    const fromDiff = parseCorpusCaseFromDiffFile(entry, opts.rootDir)
    const existing = effectiveByFile.get(rel)
    const resolved = fromDiff ?? existing
    if (resolved) {
      effectiveById.set(resolved.id, resolved)
      effectiveByFile.set(rel, resolved)
      if (resolved.covers) effectiveUsesCovers = true
      touchedCases.push(resolved)
    }
  }

  const validParityCaseIds = parityCaseTrailers.filter(id => effectiveById.has(id))
  const invalidParityCaseIds = parityCaseTrailers.filter(id => !effectiveById.has(id))

  if (invalidParityCaseIds.length > 0) {
    const reason = `Unknown Parity-case ID(s): ${invalidParityCaseIds.join(', ')} (must match an existing case "id" in tests/parity/corpus/*.json).`
    return {
      sha: opts.sha,
      required: true,
      ok: opts.mode === 'warn',
      warned: opts.mode === 'warn',
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds,
      invalidParityCaseIds,
      uncoveredKernelFiles: kernelFilesTouched,
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      reason,
    }
  }

  // Candidate parity cases for THIS commit: cited valid IDs + non-deleted corpus files touched in this commit.
  const candidateByKey = new Map<string, ParityCorpusCaseMeta>()
  for (const id of validParityCaseIds) {
    const meta = effectiveById.get(id)
    if (meta) candidateByKey.set(meta.id, meta)
  }
  for (const meta of touchedCases) {
    candidateByKey.set(meta.id, meta)
  }
  const candidates = [...candidateByKey.values()]

  if (corpusFilesTouched.length === 0 && validParityCaseIds.length === 0) {
    const reason = `Confirmation-kernel diff (${kernelFilesTouched.join(', ')}) must touch tests/parity/corpus/*.json OR carry "Parity-case: <id>" naming a corpus case whose covers.files covers each changed kernel file.`
    return {
      sha: opts.sha,
      required: true,
      ok: opts.mode === 'warn',
      warned: opts.mode === 'warn',
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds,
      invalidParityCaseIds: [],
      uncoveredKernelFiles: kernelFilesTouched,
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      reason,
    }
  }

  // Semantic covers.files binding: every changed kernel file in this commit must be covered
  // by at least one candidate case's covers.files when the corpus declares covers metadata.
  let uncoveredKernelFiles: string[] = []
  if (effectiveUsesCovers) {
    const coveredFiles = new Set<string>()
    for (const c of candidates) {
      for (const f of c.covers?.files ?? []) {
        coveredFiles.add(normalizeRel(f))
      }
    }
    uncoveredKernelFiles = kernelFilesTouched.filter(kf => !coveredFiles.has(kf))
    // W4 demotion: a base-manifest file vacated by a verified D3=A move-ledger entry is bound by this
    // commit's corpus only when its destination(s) directly value-depend on a touched+covered live kernel file.
    if (uncoveredKernelFiles.length > 0) {
      const touchedLiveCovered = new Set(
        kernelFilesTouched.filter(kf => headManifest.has(kf) && coveredFiles.has(kf)),
      )
      if (touchedLiveCovered.size > 0) {
        const ledger = loadRepoMoveLedger(opts.rootDir)
        uncoveredKernelFiles = uncoveredKernelFiles.filter(
          kf =>
            headManifest.has(kf) ||
            !isVacatedMoveSourceBoundByCorpus({
              rootDir: opts.rootDir,
              kf,
              ledger,
              touchedLiveCovered,
            }),
        )
      }
    }
  }

  if (uncoveredKernelFiles.length > 0) {
    const citedDesc = validParityCaseIds.length > 0 ? validParityCaseIds.join(', ') : 'none'
    const touchedDesc = corpusFilesTouched.length > 0 ? corpusFilesTouched.join(', ') : 'none'
    const reason =
      `Confirmation-kernel file(s) not covered by commit Parity-case/corpus covers.files: ${uncoveredKernelFiles.join(', ')} ` +
      `(cited Parity-case: ${citedDesc}; touched corpus: ${touchedDesc}).`
    return {
      sha: opts.sha,
      required: true,
      ok: opts.mode === 'warn',
      warned: opts.mode === 'warn',
      kernelFilesTouched,
      corpusFilesTouched,
      parityCaseTrailers,
      validParityCaseIds,
      invalidParityCaseIds: [],
      uncoveredKernelFiles,
      loosening,
      missingLooseningSides: [],
      reviewedByTrailers,
      overridden: false,
      overrideTrailer: null,
      reason,
    }
  }

  // Kernel-change: loosening requires BOTH a TP and an FP corpus case covering each changed kernel file.
  const missingLooseningSides: MissingLooseningSide[] = []
  if (loosening) {
    for (const kf of kernelFilesTouched) {
      const covering = effectiveUsesCovers
        ? candidates.filter(c => (c.covers?.files ?? []).includes(kf))
        : candidates
      const hasTp = covering.some(c => c.side === 'tp')
      const hasFp = covering.some(c => c.side === 'fp')
      const missing: Array<'tp' | 'fp'> = []
      if (!hasTp) missing.push('tp')
      if (!hasFp) missing.push('fp')
      if (missing.length > 0) {
        missingLooseningSides.push({ file: kf, missing })
      }
    }
    if (missingLooseningSides.length > 0) {
      const detail = missingLooseningSides
        .map(m => `${m.file} missing ${m.missing.join('+')}`)
        .join('; ')
      const reason = `Kernel-change: loosening requires BOTH a TP and an FP corpus case covering each changed kernel file (${detail}).`
      return {
        sha: opts.sha,
        required: true,
        ok: opts.mode === 'warn',
        warned: opts.mode === 'warn',
        kernelFilesTouched,
        corpusFilesTouched,
        parityCaseTrailers,
        validParityCaseIds,
        invalidParityCaseIds: [],
        uncoveredKernelFiles: [],
        loosening,
        missingLooseningSides,
        reviewedByTrailers,
        overridden: false,
        overrideTrailer: null,
        reason,
      }
    }
    if (opts.requireReviewedByOnLoosening && reviewedByTrailers.length === 0) {
      const reason =
        'Kernel-change: loosening requires a "Reviewed-by: <reviewer-id> <case-id>" trailer.'
      return {
        sha: opts.sha,
        required: true,
        ok: opts.mode === 'warn',
        warned: opts.mode === 'warn',
        kernelFilesTouched,
        corpusFilesTouched,
        parityCaseTrailers,
        validParityCaseIds,
        invalidParityCaseIds: [],
        uncoveredKernelFiles: [],
        loosening,
        missingLooseningSides: [],
        reviewedByTrailers,
        overridden: false,
        overrideTrailer: null,
        reason,
      }
    }
  }

  return {
    sha: opts.sha,
    required: true,
    ok: true,
    warned: false,
    kernelFilesTouched,
    corpusFilesTouched,
    parityCaseTrailers,
    validParityCaseIds,
    invalidParityCaseIds: [],
    uncoveredKernelFiles: [],
    loosening,
    missingLooseningSides: [],
    reviewedByTrailers,
    overridden: false,
    overrideTrailer: null,
    reason: null,
  }
}
