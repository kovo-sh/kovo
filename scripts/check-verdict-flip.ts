#!/usr/bin/env node
/**
 * Verdict-Flip & Gate-Repair Tests-Only Guard (`R3-05`, plans/claude_quality_3.md §5).
 *
 * Scans commits against `--base <ref>` for two classes of silent kernel drift:
 *   1. Verdict flips & existing fixture edits inside kernel suites (`@kernel` header tag,
 *      `KERNEL_TEST_RE`, or `tests/parity/corpus/*.json`):
 *      - Any `true <-> false` flip (or silent removal) of a `confirmed`/verdict assertion or
 *        expected-verdict literal, OR
 *      - Any edit to an existing TP/FP fixture (status, body, headers, role, arm, side, etc.)
 *        inside a kernel suite or existing parity corpus JSON file.
 *      Requires a `Verdict-flip: <case> <reason>` commit trailer. Hits in a TypeScript suite whose
 *      per-commit diff is proven purely oxfmt-formatted (`lib/kernel-format-equivalence.ts`: head ===
 *      main's pinned oxfmt(parent) AND strict AST identity; fail-closed on any doubt) are exempt.
 *   2. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) that touch
 *      files outside `tests/`:
 *      Requires BOTH `Kernel-change: <detail>` AND `Reviewed-by: <reviewer>` trailers.
 *
 * Usage:
 *   node scripts/check-verdict-flip.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isParityCorpusFile,
  parseUnifiedDiff,
  readProtectedPathspecDiff,
  resolveCommitBaseRef,
  type ParsedDiffFile,
} from './check-contract-change.ts'
import { KERNEL_TEST_RE } from './test-tiers.ts'
import { checkChoreographyTwinCoverage, formatChoreographyTwinReport } from './check-choreography-twin-coverage.ts'
import { gateGitRead, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'
import { partitionFormatEquivalentKernelFiles } from './lib/kernel-format-equivalence.ts'

export type VerdictFlipHitKind =
  | 'verdict_assertion_flip'
  | 'kernel_fixture_edit'
  | 'corpus_verdict_flip'
  | 'corpus_fixture_edit'

export interface VerdictFlipHit {
  kind: VerdictFlipHitKind
  file: string
  line: number
  before: string
  after: string
  detail: string
}

export interface VerdictFlipTrailer {
  caseId: string
  reason: string
  raw: string
}

export interface GateRepairViolation {
  subject: string
  nonTestFiles: string[]
  missingTrailers: Array<'Kernel-change' | 'Reviewed-by'>
  reason: string
}

export interface VerdictFlipCommitResult {
  sha: string
  subject: string
  ok: boolean
  hits: VerdictFlipHit[]
  verdictFlipTrailers: VerdictFlipTrailer[]
  gateRepairViolation: GateRepairViolation | null
  violations: string[]
}

export interface VerdictFlipRepoResult {
  ok: boolean
  rootDir: string
  sourceLabel: string
  commits: VerdictFlipCommitResult[]
  totalHits: number
  totalViolations: number
  durationMs: number
}

export interface CheckVerdictFlipRepoOptions {
  rootDir?: string
  baseRef?: string | null
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const GATE_REPAIR_SUBJECT_RE = /^(?:fix|test)\(\s*(?:worker-)?gate\s*\)/i

const KERNEL_TAG_LINE_RE = /^\s*(?:\/\/|\/\*|\*)\s*@kernel\b/i
const VERDICT_FLIP_TRAILER_ALL_RE = /^\s*Verdict-flip:\s*(\S+)\s+(.+)$/gim
const KERNEL_CHANGE_TRAILER_RE = /^\s*Kernel-change:\s*(\S.{2,})$/im
const REVIEWED_BY_TRAILER_RE = /^\s*Reviewed-by:\s*(\S.{2,})$/im

const CORPUS_CONFIRMED_RE = /"confirmed"\s*:\s*(true|false)\b/
const CORPUS_SIDE_RE = /"side"\s*:\s*"(tp|fp)"/

const FIXTURE_PROPERTY_RE =
  /\b(?:status|statusCode|httpStatus|body|responseBody|bodyText|headers|responseHeaders|method|pathAndQuery|role|arm|side|persona|tenant|claimedImpact|claimedBoundary|vulnClass|cwe)\s*:/

function normalizePath(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

function stripLineComment(line: string): string {
  let quote: string | null = null
  let escaped = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!
    const next = line[i + 1]
    if (quote) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '/' && next === '/') return line.slice(0, i)
    if (ch === "'" || ch === '"' || ch === '`') quote = ch
  }
  return line
}

function normalizeJsonOrCodeLine(line: string): string {
  return line.trim().replace(/,\s*$/, '')
}

function hasKernelTagInText(text: string): boolean {
  const lines = text.split(/\r?\n/).slice(0, 40)
  for (const line of lines) {
    if (KERNEL_TAG_LINE_RE.test(line)) return true
  }
  return false
}

export function isKernelTaggedTestFile(
  relPath: string,
  rootDir?: string,
  taggedKernelFiles?: ReadonlySet<string>,
): boolean {
  const norm = normalizePath(relPath)
  if (isParityCorpusFile(norm)) return true
  if (KERNEL_TEST_RE.test(norm)) return true
  if (taggedKernelFiles?.has(norm)) return true
  if (rootDir && norm.startsWith('tests/') && norm.endsWith('.test.ts')) {
    const abs = join(rootDir, norm)
    if (existsSync(abs)) {
      try {
        const head = readFileSync(abs, 'utf8').slice(0, 4096)
        if (hasKernelTagInText(head)) return true
      } catch {
        // Ignore unreadable file
      }
    }
  }
  return false
}

export function isGateRepairSubject(subject: string): boolean {
  return GATE_REPAIR_SUBJECT_RE.test(subject.trim())
}

export function parseVerdictFlipTrailers(commitMessage: string): VerdictFlipTrailer[] {
  const trailers: VerdictFlipTrailer[] = []
  VERDICT_FLIP_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessage.matchAll(VERDICT_FLIP_TRAILER_ALL_RE)) {
    const caseId = (m[1] ?? '').trim()
    const reason = (m[2] ?? '').trim()
    if (caseId.length >= 2 && reason.length >= 6) {
      trailers.push({ caseId, reason, raw: `${caseId} ${reason}` })
    }
  }
  return trailers
}

export function extractVerdictPolarity(rawLine: string): 'true' | 'false' | null {
  const line = stripLineComment(rawLine).trim()
  if (!line) return null

  // assert.equal / assert.strictEqual on confirmed/verdict/shouldConfirm/expectConfirmed
  const assertBool =
    /\bassert\.(?:strictEqual|equal)\s*\([^,]*\b(?:confirmed|verdict|shouldConfirm|expectConfirmed|expectedConfirmed)\b[^,]*,\s*(true|false)\b/i.exec(
      line,
    )
  if (assertBool) return assertBool[1]!.toLowerCase() as 'true' | 'false'

  // assert.equal / assert.strictEqual on verdict string literal ('confirmed' vs 'rejected'/'unconfirmed'/...)
  const assertVerdictStr =
    /\bassert\.(?:strictEqual|equal)\s*\([^,]*\bverdict\b[^,]*,\s*['"](confirmed|rejected|unconfirmed|denied|false_positive|not_confirmed)['"]/i.exec(
      line,
    )
  if (assertVerdictStr) {
    return assertVerdictStr[1]!.toLowerCase() === 'confirmed' ? 'true' : 'false'
  }

  // assert.ok(res.confirmed) vs assert.ok(!res.confirmed)
  const assertOk = /\bassert\.ok\s*\(\s*(!)?\s*[^,)]*\b(?:confirmed|shouldConfirm)\b/i.exec(line)
  if (assertOk) {
    return assertOk[1] ? 'false' : 'true'
  }

  // Equality check inside assertion or expression: .confirmed === true / false
  const cmpBool =
    /\b(?:confirmed|verdict|shouldConfirm|expectConfirmed|expectedConfirmed)\s*===?\s*(true|false)\b/i.exec(line)
  if (cmpBool) return cmpBool[1]!.toLowerCase() as 'true' | 'false'

  const cmpVerdictStr =
    /\bverdict\s*===?\s*['"](confirmed|rejected|unconfirmed|denied|false_positive|not_confirmed)['"]/i.exec(line)
  if (cmpVerdictStr) {
    return cmpVerdictStr[1]!.toLowerCase() === 'confirmed' ? 'true' : 'false'
  }

  // Object literal property: confirmed: true/false, expectedConfirmed: true/false, verdict: 'confirmed'/'rejected'
  const propBool =
    /(?:['"]?(?:confirmed|shouldConfirm|expectConfirmed|expectedConfirmed)['"]?)\s*:\s*(true|false)\b/.exec(line)
  if (propBool) return propBool[1]!.toLowerCase() as 'true' | 'false'

  const propVerdictStr =
    /(?:['"]?(?:verdict|expectedVerdict)['"]?)\s*:\s*['"](confirmed|rejected|unconfirmed|denied|false_positive|not_confirmed)['"]/i.exec(
      line,
    )
  if (propVerdictStr) {
    return propVerdictStr[1]!.toLowerCase() === 'confirmed' ? 'true' : 'false'
  }

  return null
}

interface DiffFileMeta {
  file: string
  isNewFile: boolean
  isDeleted: boolean
  hasKernelTagInDiff: boolean
}

function extractDiffFileMetadata(diffText: string): Map<string, DiffFileMeta> {
  const map = new Map<string, DiffFileMeta>()
  let current: DiffFileMeta | null = null

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      const m = /^diff --git [abciwo]\/(.+?) [abciwo]\/(.+)$/.exec(rawLine)
      const file = normalizePath(m ? m[2]! : '')
      current = { file, isNewFile: false, isDeleted: false, hasKernelTagInDiff: false }
      if (file) map.set(file, current)
      continue
    }
    if (!current) continue
    if (rawLine.startsWith('new file mode ') || rawLine.startsWith('--- /dev/null')) {
      current.isNewFile = true
    } else if (rawLine.startsWith('deleted file mode ') || rawLine.startsWith('+++ /dev/null')) {
      current.isDeleted = true
    } else if (/^\+\+\+ [abciwo]\//.test(rawLine)) {
      const file = normalizePath(rawLine.slice(6).trim())
      if (file && file !== current.file) {
        map.delete(current.file)
        current.file = file
        map.set(file, current)
      }
    } else if (
      (rawLine.startsWith('+') || rawLine.startsWith('-') || rawLine.startsWith(' ')) &&
      !rawLine.startsWith('+++') &&
      !rawLine.startsWith('---')
    ) {
      if (KERNEL_TAG_LINE_RE.test(rawLine.slice(1))) {
        current.hasKernelTagInDiff = true
      }
    }
  }
  return map
}

function detectCorpusFileHits(fileEntry: ParsedDiffFile, meta: DiffFileMeta | undefined): VerdictFlipHit[] {
  const hits: VerdictFlipHit[] = []
  // Adding a brand-new corpus case (e.g., reviewer bypass FP case) is never a verdict flip.
  if (meta?.isNewFile) return hits

  if (meta?.isDeleted || fileEntry.deleted) {
    hits.push({
      kind: 'corpus_fixture_edit',
      file: fileEntry.file,
      line: 1,
      before: fileEntry.file,
      after: '(deleted)',
      detail: `Existing parity corpus case deleted (${fileEntry.file})`,
    })
    return hits
  }

  for (const hunk of fileEntry.hunks) {
    if (hunk.removed.length === 0) continue

    const addedNormSet = new Set(hunk.added.map(a => normalizeJsonOrCodeLine(a.text)))
    const meaningfulRemoved = hunk.removed.filter(r => {
      const norm = normalizeJsonOrCodeLine(r.text)
      if (!norm) return false
      // Ignore trailing-comma-only edits caused by appending additive keys like `covers` or `provenance`.
      return !addedNormSet.has(norm)
    })

    if (meaningfulRemoved.length === 0) continue

    const remConfirmed = meaningfulRemoved
      .map(r => ({ lineNo: r.lineNo, text: r.text.trim(), val: CORPUS_CONFIRMED_RE.exec(r.text)?.[1] }))
      .find(x => x.val !== undefined)
    const addConfirmed = hunk.added
      .map(a => ({ lineNo: a.lineNo, text: a.text.trim(), val: CORPUS_CONFIRMED_RE.exec(a.text)?.[1] }))
      .find(x => x.val !== undefined)

    const remSide = meaningfulRemoved
      .map(r => ({ lineNo: r.lineNo, text: r.text.trim(), val: CORPUS_SIDE_RE.exec(r.text)?.[1] }))
      .find(x => x.val !== undefined)
    const addSide = hunk.added
      .map(a => ({ lineNo: a.lineNo, text: a.text.trim(), val: CORPUS_SIDE_RE.exec(a.text)?.[1] }))
      .find(x => x.val !== undefined)

    if (remConfirmed && (!addConfirmed || addConfirmed.val !== remConfirmed.val)) {
      hits.push({
        kind: 'corpus_verdict_flip',
        file: fileEntry.file,
        line: addConfirmed?.lineNo ?? remConfirmed.lineNo,
        before: remConfirmed.text,
        after: addConfirmed ? addConfirmed.text : '(removed)',
        detail: `Parity corpus expected.confirmed flipped (${remConfirmed.val} -> ${addConfirmed?.val ?? 'removed'})`,
      })
      continue
    }

    if (remSide && (!addSide || addSide.val !== remSide.val)) {
      hits.push({
        kind: 'corpus_verdict_flip',
        file: fileEntry.file,
        line: addSide?.lineNo ?? remSide.lineNo,
        before: remSide.text,
        after: addSide ? addSide.text : '(removed)',
        detail: `Parity corpus side flipped (${remSide.val} -> ${addSide?.val ?? 'removed'})`,
      })
      continue
    }

    const firstRem = meaningfulRemoved[0]!
    const firstAdd = hunk.added.find(a => {
      const n = normalizeJsonOrCodeLine(a.text)
      return n.length > 0 && !hunk.removed.some(r => normalizeJsonOrCodeLine(r.text) === n)
    })
    hits.push({
      kind: 'corpus_fixture_edit',
      file: fileEntry.file,
      line: firstAdd?.lineNo ?? firstRem.lineNo,
      before: firstRem.text.trim(),
      after: firstAdd ? firstAdd.text.trim() : '(removed)',
      detail: `Existing parity corpus fixture modified in ${fileEntry.file}`,
    })
  }

  return hits
}

type PolarLine = { lineNo: number; text: string; polarity: 'true' | 'false' }

const VERDICT_LITERAL_RE = /\b(?:true|false)\b|(['"])(?:confirmed|rejected|unconfirmed|denied|false_positive|not_confirmed)\1/gi

/** Verdict line identity with every polarity literal masked: same key = same case/assertion row. */
function verdictLineKey(text: string): string {
  return normalizeJsonOrCodeLine(stripLineComment(text)).replace(VERDICT_LITERAL_RE, '<V>').replace(/\s+/g, ' ')
}

/** True iff `sub` appears in `sup` as an order-preserving subsequence. */
function isOrderedSubsequence(sub: readonly string[], sup: readonly string[]): boolean {
  let j = 0
  for (const v of sub) {
    while (j < sup.length && sup[j] !== v) j += 1
    if (j === sup.length) return false
    j += 1
  }
  return true
}

/**
 * Per-key verdict polarity diff for one hunk. Removed/added verdict lines are paired by their text
 * with the polarity literal masked; a key whose ordered polarity sequence is not preserved in the
 * added side (flip, swap, or removal) is a hit even when the hunk's true/false totals balance.
 * Lines whose key changed entirely (renames) fall back to the per-polarity count comparison.
 */
function findVerdictPolarityChange(
  removed: readonly PolarLine[],
  added: readonly PolarLine[],
): { removed: PolarLine; added: PolarLine | undefined } | null {
  const group = (lines: readonly PolarLine[]) => {
    const byKey = new Map<string, PolarLine[]>()
    for (const l of lines) {
      const k = verdictLineKey(l.text)
      byKey.set(k, [...(byKey.get(k) ?? []), l])
    }
    return byKey
  }
  const remByKey = group(removed)
  const addByKey = group(added)
  for (const [key, rems] of remByKey) {
    const adds = addByKey.get(key)
    if (!adds) continue
    const remSeq = rems.map(r => r.polarity)
    if (isOrderedSubsequence(remSeq, adds.map(a => a.polarity))) continue
    const idx = rems.findIndex((r, i) => adds[i]?.polarity !== r.polarity)
    const at = Math.max(0, idx)
    return { removed: rems[at]!, added: adds[at] ?? adds.find(a => a.polarity !== rems[at]!.polarity) }
  }
  const remLeft = removed.filter(r => !addByKey.has(verdictLineKey(r.text)))
  const addLeft = added.filter(a => !remByKey.has(verdictLineKey(a.text)))
  const count = (lines: readonly PolarLine[], p: 'true' | 'false') => lines.filter(l => l.polarity === p).length
  const flipped = remLeft.find(r => count(remLeft, r.polarity) > count(addLeft, r.polarity))
  if (!flipped) return null
  return { removed: flipped, added: addLeft.find(a => a.polarity !== flipped.polarity) ?? addLeft[0] }
}

function detectKernelTestHits(fileEntry: ParsedDiffFile, meta: DiffFileMeta | undefined): VerdictFlipHit[] {
  const hits: VerdictFlipHit[] = []
  if (meta?.isNewFile) return hits

  for (const hunk of fileEntry.hunks) {
    if (hunk.removed.length === 0) continue

    // 1. Check verdict polarity changes (`true <-> false` flips or deleted verdict assertions).
    const remVerdicts = hunk.removed
      .map(r => ({ ...r, polarity: extractVerdictPolarity(r.text) }))
      .filter((r): r is PolarLine => r.polarity !== null)

    const addVerdicts = hunk.added
      .map(a => ({ ...a, polarity: extractVerdictPolarity(a.text) }))
      .filter((a): a is PolarLine => a.polarity !== null)

    if (remVerdicts.length > 0) {
      const flip = findVerdictPolarityChange(remVerdicts, addVerdicts)
      if (flip) {
        const { removed: flippedRem, added: oppositeAdd } = flip
        hits.push({
          kind: 'verdict_assertion_flip',
          file: fileEntry.file,
          line: oppositeAdd?.lineNo ?? flippedRem.lineNo,
          before: flippedRem.text.trim(),
          after: oppositeAdd ? oppositeAdd.text.trim() : '(verdict assertion removed)',
          detail: oppositeAdd
            ? `Verdict polarity flipped (${flippedRem.polarity} -> ${oppositeAdd.polarity})`
            : `Verdict assertion removed (was ${flippedRem.polarity})`,
        })
        continue
      }
    }

    // 2. Check edits to existing TP/FP fixture fields (e.g., probe status 404 -> 200, body/role/arm edits).
    const addedNormSet = new Set(hunk.added.map(a => normalizeJsonOrCodeLine(stripLineComment(a.text))))
    const editedFixtureRem = hunk.removed.find(r => {
      const stripped = stripLineComment(r.text)
      if (!FIXTURE_PROPERTY_RE.test(stripped)) return false
      const norm = normalizeJsonOrCodeLine(stripped)
      return norm.length > 0 && !addedNormSet.has(norm)
    })

    if (editedFixtureRem) {
      const matchingAdd = hunk.added.find(a => {
        const stripped = stripLineComment(a.text)
        return FIXTURE_PROPERTY_RE.test(stripped) && !hunk.removed.some(
          r => normalizeJsonOrCodeLine(stripLineComment(r.text)) === normalizeJsonOrCodeLine(stripped),
        )
      })
      hits.push({
        kind: 'kernel_fixture_edit',
        file: fileEntry.file,
        line: matchingAdd?.lineNo ?? editedFixtureRem.lineNo,
        before: editedFixtureRem.text.trim(),
        after: matchingAdd ? matchingAdd.text.trim() : '(fixture field removed)',
        detail: `Existing kernel suite TP/FP fixture modified in ${fileEntry.file}`,
      })
    }
  }

  return hits
}

/** Every path `detectVerdictFlips` can hit: parity corpus JSON or a `tests/` `.test.ts` suite. */
function isVerdictFlipDiffPath(relPath: string): boolean {
  const norm = normalizePath(relPath)
  return isParityCorpusFile(norm) || (norm.startsWith('tests/') && norm.endsWith('.test.ts'))
}

export function detectVerdictFlips(
  diffText: string,
  opts: { rootDir?: string; taggedKernelFiles?: ReadonlySet<string> } = {},
): VerdictFlipHit[] {
  const parsedFiles = parseUnifiedDiff(diffText)
  const metaByFile = extractDiffFileMetadata(diffText)
  const hits: VerdictFlipHit[] = []

  for (const fileEntry of parsedFiles) {
    const norm = normalizePath(fileEntry.file)
    const meta = metaByFile.get(norm)
    if (isParityCorpusFile(norm)) {
      hits.push(...detectCorpusFileHits({ ...fileEntry, file: norm }, meta))
      continue
    }
    const isKernelSuite =
      isKernelTaggedTestFile(norm, opts.rootDir, opts.taggedKernelFiles) ||
      (norm.startsWith('tests/') && norm.endsWith('.test.ts') && Boolean(meta?.hasKernelTagInDiff))
    if (!isKernelSuite) continue
    hits.push(...detectKernelTestHits({ ...fileEntry, file: norm }, meta))
  }

  return hits
}

export function evaluateVerdictFlipCommit(opts: {
  sha?: string
  subject: string
  commitMessage: string
  diffText: string
  changedFiles?: readonly string[]
  rootDir?: string
  taggedKernelFiles?: ReadonlySet<string>
  /** Files proven format-equivalent in this commit (their hits are dropped); absent = none exempt. */
  formatEquivalentFiles?: ReadonlySet<string>
}): VerdictFlipCommitResult {
  const sha = opts.sha ?? 'HEAD'
  const subject = opts.subject.trim()
  const exempt = opts.formatEquivalentFiles ?? new Set<string>()
  const hits = detectVerdictFlips(opts.diffText, {
    rootDir: opts.rootDir,
    taggedKernelFiles: opts.taggedKernelFiles,
  }).filter(h => !exempt.has(h.file))
  const verdictFlipTrailers = parseVerdictFlipTrailers(opts.commitMessage)
  const violations: string[] = []

  if (hits.length > 0 && verdictFlipTrailers.length === 0) {
    violations.push(
      `Commit ${sha.slice(0, 8)} ("${subject}") contains ${hits.length} kernel verdict-flip/fixture edit(s) without a "Verdict-flip: <case> <reason>" trailer.`,
    )
  }

  let gateRepairViolation: GateRepairViolation | null = null
  if (isGateRepairSubject(subject)) {
    const touchedFiles = opts.changedFiles
      ? [...new Set(opts.changedFiles.map(normalizePath).filter(Boolean))]
      : [...new Set(parseUnifiedDiff(opts.diffText).map(f => normalizePath(f.file)).filter(Boolean))]
    const nonTestFiles = touchedFiles.filter(f => !f.startsWith('tests/'))
    if (nonTestFiles.length > 0) {
      const missingTrailers: Array<'Kernel-change' | 'Reviewed-by'> = []
      if (!KERNEL_CHANGE_TRAILER_RE.test(opts.commitMessage)) missingTrailers.push('Kernel-change')
      if (!REVIEWED_BY_TRAILER_RE.test(opts.commitMessage)) missingTrailers.push('Reviewed-by')
      if (missingTrailers.length > 0) {
        const reason = `Gate-repair commit ${sha.slice(0, 8)} ("${subject}") edits non-test file(s) (${nonTestFiles.join(', ')}) and requires BOTH "Kernel-change:" and "Reviewed-by:" trailers (missing: ${missingTrailers.join(', ')}).`
        gateRepairViolation = { subject, nonTestFiles, missingTrailers, reason }
        violations.push(reason)
      }
    }
  }

  return {
    sha,
    subject,
    ok: violations.length === 0,
    hits,
    verdictFlipTrailers,
    gateRepairViolation,
    violations,
  }
}

/**
 * Hit files whose diff in `sha` (vs. its first parent) is proven purely oxfmt-formatted by the shared
 * fail-closed kernel-format-equivalence primitive. No parent, non-TS file (corpus JSON), added/deleted file,
 * formatter drift, or any AST/byte mismatch keeps the file's hits.
 */
function provenFormatEquivalentHitFiles(rootDir: string, sha: string, hits: readonly VerdictFlipHit[]): Set<string> {
  if (hits.length === 0) return new Set()
  const parents = gateGitRead(rootDir, ['rev-list', '--parents', '-n', '1', sha]).trim().split(/\s+/)
  const parent = parents[1] ?? null
  const result = partitionFormatEquivalentKernelFiles({
    rootDir,
    baseRef: parent,
    headRef: sha,
    kernelFiles: [...new Set(hits.map(h => h.file))],
  })
  return new Set(result.formatEquivalent)
}

export function checkVerdictFlipRepo(opts: CheckVerdictFlipRepoOptions = {}): VerdictFlipRepoResult {
  const startedAt = performance.now()
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)

  const baseRef = resolveCommitBaseRef(rootDir, opts.baseRef)
  if (!baseRef) {
    return {
      ok: true,
      rootDir,
      sourceLabel: 'committed (0 commits ahead of base)',
      commits: [],
      totalHits: 0,
      totalViolations: 0,
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    }
  }

  const range = `${baseRef}..HEAD`
  // Every read below is verdict-bearing: a failed or oversized read throws GateGitReadError (never an empty diff).
  const listLines = (args: string[]) => gateGitRead(rootDir, args).split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  const shas = listLines(['rev-list', '--reverse', '--no-merges', range])
  // Fallback for ranges containing only merge commits (e.g. a squash/merge commit).
  const targetShas = shas.length > 0 ? shas : listLines(['rev-list', '--reverse', range])

  const commits: VerdictFlipCommitResult[] = []
  for (const sha of targetShas) {
    const commitMessage = gateGitRead(rootDir, ['show', '-s', '--format=%B', sha])
    const subject = commitMessage.split(/\r?\n/).find(l => l.trim().length > 0)?.trim() ?? ''
    // Pathspec diffing: only parity-corpus JSON and `tests/` `.test.ts` suites can carry verdict-flip hits.
    const diffText = readProtectedPathspecDiff(rootDir, {
      nameStatusArgs: ['show', '--name-status', '-z', '--first-parent', '-m', '--format=', sha],
      diffArgs: [
        '-c', 'diff.mnemonicPrefix=false',
        '-c', 'diff.noprefix=false',
        'show', '--no-ext-diff', '--first-parent', '-m', '--format=', '--unified=3', sha,
      ],
      isProtected: isVerdictFlipDiffPath,
    })
    const changedFiles = listLines(['diff-tree', '--no-commit-id', '--name-only', '-r', '--first-parent', '-m', sha])
    const input = { sha, subject, commitMessage, diffText, changedFiles, rootDir }
    const first = evaluateVerdictFlipCommit(input)
    const formatEquivalentFiles = provenFormatEquivalentHitFiles(rootDir, sha, first.hits)
    commits.push(
      formatEquivalentFiles.size > 0 ? evaluateVerdictFlipCommit({ ...input, formatEquivalentFiles }) : first,
    )
  }

  const totalHits = commits.reduce((acc, c) => acc + c.hits.length, 0)
  const totalViolations = commits.reduce((acc, c) => acc + c.violations.length, 0)
  return {
    ok: totalViolations === 0,
    rootDir,
    sourceLabel: `committed (${range})`,
    commits,
    totalHits,
    totalViolations,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
  }
}

export function formatVerdictFlipReport(result: VerdictFlipRepoResult): string {
  if (result.ok) {
    const authorizedCommits = result.commits.filter(c => c.hits.length > 0).length
    const suffix =
      result.totalHits > 0
        ? `${result.totalHits} flip/fixture edit(s) across ${authorizedCommits} commit(s) authorized by Verdict-flip trailer`
        : '0 un-trailered verdict flips or gate-repair violations'
    return `check-verdict-flip [${result.sourceLabel}]: PASS (${result.commits.length} commit(s) scanned, ${suffix} in ${result.durationMs}ms)`
  }

  const lines: string[] = [
    `check-verdict-flip [${result.sourceLabel}]: FAIL (${result.totalViolations} violation(s) across ${result.commits.length} commit(s)):`,
  ]
  for (const commit of result.commits) {
    if (commit.ok) continue
    for (const v of commit.violations) {
      lines.push(`  - ${v}`)
    }
    for (const h of commit.hits) {
      lines.push(`    ${h.file}:${h.line} [${h.kind}] ${h.detail}: ${h.before} -> ${h.after}`)
    }
  }
  return lines.join('\n')
}

const usage = `Kovo Verdict-Flip & Gate-Repair Tests-Only Guard (R3-05)

Usage:
  node scripts/check-verdict-flip.ts [options]

Options:
  --base <ref>             Check commits in merge-base(<ref>, HEAD)..HEAD (default: auto merge-base)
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

  return runGateFailingClosedOnGitRead('check-verdict-flip', json, () => {
    const result = checkVerdictFlipRepo({ rootDir, baseRef })
    // Same-range trailer guard riding this registry entry: host choreography diffs need a real-wire loopback twin.
    const twin = checkChoreographyTwinCoverage({ rootDir, baseRef })
    if (json) {
      process.stdout.write(`${JSON.stringify({ ...result, choreographyTwin: twin }, null, 2)}\n`)
    } else {
      const report = `${formatVerdictFlipReport(result)}\n`
      if (result.ok) process.stdout.write(report)
      else process.stderr.write(report)
      ;(twin.ok ? process.stdout : process.stderr).write(`${formatChoreographyTwinReport(twin)}\n`)
    }
    return result.ok && twin.ok ? 0 : 1
  })
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
