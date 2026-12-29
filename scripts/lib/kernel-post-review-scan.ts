/**
 * R3-05 post-merge review ledger (`check-kernel-review.ts`): the `--fail-on-pending` / `--list-pending` backlog scan
 * and the range-mode guard against re-opening an accepted closure.
 *
 * An obligation is a `Post-review: pending <review-id>` trailer (or the implicit `expedited-<sha12>` of every
 * `Expedited-kernel-fix:` commit). It closes ONLY via a commit (not a strict ancestor of the pending commit) carrying
 * BOTH `Closes-post-review: <review-id>` AND a concrete `Reviewed-by: <model-id> <case-id>` whose case is a
 * rejecting FP corpus case (`"side": "fp"`, `"expected": { "confirmed": false }`) in the scanned corpus, or (fail
 * closed) through a `Supersedes-post-review: <review-id>` follow-up whose own review window contains every commit
 * of its review window, covers every kernel file of it, and whose own pending ids all closed (kernel-post-review-supersession.mts).
 * A full-history scan of a branch that ran `git cherry-pick -x` after it left `main` also owes the reviews registered
 * only on `main` for the commits it copied (kernel-post-review-picked.mts).
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isParityCorpusFile } from '../check-contract-change.ts'
import { readCherryPicks } from './cherry-picks.mts'
import { gateGitProbe, gateGitRead, GateGitReadError } from './gate-git.mts'
import { mainOnlyRevs, pickedUnderReview } from './kernel-post-review-picked.mts'
import {
  expeditedPostReviewId,
  isRejectingFpCase,
  parseClosesPostReviewTrailers,
  parseExpeditedOverrideTrailer,
  parsePostReviewPendingTrailers,
  parseSupersedesPostReviewTrailers,
  trailerValues,
} from './kernel-post-review.ts'
import {
  type PostReviewSupersession,
  type SupersessionClaim,
  resolvePostReviewSupersessions,
} from './kernel-post-review-supersession.mts'
import { extractModelFamily, isConcreteReviewerModelId } from './override-attestation.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

export interface ReviewedByTrailer {
  reviewerModelId: string
  reviewerFamily: string
  bypassCaseId: string
  raw: string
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
    const reviewerModelId = (tokens[0] ?? '').replace(/[,;:]+$/, '')
    const bypassCaseId = (tokens[1] ?? '').replace(/[,;:]+$/, '')
    if (tokens.length < 2 || reviewerModelId.length < 2 || bypassCaseId.length < 2) {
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

/**
 * Text of every `<ref>:<path>` spec in ONE `git cat-file --batch` pass (input order); a missing object or a
 * non-blob is `null`. A failed or truncated batch throws `GateGitReadError` (callers decide fail-closed policy).
 */
export function catFileBlobs(rootDir: string, specs: readonly string[]): Array<string | null> {
  if (specs.length === 0) return []
  const args = ['cat-file', '--batch']
  let out: Buffer
  try {
    out = execFileSync('git', args, {
      cwd: rootDir,
      input: specs.map(s => `${s}\n`).join(''),
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: Infinity, // the whole parity corpus in one read; truncation would hide closures
    })
  } catch (err) {
    throw new GateGitReadError(args, err instanceof Error ? err.message : String(err))
  }
  const texts: Array<string | null> = []
  let offset = 0
  for (const spec of specs) {
    const headerEnd = out.indexOf(0x0a, offset)
    if (headerEnd < 0) throw new GateGitReadError(args, `truncated batch output at ${spec}`)
    const [, type, sizeText] = out.subarray(offset, headerEnd).toString('utf8').split(' ')
    offset = headerEnd + 1
    if (sizeText === undefined) {
      texts.push(null) // `<spec> missing` / `<spec> ambiguous`: no content follows
      continue
    }
    const size = Number(sizeText)
    if (!Number.isSafeInteger(size) || offset + size > out.length) {
      throw new GateGitReadError(args, `truncated blob for ${spec}`)
    }
    texts.push(type === 'blob' ? out.subarray(offset, offset + size).toString('utf8') : null)
    offset += size + 1
  }
  return texts
}

/** `{ id, rejectingFp }` of one corpus JSON text; `null` when unparseable or id-less (it never satisfies a closure). */
function parseCorpusCase(text: string | null): { id: string; rejectingFp: boolean } | null {
  if (text === null) return null
  try {
    const parsed = JSON.parse(text) as { id?: unknown }
    return typeof parsed.id === 'string'
      ? { id: parsed.id.trim(), rejectingFp: isRejectingFpCase(parsed) }
      : null
  } catch {
    return null
  }
}

interface CorpusCaseAtRef {
  file: string
  /** `isRejectingFpCase` verdict for the committed JSON. */
  rejectingFp: boolean
}

/**
 * Reads every tracked `tests/parity/corpus/*.json` at `ref` (git objects, not the working tree). `strict: false`
 * (backlog scan): an unreadable corpus yields no closures, so open reviews stay open. `strict: true` (range guard,
 * where an empty base corpus would hide every accepted closure): git read failures throw `GateGitReadError`.
 */
function readCorpusAt(rootDir: string, ref: string, strict: boolean): Map<string, CorpusCaseAtRef> {
  const out = new Map<string, CorpusCaseAtRef>()
  const lsArgs = ['ls-tree', '-r', '--name-only', ref, '--', 'tests/parity/corpus']
  const ls = strict
    ? { ok: true, stdout: gateGitRead(rootDir, lsArgs) }
    : gateGitProbe(rootDir, lsArgs)
  if (!ls.ok) return out
  const files = ls.stdout
    .split('\n')
    .map(f => f.trim())
    .filter(isParityCorpusFile)
  let texts: Array<string | null>
  try {
    texts = catFileBlobs(
      rootDir,
      files.map(f => `${ref}:${f}`),
    )
  } catch (err) {
    if (strict || !(err instanceof GateGitReadError)) throw err
    return out
  }
  files.forEach((file, i) => {
    const c = parseCorpusCase(texts[i] ?? null)
    if (c) out.set(c.id, { file, rejectingFp: c.rejectingFp })
  })
  return out
}

/** Why a closing commit's `Reviewed-by:` trailers fail to close a post-review (empty array = valid closure). */
function closureReviewFailures(
  message: string,
  corpus: ReadonlyMap<string, CorpusCaseAtRef>,
): string[] {
  const { parsed, malformed } = parseReviewedByTrailers(message)
  if (parsed.length === 0) {
    return [
      malformed.length > 0
        ? `malformed Reviewed-by (${malformed.join('; ')})`
        : 'no "Reviewed-by: <model-id> <bypass-case-id>" trailer in the closing commit',
    ]
  }
  const failures: string[] = []
  for (const review of parsed) {
    if (!isConcreteReviewerModelId(review.reviewerModelId)) {
      failures.push(`reviewer "${review.reviewerModelId}" is not a concrete versioned model ID`)
      continue
    }
    const entry = corpus.get(review.bypassCaseId)
    if (!entry) {
      failures.push(
        `bypass case "${review.bypassCaseId}" not found in tests/parity/corpus/*.json at HEAD`,
      )
      continue
    }
    if (!entry.rejectingFp) {
      failures.push(
        `bypass case "${review.bypassCaseId}" (${entry.file}) must be "side": "fp" with "expected": { "confirmed": false }`,
      )
      continue
    }
    return []
  }
  return failures
}

/** `true` when `maybeAncestor` strictly precedes `commit`; a git error (e.g. shallow history) also counts as `true` (fail-closed). */
function isStrictAncestorOrUnknown(
  rootDir: string,
  maybeAncestor: string,
  commit: string,
): boolean {
  if (maybeAncestor === commit) return false
  const res = spawnSync('git', ['merge-base', '--is-ancestor', maybeAncestor, commit], {
    cwd: rootDir,
    stdio: 'ignore',
  })
  return res.status !== 1
}

interface ScannedCommit {
  sha: string
  committedAtSec: number
  message: string
}

interface PostReviewLedger {
  commits: ScannedCommit[]
  pendings: Array<{ reviewId: string; commit: ScannedCommit }>
  closers: Map<string, ScannedCommit[]>
  supersessions: SupersessionClaim[]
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
  const supersessions: SupersessionClaim[] = []
  for (const commit of commits) {
    const pending = parsePostReviewPendingTrailers(commit.message)
    for (const reviewId of pending.pending) pendings.push({ reviewId, commit })
    // An expedited override skipped synchronous review: it owes the same independent closure (24h SLA).
    const expedited = parseExpeditedOverrideTrailer(commit.message)
    if (expedited.valid) pendings.push({ reviewId: expeditedPostReviewId(commit.sha), commit })
    if (expedited.malformed)
      malformed.push({
        commit: commit.sha,
        trailer: `Expedited-kernel-fix: ${expedited.malformed}`,
      })
    const closes = parseClosesPostReviewTrailers(commit.message)
    for (const reviewId of closes.ids)
      closers.set(reviewId, [...(closers.get(reviewId) ?? []), commit])
    for (const trailer of pending.malformed)
      malformed.push({ commit: commit.sha, trailer: `Post-review: ${trailer}` })
    for (const trailer of closes.malformed)
      malformed.push({ commit: commit.sha, trailer: `Closes-post-review: ${trailer}` })
    // A superseding commit must register its own review: the one tip-diff review that replaces `<old-id>`'s.
    const supersedes = parseSupersedesPostReviewTrailers(commit.message)
    const newIds = [
      ...pending.pending,
      ...(expedited.valid ? [expeditedPostReviewId(commit.sha)] : []),
    ]
    for (const oldId of supersedes.ids) {
      if (newIds.length > 0 && !newIds.includes(oldId))
        supersessions.push({ oldId, commit: commit.sha, newIds })
      else
        malformed.push({
          commit: commit.sha,
          trailer: `Supersedes-post-review: ${oldId} (the commit must register its own, different Post-review: pending id)`,
        })
    }
    for (const trailer of supersedes.malformed)
      malformed.push({ commit: commit.sha, trailer: `Supersedes-post-review: ${trailer}` })
  }
  return { commits, pendings, closers, supersessions, malformed }
}

/** First candidate that validly closes the post-review registered by `pendingSha` against `corpus`, plus every rejection. */
function resolvePostReviewClosure(
  rootDir: string,
  pendingSha: string,
  candidates: readonly ScannedCommit[],
  corpus: ReadonlyMap<string, CorpusCaseAtRef>,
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

// ------------------------------------------------------------------------------------------------
// Backlog scan (`--fail-on-pending` / `--list-pending`)
// ------------------------------------------------------------------------------------------------

export interface PostReviewEntry {
  reviewId: string
  commit: string
  committedAt: string
  ageHours: number
  closed: boolean
  closedBy: string | null
  /** Why candidate closing commits for this ID were rejected (empty when closed or never attempted). */
  closeFailures: string[]
  /** `Supersedes-post-review:` state: a `pending` obligation is folded into its superseding review (no own review). */
  supersession: PostReviewSupersession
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
  /** Scan `<since>..HEAD` instead of HEAD's full history. */
  since?: string | null
  nowMs?: number
}

/**
 * Default window: HEAD's FULL history. No commit-count cap: an open `Post-review: pending` marker must never fall
 * out of the scan because many commits landed after it (fail closed; one full `git log` is milliseconds).
 */
function resolvePostReviewWindow(
  rootDir: string,
  opts: ScanPostReviewsOptions,
): { args: string[]; label: string } | { error: string } {
  if (opts.since) {
    const verify = gateGitProbe(rootDir, [
      'rev-parse',
      '--verify',
      '--quiet',
      `${opts.since}^{commit}`,
    ])
    if (!verify.ok)
      return {
        error: `--since ref "${opts.since}" does not resolve to a commit; post-review scan fails closed`,
      }
    return { args: [`${opts.since}..HEAD`], label: `${opts.since}..HEAD` }
  }
  return { args: ['HEAD'], label: 'full history of HEAD' }
}

interface PickedObligation {
  reviewId: string
  commit: ScannedCommit
  /** Why git could not tell whether HEAD copied the reviewed code (it then counts as copied); '' when it did. */
  unknown: string
}

/**
 * The reviews `main` registered for commits HEAD holds only as cherry-picks, and the closers on `main` that HEAD
 * picked. A closer is read from its original message: `-x` appends its line to the trailer paragraph, which then no
 * longer parses as trailers. Nothing is read from `main` when HEAD has no picks
 * of its own (made after it left `main`).
 */
function readPickedObligations(
  rootDir: string,
  ledger: PostReviewLedger,
): { pendings: PickedObligation[]; closers: Map<string, ScannedCommit[]> } {
  const pendings = new Map<string, PickedObligation>()
  const closers = new Map(ledger.closers)
  const picks = readCherryPicks(rootDir, 'HEAD')
  if (picks.sources.size === 0) return { pendings: [], closers }
  const onHead = new Set(ledger.pendings.map(p => p.reviewId))
  for (const { tip, logArgs } of mainOnlyRevs(rootDir)) {
    const main = readPostReviewLedger(rootDir, logArgs)
    for (const [reviewId, commits] of main.closers) {
      const known = closers.get(reviewId) ?? []
      const picked = commits.filter(
        c => picks.sources.has(c.sha) && !known.some(k => k.sha === c.sha),
      )
      if (picked.length > 0) closers.set(reviewId, [...known, ...picked])
    }
    for (const { reviewId, commit } of main.pendings) {
      const key = `${reviewId} ${commit.sha}`
      if (onHead.has(reviewId) || pendings.has(key)) continue
      const owed = pickedUnderReview(rootDir, picks, commit.sha, tip)
      if (owed !== false)
        pendings.set(key, { reviewId, commit, unknown: owed === true ? '' : owed })
    }
  }
  return { pendings: [...pendings.values()], closers }
}

/** Scans the history window for post-review obligations and reports which remain open (see the module header). */
export function scanPostReviewWindow(opts: ScanPostReviewsOptions): PostReviewScanResult {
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
      return done({
        ok: false,
        window: '(none)',
        ...empty,
        violations: [`${rootDir} is not a git repository; post-review scan fails closed`],
      })
    }
    return done({ ok: true, window: '(no commits)', ...empty, violations: [] })
  }
  const window = resolvePostReviewWindow(rootDir, opts)
  if ('error' in window)
    return done({ ok: false, window: '(unresolved)', ...empty, violations: [window.error] })

  let ledger: PostReviewLedger
  let picked: ReturnType<typeof readPickedObligations>
  try {
    ledger = readPostReviewLedger(rootDir, window.args)
    // A `--since` scan judges only the obligations registered in its own range.
    picked = opts.since
      ? { pendings: [], closers: ledger.closers }
      : readPickedObligations(rootDir, ledger)
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return done({
      ok: false,
      window: window.label,
      ...empty,
      violations: [`${err.message}; post-review scan fails closed`],
    })
  }
  const { malformed } = ledger
  const { closers } = picked
  const pendings = [...ledger.pendings.map(p => ({ ...p, unknown: '' })), ...picked.pendings]
  const corpus = pendings.some(p => closers.has(p.reviewId))
    ? readCorpusAt(rootDir, 'HEAD', false)
    : new Map()
  const open: PostReviewEntry[] = []
  const closed: PostReviewEntry[] = []
  for (const { reviewId, commit, unknown } of pendings) {
    const { closedBy, closeFailures } = resolvePostReviewClosure(
      rootDir,
      commit.sha,
      closers.get(reviewId) ?? [],
      corpus,
    )
    const entry: PostReviewEntry = {
      reviewId,
      commit: commit.sha,
      committedAt: new Date(commit.committedAtSec * 1000).toISOString(),
      ageHours: Math.max(0, Math.round(((nowMs / 1000 - commit.committedAtSec) / 3600) * 10) / 10),
      closed: closedBy !== null,
      closedBy: closedBy?.sha ?? null,
      closeFailures: closedBy
        ? []
        : [
            ...closeFailures,
            ...(unknown ? [`(none): cannot rule out a cherry-pick of its code: ${unknown}`] : []),
          ],
      supersession: { kind: 'none' },
    }
    ;(closedBy ? closed : open).push(entry)
  }
  const resolved = resolvePostReviewSupersessions({
    rootDir,
    open,
    closed,
    claims: ledger.supersessions,
  })
  return done({
    ok: resolved.open.length === 0,
    window: window.label,
    scannedCommits: ledger.commits.length,
    open: resolved.open,
    closed: resolved.closed,
    malformed,
    violations: [],
  })
}

export function formatPostReviewReport(result: PostReviewScanResult): string {
  const head = `check-kernel-review --pending [${result.window}; ${result.scannedCommits} commit(s)]`
  if (result.violations.length > 0)
    return [`${head}: FAIL`, ...result.violations.map(v => `  - ${v}`)].join('\n')
  const lines = [
    result.open.length === 0
      ? `${head}: PASS (0 open kernel post-reviews; ${result.closed.length} closed)`
      : `${head}: FAIL (${result.open.length} open kernel post-review(s) block default-ON flips and release cuts):`,
  ]
  for (const e of result.open) {
    lines.push(
      `  - OPEN ${e.reviewId} (commit ${e.commit.slice(0, 12)}, age ${e.ageHours}h${e.ageHours > 24 ? ', OVERDUE >24h' : ''})`,
    )
    if (e.supersession.kind === 'pending')
      lines.push(
        `      superseded by ${e.supersession.by.join(', ')} (${e.supersession.commit.slice(0, 12)}): open until that review closes`,
      )
    for (const f of e.closeFailures) lines.push(`      rejected closure ${f}`)
  }
  for (const e of result.closed) {
    const via =
      e.supersession.kind === 'closed' ? ` via superseding ${e.supersession.by.join(', ')}` : ''
    lines.push(
      `  - closed ${e.reviewId} (commit ${e.commit.slice(0, 12)} -> ${e.closedBy!.slice(0, 12)}${via})`,
    )
  }
  for (const m of result.malformed)
    lines.push(`  - warning: malformed trailer in ${m.commit.slice(0, 12)}: ${m.trailer}`)
  if (result.open.length > 0) {
    lines.push(
      '  Close each with a commit carrying "Closes-post-review: <review-id>" + "Reviewed-by: <model-id> <bypass-case-id>" (rejecting FP corpus case).',
    )
  }
  return lines.join('\n')
}

// ------------------------------------------------------------------------------------------------
// Range guard: a range must not re-open an accepted closure
// ------------------------------------------------------------------------------------------------

/** Corpus files a `--no-renames` range diff touched (a rename surfaces as a delete + an add). */
export interface CorpusRangeChanges {
  /** Present at base; deleted, modified, or type-changed in the range. */
  removedOrModified: readonly string[]
  added: readonly string[]
}

/** A post-review closure accepted at the range base that no longer closes the review at HEAD. */
export interface ReopenedPostReviewClosure {
  reviewId: string
  pendingCommit: string
  closingCommit: string
  /** `Reviewed-by:` negative-control cases that are rejecting FP corpus cases at base but deleted / renamed / flipped at HEAD. */
  removedCaseIds: string[]
}

const ereEscape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const ereAlternation = (ids: Iterable<string>): string => `(${[...ids].map(ereEscape).join('|')})`

/**
 * Case IDs that are rejecting FP cases at `baseRef` but not at HEAD, read from the touched corpus files only (ONE
 * `git cat-file --batch`). Exact because corpus IDs are unique (`lib/parity-case-index.ts` rejects duplicates): an
 * untouched file holds the same cases at base and HEAD. A base blob that cannot be read throws (fail closed); an
 * unreadable HEAD blob only adds lost IDs.
 */
function lostRejectingCaseIds(
  rootDir: string,
  baseRef: string,
  changes: CorpusRangeChanges,
): Set<string> {
  const before = changes.removedOrModified
  const after = [...changes.removedOrModified, ...changes.added]
  const texts = catFileBlobs(rootDir, [
    ...before.map(f => `${baseRef}:${f}`),
    ...after.map(f => `HEAD:${f}`),
  ])
  const missingBase = before.find((_, i) => texts[i] === null)
  if (missingBase)
    throw new GateGitReadError(
      ['cat-file', '--batch'],
      `${baseRef}:${missingBase} is not a readable blob`,
    )
  const stillRejecting = new Set<string>()
  for (const text of texts.slice(before.length)) {
    const c = parseCorpusCase(text)
    if (c?.rejectingFp) stillRejecting.add(c.id)
  }
  const lost = new Set<string>()
  for (const text of texts.slice(0, before.length)) {
    const c = parseCorpusCase(text)
    if (c?.rejectingFp && !stillRejecting.has(c.id)) lost.add(c.id)
  }
  return lost
}

/**
 * Range guard (merge-gate `--base` mode), diff-scoped: only a rejecting FP case the range deletes, renames away, or
 * flips can re-open a closure, so the history is read only for those case IDs. Every post-review whose closure at
 * `baseRef` cites a lost case (same closure rules as `--fail-on-pending`, over ALL of base's history: an accepted
 * closure stays citable after it leaves the backlog window) must still close at HEAD, through the base closers or a
 * new closure landed in `baseRef..HEAD`. Git read failures throw `GateGitReadError` (fail closed).
 */
export function findReopenedPostReviewClosures(
  rootDir: string,
  baseRef: string,
  changes: CorpusRangeChanges,
): ReopenedPostReviewClosure[] {
  if (changes.removedOrModified.length === 0) return []
  const lost = lostRejectingCaseIds(rootDir, baseRef, changes)
  if (lost.size === 0) return []
  // `--grep` only pre-selects candidates; `readPostReviewLedger` still reads trailers via `gitTrailerLines`.
  const citing = readPostReviewLedger(rootDir, [
    '--all-match',
    '-i',
    '-E',
    '--grep=^Closes-post-review:',
    `--grep=^Reviewed-by:.*${ereAlternation(lost)}`,
    baseRef,
  ])
  const citesLost = (c: ScannedCommit): boolean =>
    parseReviewedByTrailers(c.message).parsed.some(r => lost.has(r.bypassCaseId))
  const reviewIds = new Set(
    [...citing.closers].filter(([, cs]) => cs.some(citesLost)).map(([id]) => id),
  )
  if (reviewIds.size === 0) return []
  const expedited = [...reviewIds].some(id => id.startsWith('expedited-'))
    ? ['--grep=^Expedited-kernel-fix:']
    : []
  const base = readPostReviewLedger(rootDir, [
    '-i',
    '-E',
    `--grep=^(Post-review|Closes-post-review):.*${ereAlternation(reviewIds)}`,
    ...expedited,
    baseRef,
  ])
  const affected = base.pendings.filter(p => reviewIds.has(p.reviewId))
  if (affected.length === 0) return []
  const baseCorpus = readCorpusAt(rootDir, baseRef, true)
  const headCorpus = readCorpusAt(rootDir, 'HEAD', true)
  const range = readPostReviewLedger(rootDir, [`${baseRef}..HEAD`])
  const reopened: ReopenedPostReviewClosure[] = []
  for (const { reviewId, commit } of affected) {
    const baseClosers = base.closers.get(reviewId) ?? []
    const { closedBy } = resolvePostReviewClosure(rootDir, commit.sha, baseClosers, baseCorpus)
    if (!closedBy) continue
    const headCandidates = [...(range.closers.get(reviewId) ?? []), ...baseClosers]
    if (resolvePostReviewClosure(rootDir, commit.sha, headCandidates, headCorpus).closedBy) continue
    const removedCaseIds = parseReviewedByTrailers(closedBy.message)
      .parsed.map(r => r.bypassCaseId)
      .filter(
        id => baseCorpus.get(id)?.rejectingFp === true && headCorpus.get(id)?.rejectingFp !== true,
      )
    reopened.push({
      reviewId,
      pendingCommit: commit.sha,
      closingCommit: closedBy.sha,
      removedCaseIds,
    })
  }
  return reopened
}

/** One merge-gate violation per re-opened closure, naming the case id(s), the review id, and the closing commit. */
export function formatReopenedClosureViolation(r: ReopenedPostReviewClosure): string {
  const cases =
    r.removedCaseIds.length > 0
      ? r.removedCaseIds.map(id => `"${id}"`).join(', ')
      : '(cited case no longer valid)'
  return (
    `Corpus case ${cases} is cited by the accepted "Reviewed-by:" closure of kernel post-review "${r.reviewId}" ` +
    `(closing commit ${r.closingCommit.slice(0, 12)}, pending commit ${r.pendingCommit.slice(0, 12)}) and is deleted, renamed away, ` +
    `or no longer a rejecting FP case at HEAD. Restore the case, or land a new "Closes-post-review: ${r.reviewId}" ` +
    `+ "Reviewed-by: <model-id> <bypass-case-id>" closure citing a rejecting FP case in this range.`
  )
}
