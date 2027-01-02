/**
 * R3-05 kernel-review memoization (fail closed). A passing independent kernel review is recorded against a
 * kernel-diff fingerprint; a later chain run on the same branch whose fingerprint is byte-identical may
 * reuse it instead of re-spawning the reviewer (the caller still re-runs the check-kernel-review gates).
 *
 * Fingerprint = sha256 over, for every confirmation-kernel path (merge-base ∪ head ∪ current <base>-tip
 * `scripts/kernel-manifest.json`, ∪ the caller's gating kernel set, plus anything under `src/server/kernel/`)
 * that differs between merge-base(<base>, head) and head: (path, base mode, head mode, base blob, head blob,
 * current <base>-tip blob), plus all three manifest blob ids and the caller's sorted kernel set. Pure git
 * plumbing, no text normalization: one byte of any touched kernel file, any of the manifests (including a
 * <base>-tip manifest that newly lists a path the branch touched), an added/removed kernel path, or a kernel
 * blob moved on <base> all change it.
 *
 * Cross-branch reuse (`lookupKernelHashReuse`, e.g. an `-r2` retry): a PASS also records a branch-independent
 * `kernelDiffHash` (kernel-lane + parity-pin entries, see `kernelDiffHash`) with its reviewer model and session; a later
 * branch with the identical hash, an admitted reviewer model and a PASS younger than KERNEL_REVIEW_HASH_REUSE_TTL_MS
 * reuses it. `KOVO_FORCE_KERNEL_REVIEW=1` makes every lookup a miss.
 *
 * Memo: `<gate state dir>/kernel-review-memo.jsonl` (lib/kovo-state-dir.mts) (mode 600). Any git error or an
 * unreadable memo is a miss (fresh review); malformed lines can never match and are counted, not trusted.
 * Retention: once the memo holds more than MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS lines, a record append rewrites
 * it (tmp + rename) to the newest valid records and logs `KERNEL_REVIEW_MEMO_PRUNED`. Dropping a record (including
 * one appended concurrently during the rewrite) only turns a later lookup into a miss, i.e. a fresh review.
 */
import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export const KERNEL_REVIEW_MEMO_FILE = 'kernel-review-memo.jsonl'
const MANIFEST_REL = 'scripts/kernel-manifest.json'
/** Kernel-lane directory: fingerprinted even when the manifest does not (yet) list a file there. */
const KERNEL_DIR_PREFIX = 'src/server/kernel/'
const FINGERPRINT_VERSION = 'kernel-review-memo/v2'
const KERNEL_HASH_VERSION = 'kernel-review-hash/v1'
/** Parity pins a reviewer adds/edits: their bytes are bound into `kernelDiffHash`; a removal never reuses. */
const PARITY_PIN_PREFIXES = ['tests/parity/corpus/', 'tests/parity/pin-signatures/'] as const
const PARITY_PIN_HARNESS = 'tests/kernel-parity-pin.test.ts'
const isParityPin = (path: string): boolean =>
  path === PARITY_PIN_HARNESS || PARITY_PIN_PREFIXES.some(prefix => path.startsWith(prefix))
/** `KOVO_FORCE_KERNEL_REVIEW=1`: every memo lookup misses (a fresh R3-05 review always runs). */
export const FORCE_KERNEL_REVIEW_ENV = 'KOVO_FORCE_KERNEL_REVIEW'
/**
 * Age bound of a cross-branch `kernelDiffHash` reuse (operator stream vel-b-r305-kernel-hash-reuse: 24h). An older,
 * future-dated or undated PASS only turns a reuse into a fresh review; same-branch fingerprint hits are unaffected.
 */
// kovo-cap: physical:KERNEL_REVIEW_HASH_REUSE_TTL
export const KERNEL_REVIEW_HASH_REUSE_TTL_MS = 24 * 60 * 60 * 1000
/** Memo lines kept after compaction (newest first; operator-approved disk bound, BL-R3-SCRIPTS-B / K-22). */
// kovo-cap: physical:KERNEL_REVIEW_MEMO_RETAINED_RECORDS
export const MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS = 256
/**
 * Delta re-review budget (operator decision KERNEL-REFACTOR-SPEED: c): a retry review after a verified ancestor
 * `pass=full` may run as a focused `pass=delta` only while `priorReviewedHead..HEAD` changes at most this many
 * confirmation-kernel-lane lines (added + deleted, `git diff --numstat`); above it, or on any unreadable /
 * binary kernel diff, the retry fails closed to `pass=full`.
 */
// kovo-cap: physical:KERNEL_REVIEW_DELTA_KERNEL_LINES
export const MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES = 50

type SpawnResult = { readonly status: number | null; readonly stdout?: unknown }
export type MemoSpawnSync = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8'; maxBuffer: number },
) => SpawnResult
export type MemoEnv = Readonly<Record<string, string | undefined>>
/** Which review pass a memo record attests (pre-delta records carry no `pass`: every one was a full pass). */
export type KernelReviewMemoPass =
  | { readonly pass: 'full' }
  | { readonly pass: 'delta'; readonly priorFullReviewHead: string; readonly range: string }
/**
 * Cross-branch reuse attestation of a PASS (null on pre-hash records and on passes whose hash could not be computed):
 * the branch-independent `kernelDiffHash`, the reviewer model that passed it, its host-recorded reviewer session
 * range `from..to` and the session wall time (the `saved_ms` a reuse reports).
 */
export type KernelHashAttestation = {
  readonly kernelDiffHash: string
  readonly reviewerModel: string
  readonly reviewSession: string
  readonly reviewMs: number
}
type KernelReviewMemoBase = {
  readonly fingerprint: string
  readonly branch: string
  readonly headSha: string
  readonly reviewerId: string
  readonly ts: string
  readonly kernelHash: KernelHashAttestation | null
}
export type KernelReviewMemoRecord = KernelReviewMemoBase & KernelReviewMemoPass
export type KernelDiffFingerprint =
  | {
      readonly ok: true
      readonly fingerprint: string
      readonly headSha: string
      readonly mergeBase: string
    }
  | { readonly ok: false; readonly reason: string }
export type MemoLookup =
  | { readonly kind: 'hit'; readonly record: KernelReviewMemoRecord }
  | { readonly kind: 'miss'; readonly reason: string }
export type KernelDiffHash =
  | { readonly ok: true; readonly hash: string; readonly headSha: string }
  | { readonly ok: false; readonly reason: string }
/** What a PASS attests for cross-branch reuse; `unattested` = no host-recorded reviewer session (never reusable). */
export type KernelHashRecordInput =
  | { readonly kind: 'unattested' }
  | {
      readonly kind: 'attest'
      readonly worktree: string
      readonly reviewerModel: string
      readonly reviewSession: string
      readonly reviewMs: number
    }
/** Reuse policy of the current chain: its worktree, the reviewer models its review policy admits, and the clock. */
export type KernelHashReusePolicy = {
  readonly worktree: string
  readonly reviewerModels: readonly string[]
  readonly nowMs: number
}
export type KernelHashReuse =
  | {
      readonly kind: 'hit'
      readonly hash: string
      readonly record: KernelReviewMemoRecord
      readonly attestation: KernelHashAttestation
    }
  | { readonly kind: 'miss'; readonly reason: string }
export type MemoRecordResult =
  | {
      readonly kind: 'recorded'
      readonly record: KernelReviewMemoRecord
      readonly hash: KernelDiffHash
    }
  | { readonly kind: 'skipped'; readonly reason: string }
type MemoCtx = {
  readonly repoRoot: string
  readonly branch: string
  readonly base: string
  readonly env: MemoEnv
  readonly spawnSync: MemoSpawnSync
  /** The kernel set the caller gates on (its loaded manifest); always unioned in and hashed. */
  readonly kernel: ReadonlySet<string>
}

export function kernelReviewMemoPath(env: MemoEnv): string {
  return join(resolveKovoStatePath('gate', env), KERNEL_REVIEW_MEMO_FILE)
}

type Git = (args: string[]) => string | null
function gitIn(repoRoot: string, spawnSync: MemoSpawnSync): Git {
  return args => {
    const r = spawnSync('git', ['-C', repoRoot, ...args], {
      encoding: 'utf8',
      maxBuffer: 256 << 20,
    })
    return r.status === 0 ? String(r.stdout ?? '') : null
  }
}

function manifestFiles(git: Git, blob: string): readonly string[] | null {
  const text = git(['cat-file', 'blob', blob])
  if (text === null) return null
  try {
    const files: unknown = JSON.parse(text)?.files
    if (!Array.isArray(files) || files.length === 0) return null
    return files.every(f => typeof f === 'string') ? files : null
  } catch {
    return null // corrupt manifest: no fingerprint, fresh review
  }
}

/** `git diff --raw -z --no-renames` entries: path -> "srcmode dstmode srcblob dstblob status". */
function parseRawDiffZ(out: string): Map<string, string> {
  const tokens = out.split('\0')
  const entries = new Map<string, string>()
  for (let i = 0; i + 1 < tokens.length; i += 2) {
    const meta = tokens[i]!
    if (!meta.startsWith(':')) break
    entries.set(tokens[i + 1]!, meta.slice(1))
  }
  return entries
}

/** `git ls-tree -r -z` -> path -> blob id. */
function parseLsTreeZ(out: string): Map<string, string> {
  const blobs = new Map<string, string>()
  for (const rec of out.split('\0')) {
    const tab = rec.indexOf('\t')
    if (tab < 0) continue
    const [, , oid] = rec.slice(0, tab).split(' ')
    if (oid) blobs.set(rec.slice(tab + 1), oid)
  }
  return blobs
}

type DiffInputs =
  | {
      readonly ok: true
      readonly headSha: string
      readonly mergeBase: string
      /** Manifest blob ids at merge-base, head and the current <base> tip. */
      readonly manifests: readonly [string, string, string]
      /** Manifest file lists at merge-base, head and the current <base> tip. */
      readonly lists: readonly [ReadonlySet<string>, ReadonlySet<string>, ReadonlySet<string>]
      readonly callerKernel: readonly string[]
      readonly kernel: ReadonlySet<string>
      /** merge-base..head `--raw` entries: path -> "srcmode dstmode srcblob dstblob status". */
      readonly diff: ReadonlyMap<string, string>
      readonly tipBlobs: ReadonlyMap<string, string>
    }
  | { readonly ok: false; readonly reason: string }

/** The git facts both memo keys hash (fail closed: any git error / missing or corrupt manifest is `ok: false`). */
function kernelDiffInputs(ctx: MemoCtx): DiffInputs {
  const git = gitIn(ctx.repoRoot, ctx.spawnSync)
  const fail = (reason: string): DiffInputs => ({ ok: false, reason })
  const headSha = git(['rev-parse', '--verify', '--quiet', `${ctx.branch}^{commit}`])?.trim()
  const baseSha = git(['rev-parse', '--verify', '--quiet', `${ctx.base}^{commit}`])?.trim()
  if (!headSha || !baseSha) return fail(`cannot resolve ${ctx.base} / ${ctx.branch}`)
  const mergeBase = git(['merge-base', baseSha, headSha])?.trim()
  if (!mergeBase) return fail(`no merge-base ${ctx.base}...${ctx.branch}`)
  const manifestBlob = (rev: string) =>
    git(['rev-parse', '--verify', '--quiet', `${rev}:${MANIFEST_REL}`])?.trim() || null
  const mBase = manifestBlob(mergeBase)
  const mHead = manifestBlob(headSha)
  const mTip = manifestBlob(baseSha)
  if (!mBase || !mHead || !mTip)
    return fail(`${MANIFEST_REL} missing at merge-base, head or ${ctx.base} tip`)
  const baseFiles = manifestFiles(git, mBase)
  const headFiles = manifestFiles(git, mHead)
  const tipFiles = manifestFiles(git, mTip)
  if (!baseFiles || !headFiles || !tipFiles)
    return fail(`${MANIFEST_REL} unreadable at merge-base, head or ${ctx.base} tip`)
  if (ctx.kernel.size === 0) return fail('caller kernel set is empty')
  const callerKernel = [...ctx.kernel].sort()
  const kernel = new Set([...baseFiles, ...headFiles, ...tipFiles, ...callerKernel])
  const raw = git([
    'diff',
    '--raw',
    '-z',
    '--no-abbrev',
    '--no-renames',
    '--no-ext-diff',
    mergeBase,
    headSha,
  ])
  const tip = git(['ls-tree', '-r', '-z', '--full-tree', baseSha])
  if (raw === null || tip === null) return fail('git diff / ls-tree failed')
  return {
    ok: true,
    headSha,
    mergeBase,
    manifests: [mBase, mHead, mTip],
    lists: [new Set(baseFiles), new Set(headFiles), new Set(tipFiles)],
    callerKernel,
    kernel,
    diff: parseRawDiffZ(raw),
    tipBlobs: parseLsTreeZ(tip),
  }
}

export function kernelDiffFingerprint(ctx: MemoCtx): KernelDiffFingerprint {
  const inputs = kernelDiffInputs(ctx)
  if (!inputs.ok) return inputs
  const { kernel, tipBlobs, headSha, mergeBase } = inputs
  const lines = [...inputs.diff]
    .filter(([path]) => kernel.has(path) || path.startsWith(KERNEL_DIR_PREFIX))
    .map(([path, meta]) => `${path}\t${meta}\t${tipBlobs.get(path) ?? 'absent'}`)
    .sort()
  const hash = createHash('sha256')
  const manifests = `${MANIFEST_REL}\t${inputs.manifests.join('\t')}`
  const callerSet = `caller-kernel\t${JSON.stringify(inputs.callerKernel)}`
  for (const l of [FINGERPRINT_VERSION, manifests, callerSet, ...lines]) hash.update(`${l}\n`)
  return { ok: true, fingerprint: hash.digest('hex'), headSha, mergeBase }
}

/**
 * Branch-independent R3-05 key: sha256 over every merge-base..head entry that is confirmation-kernel lane (any of the
 * three manifests, the caller set, `src/server/kernel/**`, the manifest itself) or a parity pin
 * (`tests/parity/{corpus,pin-signatures}/**`, the parity-pin harness): path, both modes, base + head blob, status, the
 * current <base>-tip blob, and the path's membership in the merge-base / head / tip manifests. Whole-manifest blobs
 * are NOT hashed (main moves the manifest hourly, unrelated entries do not change the reviewed diff); any branch edit
 * to the manifest is its own hashed entry. Fails closed on any git error, a caller kernel path no manifest lists, a
 * worktree whose HEAD is not the branch head, an uncommitted / untracked kernel-lane or parity-pin path in it, or a
 * removed parity pin.
 */
export function kernelDiffHash(ctx: MemoCtx, worktree: string): KernelDiffHash {
  const fail = (reason: string): KernelDiffHash => ({ ok: false, reason })
  const inputs = kernelDiffInputs(ctx)
  if (!inputs.ok) return inputs
  const { kernel, lists, diff, tipBlobs, headSha } = inputs
  const unlisted = inputs.callerKernel.filter(p => !lists.some(l => l.has(p)))
  if (unlisted.length) return fail(`manifest mismatch: caller kernel lists ${unlisted.join(',')}`)
  const lane = (p: string) => kernel.has(p) || p === MANIFEST_REL || p.startsWith(KERNEL_DIR_PREFIX)
  const wt = gitIn(worktree, ctx.spawnSync)
  const wtHead = wt(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'])?.trim()
  if (wtHead !== headSha) return fail(`worktree HEAD ${wtHead || 'unresolved'} is not ${headSha}`)
  const status = wt(['status', '--porcelain=v1', '-z', '--untracked-files=all', '--no-renames'])
  if (status === null) return fail(`git status failed in ${worktree}`)
  const dirty = status
    .split('\0')
    .map(rec => rec.slice(3))
    .filter(p => p && (lane(p) || isParityPin(p)))
  if (dirty.length) return fail(`uncommitted/untracked kernel-lane path(s): ${dirty.join(',')}`)
  const entries = [...diff].filter(([p]) => lane(p) || isParityPin(p))
  const removed = entries.filter(([p, meta]) => isParityPin(p) && meta.split(' ')[4] === 'D')
  if (removed.length) return fail(`parity pin removed: ${removed.map(([p]) => p).join(',')}`)
  const member = (p: string) => lists.map(l => (l.has(p) ? '1' : '0')).join('')
  const lines = entries
    .map(([p, meta]) => `${p}\t${meta}\t${tipBlobs.get(p) ?? 'absent'}\t${member(p)}`)
    .sort()
  const hash = createHash('sha256')
  for (const l of [KERNEL_HASH_VERSION, ...lines]) hash.update(`${l}\n`)
  return { ok: true, hash: hash.digest('hex'), headSha }
}

function parseAttestation(v: unknown): KernelHashAttestation | null | undefined {
  if (v === undefined || v === null) return null
  const { kernelDiffHash, reviewerModel, reviewSession, reviewMs } = v as Record<string, unknown>
  const strs = [kernelDiffHash, reviewerModel, reviewSession]
  if (!strs.every(s => typeof s === 'string' && s.length > 0)) return undefined
  if (typeof reviewMs !== 'number' || !Number.isSafeInteger(reviewMs) || reviewMs < 0)
    return undefined
  return { kernelDiffHash, reviewerModel, reviewSession, reviewMs } as KernelHashAttestation
}

function parseRecord(line: string): KernelReviewMemoRecord | null {
  try {
    const v = JSON.parse(line) as Record<string, unknown>
    const { fingerprint, branch, headSha, reviewerId, ts, pass, priorFullReviewHead, range } = v
    const strs = [fingerprint, branch, headSha, reviewerId, ts]
    if (!strs.every(s => typeof s === 'string' && s.length > 0)) return null
    const kernelHash = parseAttestation(v.kernelHash)
    if (kernelHash === undefined) return null // a malformed attestation never matches
    const base = {
      fingerprint,
      branch,
      headSha,
      reviewerId,
      ts,
      kernelHash,
    } as KernelReviewMemoBase
    if (pass === undefined || pass === 'full') return { ...base, pass: 'full' }
    if (pass !== 'delta' || typeof priorFullReviewHead !== 'string' || typeof range !== 'string')
      return null
    if (range !== `${priorFullReviewHead}..${headSha}`) return null
    return { ...base, pass, priorFullReviewHead, range }
  } catch {
    return null
  }
}

type MemoRead =
  | {
      readonly kind: 'ok'
      readonly records: readonly KernelReviewMemoRecord[]
      readonly malformed: number
    }
  | { readonly kind: 'unreadable'; readonly reason: string }
function readMemo(path: string): MemoRead {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    return {
      kind: 'unreadable',
      reason: `memo unreadable: ${(err as NodeJS.ErrnoException).code ?? err}`,
    }
  }
  const lines = text.split('\n').filter(l => l.trim())
  const records = lines.map(parseRecord).filter(r => r !== null)
  return { kind: 'ok', records, malformed: lines.length - records.length }
}

const forced = (env: MemoEnv) =>
  env[FORCE_KERNEL_REVIEW_ENV] === '1' ? `${FORCE_KERNEL_REVIEW_ENV}=1` : null

/** A memo hit needs an exact (fingerprint, branch) match against the CURRENT head vs CURRENT base. */
export function lookupKernelReviewMemo(ctx: MemoCtx): MemoLookup {
  const force = forced(ctx.env)
  if (force) return { kind: 'miss', reason: force }
  const fp = kernelDiffFingerprint(ctx)
  if (!fp.ok) return { kind: 'miss', reason: fp.reason }
  const memo = readMemo(kernelReviewMemoPath(ctx.env))
  if (memo.kind === 'unreadable') return { kind: 'miss', reason: memo.reason }
  const record = memo.records.findLast(
    r => r.fingerprint === fp.fingerprint && r.branch === ctx.branch,
  )
  if (record) return { kind: 'hit', record }
  const corrupt = memo.malformed ? ` (${memo.malformed} malformed memo line(s) ignored)` : ''
  return {
    kind: 'miss',
    reason: `no memo for fingerprint ${fp.fingerprint.slice(0, 12)}${corrupt}`,
  }
}

/**
 * Cross-branch reuse (e.g. an `-r2` retry of a passed branch): the newest PASS whose attested `kernelDiffHash` equals
 * the current one, from a reviewer model `policy.reviewerModels` admits, at most KERNEL_REVIEW_HASH_REUSE_TTL_MS old.
 * Everything else (force env, hash failure, unreadable memo, expired / other-family record) is a miss.
 */
export function lookupKernelHashReuse(
  ctx: MemoCtx,
  policy: KernelHashReusePolicy,
): KernelHashReuse {
  const miss = (reason: string): KernelHashReuse => ({ kind: 'miss', reason })
  const force = forced(ctx.env)
  if (force) return miss(force)
  const h = kernelDiffHash(ctx, policy.worktree)
  if (!h.ok) return miss(h.reason)
  const memo = readMemo(kernelReviewMemoPath(ctx.env))
  if (memo.kind === 'unreadable') return miss(memo.reason)
  const same = memo.records.flatMap(record =>
    record.kernelHash?.kernelDiffHash === h.hash
      ? [{ record, attestation: record.kernelHash }]
      : [],
  )
  const reusable = same.findLast(({ record, attestation }) => {
    const age = policy.nowMs - Date.parse(record.ts)
    const fresh = Number.isFinite(age) && age >= 0 && age <= KERNEL_REVIEW_HASH_REUSE_TTL_MS
    return fresh && policy.reviewerModels.includes(attestation.reviewerModel)
  })
  if (reusable) return { kind: 'hit', hash: h.hash, ...reusable }
  const tag = `kernel hash ${h.hash.slice(0, 12)}`
  return miss(
    same.length
      ? `${same.length} PASS(es) for ${tag} expired or outside reviewer policy`
      : `no PASS for ${tag}`,
  )
}

/** Latest `Reviewed-by:` trailer value in merge-base..head (the reviewer that passed this diff). */
function latestReviewedBy(git: Git, mergeBase: string, headSha: string): string | null {
  const out = git(['log', ...COMMIT_BODY_LOG_ARGS, `${mergeBase}..${headSha}`])
  const commits = out === null ? null : parseCommitTrailerLog(out, 'Reviewed-by')
  return commits?.flatMap(c => c.values).find(Boolean) ?? null
}

type MemoWarn = (line: string) => void
const stderrWarn: MemoWarn = line => {
  process.stderr.write(`${line}\n`)
}

/**
 * Rewrite the memo to its newest MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS valid records once it holds more lines
 * than that (malformed lines are dropped too). Logs the truncation; a failed rewrite is logged and leaves the
 * memo as it was (the record append already succeeded).
 */
function compactMemo(path: string, warn: MemoWarn): void {
  const memo = readMemo(path)
  if (memo.kind === 'unreadable')
    return warn(`[kovo-dispatch] KERNEL_REVIEW_MEMO_PRUNE_FAILED (${memo.reason})`)
  const total = memo.records.length + memo.malformed
  if (total <= MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS) return
  const kept = memo.records.slice(-MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS)
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmp, kept.map(r => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    return warn(
      `[kovo-dispatch] KERNEL_REVIEW_MEMO_PRUNE_FAILED path=${path} error=${(err as Error).message}`,
    )
  }
  warn(
    `[kovo-dispatch] KERNEL_REVIEW_MEMO_PRUNED path=${path} dropped=${total - kept.length} ` +
      `malformed=${memo.malformed} retained=${kept.length} max=${MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS}`,
  )
}

/** Record a KERNEL_REVIEW_PASS; only a concrete `Reviewed-by:` review of exactly `reviewedHead` is memoized. */
export function recordKernelReviewPass(
  ctx: MemoCtx,
  reviewedHead: string,
  now: () => Date = () => new Date(),
  warn: MemoWarn = stderrWarn,
  review: KernelReviewMemoPass = { pass: 'full' },
  attest: KernelHashRecordInput = { kind: 'unattested' },
): MemoRecordResult {
  const fp = kernelDiffFingerprint(ctx)
  if (!fp.ok) return { kind: 'skipped', reason: fp.reason }
  if (fp.headSha !== reviewedHead)
    return { kind: 'skipped', reason: `head moved past the reviewed ${reviewedHead}` }
  const reviewerId = latestReviewedBy(gitIn(ctx.repoRoot, ctx.spawnSync), fp.mergeBase, fp.headSha)
  if (!reviewerId) return { kind: 'skipped', reason: 'no Reviewed-by trailer in range' }
  if (review.pass === 'delta' && review.range !== `${review.priorFullReviewHead}..${fp.headSha}`)
    return { kind: 'skipped', reason: `delta range ${review.range} does not end at ${fp.headSha}` }
  const hash: KernelDiffHash =
    attest.kind === 'unattested'
      ? { ok: false, reason: 'no reviewer session to attest' }
      : kernelDiffHash(ctx, attest.worktree)
  // The hash must bind the very head the fingerprint (and so the review) covered.
  const bound = hash.ok && hash.headSha === fp.headSha && attest.kind === 'attest'
  const kernelHash: KernelHashAttestation | null = bound
    ? {
        kernelDiffHash: hash.hash,
        reviewerModel: attest.reviewerModel,
        reviewSession: attest.reviewSession,
        reviewMs: attest.reviewMs,
      }
    : null
  const record: KernelReviewMemoRecord = {
    fingerprint: fp.fingerprint,
    branch: ctx.branch,
    headSha: fp.headSha,
    reviewerId,
    ts: now().toISOString(),
    kernelHash,
    ...review,
  }
  const path = kernelReviewMemoPath(ctx.env)
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    appendFileSync(path, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  } catch (err) {
    return { kind: 'skipped', reason: `memo write failed: ${(err as Error).message}` }
  }
  compactMemo(path, warn)
  const recordedHash: KernelDiffHash =
    hash.ok && !bound ? { ok: false, reason: `head moved to ${hash.headSha}` } : hash
  return { kind: 'recorded', record, hash: recordedHash }
}

export type KernelDeltaLines =
  | { readonly ok: true; readonly lines: number }
  | { readonly ok: false; readonly reason: string }

/**
 * Confirmation-kernel-lane lines (added + deleted) changed in `from..to`: `kernel` entries, `src/server/kernel/**`
 * and the manifest itself. A binary kernel-lane entry or any git failure is `ok: false` (the caller fails closed).
 */
export function kernelDeltaLineCount(
  ctx: Pick<MemoCtx, 'repoRoot' | 'spawnSync' | 'kernel'>,
  from: string,
  to: string,
): KernelDeltaLines {
  const out = gitIn(
    ctx.repoRoot,
    ctx.spawnSync,
  )(['diff', '--numstat', '-z', '--no-renames', '--no-ext-diff', from, to])
  if (out === null) return { ok: false, reason: `git diff --numstat ${from}..${to} failed` }
  let lines = 0
  for (const rec of out.split('\0')) {
    const [added, deleted, path] = rec.split('\t')
    if (path === undefined) continue
    const lane = ctx.kernel.has(path) || path === MANIFEST_REL || path.startsWith(KERNEL_DIR_PREFIX)
    if (!lane) continue
    const n = Number(added) + Number(deleted)
    if (!Number.isSafeInteger(n)) return { ok: false, reason: `binary kernel-lane diff: ${path}` }
    lines += n
  }
  return { ok: true, lines }
}
