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
 * Memo: `${KOVO_GATE_STATE_DIR:-~/.config/kovo}/kernel-review-memo.jsonl` (mode 600). Any git error or an
 * unreadable memo is a miss (fresh review); malformed lines can never match and are counted, not trusted.
 * Retention: once the memo holds more than MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS lines, a record append rewrites
 * it (tmp + rename) to the newest valid records and logs `KERNEL_REVIEW_MEMO_PRUNED`. Dropping a record (including
 * one appended concurrently during the rewrite) only turns a later lookup into a miss, i.e. a fresh review.
 */
import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'

export const KERNEL_REVIEW_MEMO_FILE = 'kernel-review-memo.jsonl'
const MANIFEST_REL = 'scripts/kernel-manifest.json'
/** Kernel-lane directory: fingerprinted even when the manifest does not (yet) list a file there. */
const KERNEL_DIR_PREFIX = 'src/server/kernel/'
const FINGERPRINT_VERSION = 'kernel-review-memo/v2'
/** Memo lines kept after compaction (newest first; operator-approved disk bound, BL-R3-SCRIPTS-B / K-22). */
// kovo-cap: physical:KERNEL_REVIEW_MEMO_RETAINED_RECORDS
export const MAX_RETAINED_KERNEL_REVIEW_MEMO_RECORDS = 256

type SpawnResult = { readonly status: number | null; readonly stdout?: unknown }
export type MemoSpawnSync = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8'; maxBuffer: number },
) => SpawnResult
export type MemoEnv = Readonly<Record<string, string | undefined>>
export type KernelReviewMemoRecord = {
  readonly fingerprint: string
  readonly branch: string
  readonly headSha: string
  readonly reviewerId: string
  readonly ts: string
}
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
export type MemoRecordResult =
  | { readonly kind: 'recorded'; readonly record: KernelReviewMemoRecord }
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
  const dir = env.KOVO_GATE_STATE_DIR || join(env.HOME || homedir(), '.config', 'kovo')
  return join(dir, KERNEL_REVIEW_MEMO_FILE)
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

export function kernelDiffFingerprint(ctx: MemoCtx): KernelDiffFingerprint {
  const git = gitIn(ctx.repoRoot, ctx.spawnSync)
  const fail = (reason: string): KernelDiffFingerprint => ({ ok: false, reason })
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
  const tipBlobs = parseLsTreeZ(tip)
  const lines = [...parseRawDiffZ(raw)]
    .filter(([path]) => kernel.has(path) || path.startsWith(KERNEL_DIR_PREFIX))
    .map(([path, meta]) => `${path}\t${meta}\t${tipBlobs.get(path) ?? 'absent'}`)
    .sort()
  const hash = createHash('sha256')
  const manifests = `${MANIFEST_REL}\t${mBase}\t${mHead}\t${mTip}`
  const callerSet = `caller-kernel\t${JSON.stringify(callerKernel)}`
  for (const l of [FINGERPRINT_VERSION, manifests, callerSet, ...lines]) hash.update(`${l}\n`)
  return { ok: true, fingerprint: hash.digest('hex'), headSha, mergeBase }
}

function parseRecord(line: string): KernelReviewMemoRecord | null {
  try {
    const v = JSON.parse(line) as Partial<Record<keyof KernelReviewMemoRecord, unknown>>
    const { fingerprint, branch, headSha, reviewerId, ts } = v
    const strs = [fingerprint, branch, headSha, reviewerId, ts]
    if (!strs.every(s => typeof s === 'string' && s.length > 0)) return null
    return { fingerprint, branch, headSha, reviewerId, ts } as KernelReviewMemoRecord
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

/** A memo hit needs an exact (fingerprint, branch) match against the CURRENT head vs CURRENT base. */
export function lookupKernelReviewMemo(ctx: MemoCtx): MemoLookup {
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

/** Record a KERNEL_REVIEW_PASS; only a concrete `Reviewed-by:` review is memoized. */
export function recordKernelReviewPass(
  ctx: MemoCtx,
  now: () => Date = () => new Date(),
  warn: MemoWarn = stderrWarn,
): MemoRecordResult {
  const fp = kernelDiffFingerprint(ctx)
  if (!fp.ok) return { kind: 'skipped', reason: fp.reason }
  const reviewerId = latestReviewedBy(gitIn(ctx.repoRoot, ctx.spawnSync), fp.mergeBase, fp.headSha)
  if (!reviewerId) return { kind: 'skipped', reason: 'no Reviewed-by trailer in range' }
  const record: KernelReviewMemoRecord = {
    fingerprint: fp.fingerprint,
    branch: ctx.branch,
    headSha: fp.headSha,
    reviewerId,
    ts: now().toISOString(),
  }
  const path = kernelReviewMemoPath(ctx.env)
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    appendFileSync(path, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  } catch (err) {
    return { kind: 'skipped', reason: `memo write failed: ${(err as Error).message}` }
  }
  compactMemo(path, warn)
  return { kind: 'recorded', record }
}
