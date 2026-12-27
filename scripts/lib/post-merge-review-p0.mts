/**
 * Finding-scoped lease + base alignment for post-merge P0 fix-forward dispatches (P0-DISPATCH-LEASE-ROOT-CAUSE).
 *
 * A P0 fix-forward used to run lease-less (`kovo-dispatch --stream ... --prompt-file ...` has no `--lease`), so a
 * repair could rewrite unrelated files with stale content and land them. Every P0 dispatch now carries a lease
 * derived only from the ledgered findings it owns, delivered as a one-node `--dag` manifest — the dispatcher's only
 * input whose `lease` the S-P1-01 landing gate (`landWithLeaseGate`) enforces before the branch enters the train:
 *
 *   - each finding's repo-relative `file` (the reviewed target),
 *   - its sibling tests `tests/**\/<stem>*.test.*` (regression tests for the fix),
 *   - for a confirmation-kernel file, the R3-05 lane set: reject lattice, refuted reject codes, and the P0's OWN
 *     parity pin pair: corpus case `tests/parity/corpus/*-<token>-fp.json` (`p0CorpusPinPattern`, the reviewer's
 *     rejecting negative-control case) plus its FP signature pin `tests/parity/pin-signatures/*-<token>-fp.json`
 *     (`p0PinSignaturePattern`: `tests/kernel-parity-pin.test.ts` fails on an FP corpus case without one). Never the
 *     whole corpus or pin-signatures directory: the lease queue would park the P0 behind any job holding any pin file;
 *     equal-length distinct suffixes are disjoint under `leaseGlobsOverlap`. The same token names the P0's own clean-twin
 *     mutator family and its test (`p0MutatorFamilyPattern`, `p0MutatorTestPattern`): pre-enqueue refuses a kernel P0 fix
 *     that teaches the fuzzer nothing (pre-enqueue-clean-twin-fuzz.mts).
 *
 * Fail closed: a finding whose file is empty, absolute, escapes the repo, or carries glob metacharacters (which
 * would widen the lease) yields `refused`; the caller ledgers the P0 unowned instead of dispatching unleased.
 *
 * Base alignment: kovo-dispatch branches every job from its cwd's `HEAD`. A P0 dispatch therefore runs only when the
 * repo's `HEAD` is exactly the local `main` tip (the merge train's landing ref); a detached or lagging checkout would
 * hand the worker stale files to "fix", so it is refused, never silently used as the base.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve, sep } from 'node:path'
import { isAutofixOwnedLeasePath } from './dispatch-lease-rules.mts'

export type P0LeasePlan = { kind: 'leased'; lease: string[] } | { kind: 'refused'; reason: string }
export type P0BaseAlignment = { kind: 'aligned'; sha: string } | { kind: 'refused'; reason: string }

/**
 * Files the R3-05 kernel lane may touch alongside a kernel-manifest file (see .agents/rules/r3-05-kernel-review.md).
 * Never `scripts/kernel-manifest.json` itself: ENQUEUE_AUTOFIX and the merge train regenerate it, a DAG lease naming it
 * is refused (dispatch-lease-rules.mts `autofixOwnedLeaseRefusal`), and the kernel opt-in admits it as a companion.
 */
export const P0_KERNEL_LANE_LEASE: readonly string[] = [
  'src/server/verify/leads/reject-lattice.ts',
  'src/server/verify/leads/refuted-reject-codes.ts',
]

/** `pmr-<12 hex>` (post-merge-review.mts `findingId`); R3-05 rows are free-form (`kernel-<review id>-p0-<n>`). */
const PMR_ID_RE = /^pmr-([0-9a-f]{12})$/

/**
 * The one corpus file-name pattern a kernel P0 fix-forward may create: `tests/parity/corpus/*-<token>-fp.json`, where
 * `<token>` is 12 hex chars (a `pmr-` id's own hash, else sha256 of the lead id). Any case-id prefix stays free
 * (prefixes route cases), `-fp.json` keeps the corpus naming convention, and a fixed-length hex suffix never
 * intersects another P0's pattern (distinct equal-length suffixes) nor an unrelated literal corpus file.
 */
export function p0CorpusPinPattern(leadId: string): string {
  return `tests/parity/corpus/*-${p0PinToken(leadId)}-fp.json`
}

/**
 * The FP signature pin beside that corpus case: `tests/parity/pin-signatures/<case id>.json` (`{ id, signature }`,
 * one file per case), so the same `*-<token>-fp.json` file-name pattern under the per-case pin directory.
 */
export function p0PinSignaturePattern(leadId: string): string {
  return `tests/parity/pin-signatures/*-${p0PinToken(leadId)}-fp.json`
}

/** The clean-twin mutator family a kernel P0 fix adds (auto-discovered by file name, so no registry edit). */
export function p0MutatorFamilyPattern(leadId: string): string {
  return `scripts/lib/clean-twin-mutators-r305-*-${p0PinToken(leadId)}.mts`
}

/** That family's own fast test. */
export function p0MutatorTestPattern(leadId: string): string {
  return `tests/clean-twin-*-${p0PinToken(leadId)}.test.ts`
}

const p0PinToken = (leadId: string): string =>
  PMR_ID_RE.exec(leadId)?.[1] ?? createHash('sha256').update(leadId).digest('hex').slice(0, 12)

/** The R3-05 kernel lane for one P0: the shared lane files + that P0's own pin pair and mutator family patterns. */
const p0KernelLane = (leadId: string): string[] => [
  ...P0_KERNEL_LANE_LEASE,
  p0CorpusPinPattern(leadId),
  p0PinSignaturePattern(leadId),
  p0MutatorFamilyPattern(leadId),
  p0MutatorTestPattern(leadId),
]

const GLOB_META_RE = /[*?[\]{}!\\,]/
const ESCAPE_RE = /(^|\/)\.\.?(\/|$)/

/** Normalize one ledger `file` to a literal repo-relative path, or explain why it cannot scope a lease. */
export function literalRepoPath(
  file: string,
): { ok: true; path: string } | { ok: false; reason: string } {
  const path = file.trim().replace(/^(?:\.\/)+/, '')
  if (!path) return { ok: false, reason: 'finding has no file' }
  if (path.startsWith('/')) return { ok: false, reason: `finding file ${path} is absolute` }
  if (ESCAPE_RE.test(path))
    return { ok: false, reason: `finding file ${path} is not repo-relative` }
  if (GLOB_META_RE.test(path) || /\s/.test(path))
    return { ok: false, reason: `finding file ${path} has glob/space characters` }
  if (path.endsWith('/')) return { ok: false, reason: `finding file ${path} names a directory` }
  return { ok: true, path }
}

/** Sibling regression-test glob for a target file: `tests/**\/<stem>*.test.*`. */
function siblingTestGlob(path: string): string {
  const stem = basename(path).replace(/(?:\.test)?\.[^.]+$/, '')
  return `tests/**/${stem}*.test.*`
}

/**
 * The finding-scoped lease for one P0 dispatch (lead first, then grouped members). `isKernel` answers kernel-manifest
 * membership (it may throw: an unreadable manifest fails the dispatch closed upstream). `p0Dir`: the lead's earlier
 * manifests. Files its one widened retry was granted stay granted: that retry is single for good, so a later attempt
 * without them could only stop on the same files (2026-12-26, twice).
 */
export function p0FindingLease(
  findings: ReadonlyArray<{ id: string; file: string }>,
  isKernel: (file: string) => boolean,
  p0Dir: string,
): P0LeasePlan {
  if (!findings.length) return { kind: 'refused', reason: 'no findings to scope a lease' }
  const lease = new Set<string>()
  let kernel = false
  for (const f of findings) {
    const p = literalRepoPath(f.file)
    if (!p.ok) return { kind: 'refused', reason: `lease for ${f.id}: ${p.reason}` }
    lease.add(p.path)
    lease.add(siblingTestGlob(p.path))
    kernel ||= isKernel(p.path)
  }
  if (kernel) for (const g of p0KernelLane(findings[0]!.id)) lease.add(g)
  // A kernel file needs the kernel lane, which only a kernel finding's dispatch opens.
  for (const g of widenedLeaseOf(p0Dir, findings[0]!.id)) if (kernel || !isKernel(g)) lease.add(g)
  return { kind: 'leased', lease: [...lease] }
}

/** The lease of the lead's widened retry (its `<id>-w.dag.json`, post-merge-p0-widen.mts); [] when it never ran. */
function widenedLeaseOf(p0Dir: string, id: string): readonly string[] {
  const file = join(p0Dir, `${id}-w.dag.json`)
  if (!existsSync(file)) return []
  const [node] = JSON.parse(readFileSync(file, 'utf8')) as { lease?: unknown }[]
  if (!Array.isArray(node?.lease)) throw new Error(`${file} has no leased node`)
  return node.lease.map(String)
}

/** Refuse a dispatch whose base (`HEAD` of `repo`) is not exactly the local `main` tip. */
export function p0BaseAlignment(repo: string): P0BaseAlignment {
  const rev = (ref: string) =>
    spawnSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], {
      cwd: repo,
      encoding: 'utf8',
    })
  const head = rev('HEAD')
  const main = rev('refs/heads/main')
  if (head.status !== 0 || !head.stdout.trim())
    return { kind: 'refused', reason: `cannot resolve HEAD in ${repo}: ${head.stderr.trim()}` }
  if (main.status !== 0 || !main.stdout.trim())
    return { kind: 'refused', reason: `cannot resolve refs/heads/main in ${repo}` }
  const [h, m] = [head.stdout.trim(), main.stdout.trim()]
  if (h !== m)
    return {
      kind: 'refused',
      reason: `dispatch base HEAD ${h.slice(0, 12)} is not main ${m.slice(0, 12)} (stale checkout)`,
    }
  return { kind: 'aligned', sha: h }
}

/** Async R3-05 kernel review ids (`kernel-<id>` ledger review ids, kernel-post-merge-review.mts) of the findings. */
const KERNEL_REVIEW_ID_PREFIX = 'kernel-'
/**
 * The parent `Post-review: pending` ids a kernel P0 fix-forward closes: the async R3-05 reviews that filed its
 * findings (grouped members included). Its sync review's host commit carries `Closes-post-review: <id>`
 * (kovo-dispatch-review-commit.mts `parentPostReviews`); 8-Rule findings name none.
 */
export function kernelParentPostReviews(findings: readonly { reviewId: string }[]): string[] {
  const ids = findings
    .filter(f => f.reviewId.startsWith(KERNEL_REVIEW_ID_PREFIX))
    .map(f => f.reviewId.slice(KERNEL_REVIEW_ID_PREFIX.length))
  return [...new Set(ids)].sort()
}

/**
 * Write the one-node `--dag` manifest carrying the job and its lease (mode 600, beside the brief). A non-empty
 * `closesPostReviews` rides the node (kovo-dispatch.mjs job key; needs the `--sync-kernel-review` lane). The node always
 * names the `post-merge-p0` emergency (ref = the `fix-p0-<id>` stream): a P0 on a twice-bugfixed `src/server/**` file
 * must still get its owner (repeat-patch-tripwire.mts). Its `priority` places its worker, review and checks first
 * (pool-scheduler-priority); the merge ticket's lane stays the dispatcher's `--merge-priority`.
 */
export function writeP0DagManifest(
  file: string,
  job: {
    stream: string
    promptFile: string
    lease: readonly string[]
    closesPostReviews: readonly string[]
  },
): void {
  const node = {
    stream: job.stream,
    promptFile: job.promptFile,
    model: 'opus',
    mode: 'implement',
    priority: 'critical',
    lease: [...job.lease],
    emergency: 'post-merge-p0',
    emergencyRef: job.stream,
    ...(job.closesPostReviews.length ? { closesPostReviews: [...job.closesPostReviews] } : {}),
  }
  writeFileSync(file, `${JSON.stringify([node], null, 2)}\n`, { mode: 0o600 })
}

/**
 * Lease widening (P0-LEASE-WIDEN, post-merge-p0-widen.mts). A P0 worker that confirmed the defect but needs files
 * beyond its finding-scoped lease stops without committing and ends its final result with one
 * `LEASE_WIDEN: <repo-relative path>` line per file. The attempt supervisor re-dispatches once with the union lease.
 */
export const LEASE_WIDEN_PREFIX = 'LEASE_WIDEN:'
/**
 * Optional bullet, then backtick / markdown-emphasis wrappers (`**LEASE_WIDEN: a.ts**`, `**LEASE_WIDEN:** a.ts`,
 * `_LEASE_WIDEN: a.ts_`); group 1 is the opening wrapper, whose delimiters close the line's value.
 */
const LEASE_WIDEN_LINE_RE = /^\s*(?:[-*]\s+)?([`*_]*)LEASE_WIDEN:[`*_]*\s*(.*)$/

export type P0WidenRequest = { kind: 'none' } | { kind: 'requested'; paths: string[] }
export interface P0WidenRejection {
  path: string
  reason: string
}
export type P0WidenPlan =
  | {
      kind: 'widened'
      lease: string[]
      added: string[]
      rejected: P0WidenRejection[]
      kernel: boolean
    }
  | { kind: 'refused'; reason: string; rejected: P0WidenRejection[] }

/**
 * Strip Markdown code / emphasis delimiters around one requested path: backticks and `*` on either side, and `_` only as
 * a balanced wrapper (`_a.ts_`, `__a.ts__`), so a path's own leading underscore (`_app.tsx`, `__tests__/a.ts`) stays.
 */
function unwrapPathToken(raw: string): string {
  const token = raw.replace(/^[`*]+|[`*]+$/g, '')
  const open = /^_+/.exec(token)?.[0].length ?? 0
  const close = /_+$/.exec(token)?.[0].length ?? 0
  const n = Math.min(open, close)
  return n > 0 && token.length > 2 * n ? token.slice(n, -n).replace(/^[`*]+|[`*]+$/g, '') : token
}

/** `LEASE_WIDEN:` request in a worker's final result text (whitespace / comma separated; code / emphasis ok). */
export function parseLeaseWidenRequest(resultText: string): P0WidenRequest {
  const paths: string[] = []
  for (const line of resultText.split(/\r?\n/)) {
    const m = LEASE_WIDEN_LINE_RE.exec(line)
    if (!m) continue
    // The line's opening wrapper (`_LEASE_WIDEN: a.ts_`) closes after the last path: drop its delimiters there.
    const closers = new Set(m[1]!)
    let value = m[2]!.trimEnd()
    while (value && closers.has(value.at(-1)!)) value = value.slice(0, -1)
    for (const raw of value.split(/[\s,]+/)) {
      const token = unwrapPathToken(raw)
      if (token && !paths.includes(token)) paths.push(token)
    }
  }
  return paths.length ? { kind: 'requested', paths } : { kind: 'none' }
}

/** Does `path` (literal, repo-relative) resolve inside `repo` once symlinks of its existing ancestors resolve? */
function resolvesInsideRepo(repo: string, path: string): boolean {
  const root = realpathSync(repo)
  let probe = resolve(root, path)
  while (!existsSync(probe)) probe = dirname(probe)
  const real = realpathSync(probe)
  return real === root || real.startsWith(`${root}${sep}`)
}

/**
 * Union of the first attempt's lease with the admitted requested paths. Admitted: literal repo-relative paths
 * (`literalRepoPath`) that stay inside the repo after symlink resolution, sit in an existing directory, are not under
 * `.git/`, are not agent docs (Neon-only lane) nor autofix-owned (`isAutofixOwnedLeasePath`) and are not already
 * covered by `lease`. A kernel-manifest file adds the R3-05 lane set (with `leadId`'s corpus pin pattern).
 * Refused when nothing new is admissible.
 */
export function p0WidenLease(
  lease: readonly string[],
  requested: readonly string[],
  deps: {
    repo: string
    leadId: string
    isKernel: (file: string) => boolean
    isAgentDoc: (file: string) => boolean
    inLease: (file: string, lease: readonly string[]) => boolean
  },
): P0WidenPlan {
  const rejected: P0WidenRejection[] = []
  const added: string[] = []
  for (const raw of requested) {
    const p = literalRepoPath(raw)
    if (!p.ok) rejected.push({ path: raw, reason: p.reason })
    else if (p.path === '.git' || p.path.startsWith('.git/'))
      rejected.push({ path: p.path, reason: 'git metadata' })
    else if (deps.isAgentDoc(p.path)) rejected.push({ path: p.path, reason: 'agent docs' })
    else if (isAutofixOwnedLeasePath(p.path))
      rejected.push({ path: p.path, reason: 'regenerated by ENQUEUE_AUTOFIX, never leased' })
    else if (!resolvesInsideRepo(deps.repo, p.path))
      rejected.push({ path: p.path, reason: 'resolves outside the repo' })
    // A new file is fine; a new directory tree is not (also stops quoted placeholders like path/to/file.ts).
    else if (!existsSync(dirname(resolve(deps.repo, p.path))))
      rejected.push({ path: p.path, reason: 'parent directory missing' })
    else if (deps.inLease(p.path, lease) || added.includes(p.path))
      rejected.push({ path: p.path, reason: 'already leased' })
    else added.push(p.path)
  }
  if (!added.length)
    return { kind: 'refused', reason: 'no admissible new path requested', rejected }
  const union = new Set([...lease, ...added])
  const kernel = [...union].some(deps.isKernel)
  if (kernel) for (const g of p0KernelLane(deps.leadId)) union.add(g)
  return { kind: 'widened', lease: [...union], added, rejected, kernel }
}
