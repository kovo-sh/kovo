/**
 * Pre-dispatch lease-overlap exemptions + the per-run landing ledger (OPTIMISTIC-GIT-CONCURRENCY: leases are soft hints;
 * kovo-dispatch-optimistic-lease.mts owns the landing fences and the exclusive opt-in).
 *
 * `leaseOverlapIsDagExempt`: an overlapping lease pair that is merge-train-reconciled shared bookkeeping
 * (`MERGE_TRAIN_RECONCILED_SHARED_FILES`) or soft-hint bookkeeping (`isSoftHintPath`: tests outside the kernel / parity
 * fence, baselines) never even logs a SOFT_LEASE_OVERLAP_HINT and never chains an `exclusive` pair.
 * `KERNEL_FENCE_GLOBS` also scopes the worker brief's lease section (dispatch-lease-prompt-inject.mts).
 *
 * The ledger is owned by ONE `--dag` dispatch run (created with its deps, dropped when the run returns): the files each
 * landing admitted, so the post-run audit honors that verdict.
 */

const KERNEL_MANIFEST_PATH = 'scripts/kernel-manifest.json'
/** C60 / R3-05 kernel ratchet ledgers: bookkeeping a passed independent kernel review covers, never production code. */
const KERNEL_REVIEWED_COMPANION_FILES: ReadonlySet<string> = new Set([
  'scripts/evidence-view-pending.json',
  'scripts/evidence-binding-baseline.json',
  'scripts/kernel-seq-window-baseline.json',
  'scripts/lossless-binding-pending.json',
])

/**
 * Shared bookkeeping the merge train reconciles across concurrent writers (generated-JSON conflict auto-resolution +
 * manifest regen; the append-only parity-pin registry): never a sibling claim inside one `--dag` run.
 */
const MERGE_TRAIN_RECONCILED_SHARED_FILES: ReadonlySet<string> = new Set([
  KERNEL_MANIFEST_PATH,
  ...KERNEL_REVIEWED_COMPANION_FILES,
  'scripts/size-baseline.json',
  'tests/kernel-parity-pin.test.ts',
])

/** The one membership predicate of the pre-launch overlap and post-job sibling / registry-hold exemptions. */
export const isReconciledShared = (file: string) => MERGE_TRAIN_RECONCILED_SHARED_FILES.has(file)

/**
 * RELAX-LEASING (a): the HARD kernel / parity fence. An out-of-lease file under one of these globs fails closed at every
 * landing site unless the job is kernel-cleared (`--allow-kernel` + R3-05 lane); companion admission takes one only
 * under a kernel opt-in. `dir/**` entries are directory prefixes, the rest literal paths.
 */
export const KERNEL_FENCE_GLOBS: readonly string[] = Object.freeze([
  'src/server/kernel/**',
  'src/server/proof-kernel/**',
  'tests/parity/**',
  'tests/kernel-parity-pin.test.ts',
])
const KERNEL_FENCE_PREFIXES = KERNEL_FENCE_GLOBS.filter(g => g.endsWith('/**')).map(g =>
  g.slice(0, -2),
)
const KERNEL_FENCE_FILES = new Set(KERNEL_FENCE_GLOBS.filter(g => !g.endsWith('/**')))

/** True for a path inside the hard kernel / parity fence (`KERNEL_FENCE_GLOBS`). */
export function isKernelFencedPath(file: string): boolean {
  return KERNEL_FENCE_FILES.has(file) || KERNEL_FENCE_PREFIXES.some(p => file.startsWith(p))
}

const SOFT_HINT_BASELINE_RE = /^scripts\/[^/]+-baseline\.json$/
const FAST_TEST_TIMINGS_SEED = 'scripts/fast-test-timings-seed.json'

/**
 * RELAX-LEASING (a) soft-hint bookkeeping: `tests/**` outside the kernel fence, `scripts/*-baseline.json`
 * (never a C60 kernel ratchet ledger) and the fast-test timings seed. Such a file is never a sibling claim, never a
 * held companion, and never serializes two concurrent DAG jobs: the merge train reconciles concurrent writers and its
 * merged-tree gate runs unchanged. Out of lease it lands as LEASE_SOFT_HINT_EXTENDED.
 */
export function isSoftHintPath(file: string): boolean {
  if (isKernelFencedPath(file) || KERNEL_REVIEWED_COMPANION_FILES.has(file)) return false
  return (
    file.startsWith('tests/') || SOFT_HINT_BASELINE_RE.test(file) || file === FAST_TEST_TIMINGS_SEED
  )
}

const FENCED_TOP_LEVEL_TEST_ENTRIES: readonly string[] = ['parity', 'kernel-parity-pin.test.ts']

/** Every path a lease glob can match is a soft-hint path (wildcard globs: only fence-free `tests/`). */
function isSoftHintGlob(raw: string): boolean {
  const g = String(raw).trim().replace(/^\.\//, '')
  const wild = g.search(/[*?[{]/)
  if (wild === -1) return isSoftHintPath(g)
  const prefix = g.slice(0, wild)
  if (!prefix.startsWith('tests/')) return false
  // The first segment under tests/ must be unable to name a fenced entry (`tests/parity/`, the pin registry).
  const head = prefix.slice('tests/'.length)
  const slash = head.indexOf('/')
  const seg = slash === -1 ? head : head.slice(0, slash)
  return slash === -1
    ? seg !== '' && FENCED_TOP_LEVEL_TEST_ENTRIES.every(f => !f.startsWith(seg))
    : !FENCED_TOP_LEVEL_TEST_ENTRIES.includes(seg)
}

/**
 * THE pre-launch `--dag` overlap exemption (`orderConcurrentLeases` and `--append` lease auto-chaining) for
 * two overlapping lease globs: true when one side names a `MERGE_TRAIN_RECONCILED_SHARED_FILES` path literally, or
 * when either side only matches soft-hint paths (RELAX-LEASING a: shared tests / baselines never serialize).
 * Two globs reaching the kernel fence (`scripts/**` ~ `scripts/*`, `tests/*` ~ `tests/*`), `src/**` or ordinary
 * script overlaps stay a conflict.
 */
export function leaseOverlapIsDagExempt(a: string, b: string): boolean {
  return [a, b].some(
    g => isReconciledShared(String(g).trim().replace(/^\.\//, '')) || isSoftHintGlob(g),
  )
}

export interface DagLeaseLedger {
  /** Record files `stream` was allowed to land outside its lease. */
  accept(stream: string, files: readonly string[]): void
  /** True when every file in `files` was accepted for `stream`. */
  covers(stream: string, files: readonly string[]): boolean
}

export function createDagLeaseLedger(): DagLeaseLedger {
  const accepted = new Map<string, Set<string>>()
  return {
    accept(stream, files) {
      const set = accepted.get(stream) ?? new Set<string>()
      for (const f of files) set.add(f)
      accepted.set(stream, set)
    },
    covers(stream, files) {
      const ok = accepted.get(stream)
      return files.length > 0 && Boolean(ok) && files.every(f => ok!.has(f))
    },
  }
}
