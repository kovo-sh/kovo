/**
 * Zero-kernel DAG lease overruns (CUT-COORDINATOR-BURN). A leased implement node whose branch passed
 * PRE_ENQUEUE_CHECK may still land with a few files outside its declared `lease` when EVERY such file:
 *   - is not a confirmation-kernel lane file (unless the job carries `--allow-kernel` + the R3-05 lane),
 *   - is not an agent doc (`AGENTS.md`, `CLAUDE.md`, `.agents/**`: Neon-only) nor the bench ledger, and
 *   - collides with no sibling DAG node (its declared lease, or files it was observed touching this run),
 * and the job's admission did not rest on its lease shape (dispatch-agy `leaseBoundAdmission`: a docs-only Gemini
 * implement job's lease is its only bound, so every landing site refuses its overrun as `admission_bound_lease`).
 * Any other overrun stays a fail-closed DAG_LEASE_VIOLATION carrying the failed invariant(s) as `reason=`.
 *
 * Additive sidecars (COORD-NOISE d): a per-ID sidecar the branch ADDS (absent at the plan base) — a parity corpus /
 * pin-signature case, a `plans/*.md` doc, a `*.test.ts|mts` file — collides only with an exact claim: a sibling
 * observed touching that path, or a sibling lease naming that literal path. A sibling's glob over the shared
 * sidecar directory (`tests/**`, `tests/parity/corpus/**`) is not a claim on a new uniquely named file. Every
 * other file (modified sidecars, the shared `scripts/unwired-baseline.json`, source) keeps the glob rule.
 *
 * Companion artifacts (`classifyCompanionAdmission`, below) are admitted before this overrun rule at every landing
 * site, PRE_ENQUEUE_CHECK or not, when no sibling node or other active registry worker holds them.
 *
 * The ledger is owned by ONE `--dag` dispatch run (created with its deps, dropped when the run returns).
 */

import { isAgentDocPath } from '../check-agent-docs-author.mts'

export const LEASE_OVERRUN_REASON = Object.freeze({
  sibling: 'sibling_collision',
  kernel: 'kernel_file',
  agentDocs: 'agent_docs_file',
  kernelManifestUnreadable: 'kernel_manifest_unreadable',
  admissionBound: 'admission_bound_lease',
  benchLedger: 'bench_ledger_file',
})

/** The append-only benchmark ledger: never landed outside an explicit lease. */
const BENCH_LEDGER_PATH = 'benchmarks/results/kovo-bench-ledger.jsonl'

const PER_ID_SIDECAR_RES: readonly RegExp[] = [
  /^tests\/parity\/corpus\/[^/]+\.json$/,
  /^tests\/parity\/pin-signatures\/[^/]+\.json$/,
  /^plans\/[^/]+\.md$/,
  /^tests\/(?:[^/]+\/)*[^/]+\.test\.m?ts$/,
]

/** A per-ID sidecar path (parity corpus / pin signature, plan doc, test file): the additive-sidecar class. */
export function isPerIdSidecarPath(file: string): boolean {
  return PER_ID_SIDECAR_RES.some(re => re.test(file))
}

const isLiteralGlob = (g: string) => !/[*?[{]/.test(g)

/**
 * Whether a sibling `lease` claims `file`: an ADDED per-ID sidecar is claimed only by a literal lease entry naming
 * it (a directory glob is no claim on a new uniquely named file); every other file keeps the glob rule.
 */
function siblingLeaseClaims(
  file: string,
  lease: readonly string[],
  added: ReadonlySet<string>,
  inLease: (file: string, lease: readonly string[]) => boolean,
): boolean {
  return added.has(file) && isPerIdSidecarPath(file)
    ? lease.some(g => isLiteralGlob(g) && g === file)
    : inLease(file, lease)
}

export type LeaseOverrunReason = (typeof LEASE_OVERRUN_REASON)[keyof typeof LEASE_OVERRUN_REASON]

export interface DagLeaseLedger {
  /** Record every file `stream`'s own commits touched (lease audit input), for sibling-collision checks. */
  observe(stream: string, files: readonly string[]): void
  /** Record overrun files `stream` was allowed to land outside its lease. */
  accept(stream: string, files: readonly string[]): void
  /** Files any OTHER stream was observed touching in this DAG run. */
  observedByOthers(stream: string): ReadonlySet<string>
  /** True when every file in `files` was accepted as an overrun for `stream`. */
  covers(stream: string, files: readonly string[]): boolean
}

export function createDagLeaseLedger(): DagLeaseLedger {
  const observed = new Map<string, Set<string>>()
  const accepted = new Map<string, Set<string>>()
  const add = (m: Map<string, Set<string>>, stream: string, files: readonly string[]) => {
    const set = m.get(stream) ?? new Set<string>()
    for (const f of files) set.add(f)
    m.set(stream, set)
  }
  return {
    observe: (stream, files) => add(observed, stream, files),
    accept: (stream, files) => add(accepted, stream, files),
    observedByOthers(stream) {
      const out = new Set<string>()
      for (const [s, files] of observed) if (s !== stream) for (const f of files) out.add(f)
      return out
    },
    covers(stream, files) {
      const ok = accepted.get(stream)
      return files.length > 0 && Boolean(ok) && files.every(f => ok!.has(f))
    },
  }
}

export interface SiblingLease {
  readonly stream: string
  readonly lease: readonly string[]
}

export interface LeaseOverrunInput {
  readonly stream: string
  readonly outOfLease: readonly string[]
  readonly siblings: readonly SiblingLease[]
  readonly ledger: DagLeaseLedger
  /** Kernel-lane files among `outOfLease`, or null when the kernel manifest could not be read. */
  readonly kernelFiles: readonly string[] | null
  /** The job carries `--allow-kernel` AND the R3-05 kernel-review lane (which already passed). */
  readonly kernelCleared: boolean
  /** Files among `outOfLease` absent at the plan base (empty when the base tree is unreadable: strict rule). */
  readonly added: ReadonlySet<string>
  readonly inLease: (file: string, lease: readonly string[]) => boolean
}

export type LeaseOverrunClass =
  | { readonly ok: true; readonly files: readonly string[] }
  | { readonly ok: false; readonly reasons: readonly LeaseOverrunReason[] }

/** Classify one out-of-lease file set against the file invariants (all must hold). */
export function classifyLeaseOverrun(input: LeaseOverrunInput): LeaseOverrunClass {
  const { stream, outOfLease, siblings, ledger, kernelFiles, kernelCleared, added, inLease } = input
  const reasons: LeaseOverrunReason[] = []
  if (kernelFiles === null) reasons.push(LEASE_OVERRUN_REASON.kernelManifestUnreadable)
  else if (kernelFiles.length > 0 && !kernelCleared) reasons.push(LEASE_OVERRUN_REASON.kernel)
  if (outOfLease.some(isAgentDocPath)) reasons.push(LEASE_OVERRUN_REASON.agentDocs)
  if (outOfLease.includes(BENCH_LEDGER_PATH)) reasons.push(LEASE_OVERRUN_REASON.benchLedger)
  const others = siblings.filter(s => s.stream !== stream)
  const seen = ledger.observedByOthers(stream)
  const collides = (f: string) =>
    seen.has(f) || others.some(s => siblingLeaseClaims(f, s.lease, added, inLease))
  if (outOfLease.some(collides)) reasons.push(LEASE_OVERRUN_REASON.sibling)
  return reasons.length ? { ok: false, reasons } : { ok: true, files: [...outOfLease] }
}

/**
 * Companion artifacts (COORD-AUTOMATION-UPGRADES a): additive bookkeeping a leased implement job may land OUTSIDE its
 * declared lease at ANY landing site (main train, `--target-branch`, with or without a `--dag` / PRE_ENQUEUE_CHECK),
 * provided no other active job holds the file. Production source never qualifies: anything not listed stays strict.
 *   - `plans/*.md`, `tests/parity/corpus/*.json`, `tests/parity/pin-signatures/*.json`
 *   - `tests/kernel-parity-pin.test.ts`, `scripts/unwired-baseline.json`, `tests/sys-contract-canary.test.ts` (hash pins)
 *   - a test file under `tests/**` the branch ADDS (absent at the plan base)
 *   - `scripts/kernel-manifest.json` only when the job opts into the kernel lane (`--allow-kernel` / `--kernel-review`)
 * Any confirmation-kernel lane file stays a companion only under that kernel opt-in.
 */
const COMPANION_PATH_RES: readonly RegExp[] = [
  /^plans\/[^/]+\.md$/,
  /^tests\/parity\/corpus\/[^/]+\.json$/,
  /^tests\/parity\/pin-signatures\/[^/]+\.json$/,
]
const COMPANION_FILES: ReadonlySet<string> = new Set([
  'tests/kernel-parity-pin.test.ts',
  'scripts/unwired-baseline.json',
  'tests/sys-contract-canary.test.ts',
])
const ADDED_TEST_RE = /^tests\/(?:[^/]+\/)*[^/]+\.test\.m?ts$/
const KERNEL_MANIFEST_PATH = 'scripts/kernel-manifest.json'

/**
 * Append-only pin registries: sibling kernel jobs each append their OWN distinct pins, so a branch whose net change to
 * one of these files is pure additions (the caller's git-measured `appendOnly` set) is sibling-mergeable — no sibling
 * lease, DAG observation or registry hold makes it a `sibling_collision`. A branch that deletes or rewrites lines in
 * it keeps the strict holder rule.
 */
export const APPEND_ONLY_REGISTRY_FILES: ReadonlySet<string> = new Set([
  'tests/kernel-parity-pin.test.ts',
])

/** True when `file` is a companion artifact for a job (see COMPANION_PATH_RES doc). */
export function isCompanionPath(
  file: string,
  { added, kernelOptIn }: { added: ReadonlySet<string>; kernelOptIn: boolean },
): boolean {
  if (file === KERNEL_MANIFEST_PATH) return kernelOptIn
  if (COMPANION_FILES.has(file) || COMPANION_PATH_RES.some(re => re.test(file))) return true
  return added.has(file) && ADDED_TEST_RE.test(file)
}

/** Why no companion could be admitted at all (fail closed: every file keeps the strict lease rule). */
export const COMPANION_ADMISSION_BLOCK = Object.freeze({
  dagUnknown: 'dag_siblings_unknown',
  registryUnreadable: 'active_registry_unreadable',
  kernelManifestUnreadable: 'kernel_manifest_unreadable',
})
export type CompanionAdmissionBlock =
  (typeof COMPANION_ADMISSION_BLOCK)[keyof typeof COMPANION_ADMISSION_BLOCK]

export interface CompanionAdmissionInput {
  readonly stream: string
  readonly outOfLease: readonly string[]
  /** The other DAG nodes and their declared leases; null when the landing site does not know its DAG. */
  readonly siblings: readonly SiblingLease[] | null
  /** Files other streams of this DAG run were observed touching (empty outside a `--dag` run). */
  readonly observedByOthers: ReadonlySet<string>
  /** file -> active registry workers whose worktree changes touch it; null when the registry is unreadable. */
  readonly activeHolds: ReadonlyMap<string, readonly string[]> | null
  /** Kernel-lane files among `outOfLease`, or null when the kernel manifest could not be read. */
  readonly kernelFiles: readonly string[] | null
  /** The job carries `--allow-kernel` or `--kernel-review`. */
  readonly kernelOptIn: boolean
  /** Files among `outOfLease` absent at the plan base. */
  readonly added: ReadonlySet<string>
  /** `APPEND_ONLY_REGISTRY_FILES` the branch only appended to (sibling-mergeable: never held). */
  readonly appendOnly: ReadonlySet<string>
  readonly inLease: (file: string, lease: readonly string[]) => boolean
}

export interface CompanionHold {
  readonly file: string
  readonly holders: readonly string[]
}

export interface CompanionAdmission {
  /** Unheld companion files that may land outside the lease. */
  readonly admitted: readonly string[]
  /** Companion files another active job holds (they stay out-of-lease). */
  readonly held: readonly CompanionHold[]
  /** Every out-of-lease file NOT admitted (held companions + non-companions), for the strict / overrun rule. */
  readonly rest: readonly string[]
  readonly blocked: CompanionAdmissionBlock | null
}

/** Split an out-of-lease set into admitted companions and the rest (which keeps every existing lease rule). */
export function classifyCompanionAdmission(input: CompanionAdmissionInput): CompanionAdmission {
  const { stream, outOfLease, siblings, observedByOthers, activeHolds, kernelFiles } = input
  const { kernelOptIn, added, appendOnly, inLease } = input
  const block = (blocked: CompanionAdmissionBlock): CompanionAdmission => ({
    admitted: [],
    held: [],
    rest: [...outOfLease],
    blocked,
  })
  if (siblings === null) return block(COMPANION_ADMISSION_BLOCK.dagUnknown)
  if (kernelFiles === null) return block(COMPANION_ADMISSION_BLOCK.kernelManifestUnreadable)
  if (activeHolds === null) return block(COMPANION_ADMISSION_BLOCK.registryUnreadable)
  const kernel = new Set(kernelFiles)
  const others = siblings.filter(s => s.stream !== stream)
  const admitted: string[] = []
  const held: CompanionHold[] = []
  const rest: string[] = []
  for (const file of outOfLease) {
    const companion =
      isCompanionPath(file, { added, kernelOptIn }) && (kernelOptIn || !kernel.has(file))
    if (!companion) {
      rest.push(file)
      continue
    }
    if (appendOnly.has(file)) {
      admitted.push(file) // distinct appended pins merge across siblings: no holder claim applies
      continue
    }
    const holders = [
      ...others.filter(s => siblingLeaseClaims(file, s.lease, added, inLease)).map(s => s.stream),
      ...(observedByOthers.has(file) ? ['dag-observed'] : []),
      ...(activeHolds.get(file) ?? []),
    ]
    if (holders.length) {
      held.push({ file, holders: [...new Set(holders)] })
      rest.push(file)
    } else admitted.push(file)
  }
  return { admitted, held, rest, blocked: null }
}

/**
 * Independent R3-05 reviewer commits (`kovo-dispatch-review-commit.mts`): after the implement head, the kernel reviewer
 * commits its rejecting FP pin (corpus case + pin signature + `tests/kernel-parity-pin.test.ts` registration, maybe a
 * regenerated manifest or a tightened reviewed kernel file) and the `Reviewed-by:` trailer commit. Those files are the
 * review's output, not the worker's overrun: an out-of-lease file touched ONLY by reviewer commits (`reviewerOnly`, the
 * caller's git partition of the branch's own commits) is admitted when it is
 *   - a parity pin path (corpus / pin signature / the pin registry) or, with a readable kernel manifest, the manifest
 *     itself or a kernel-lane file the review covered, and
 *   - sibling-mergeable (an append-only registry the branch only appended to, or a pin file the branch ADDED that no
 *     other DAG node was observed touching: a new uniquely named case), or claimed by no known sibling (lease / DAG
 *     observation; unknown siblings: not admitted).
 * Every file a worker commit touched, and every other path (`src/**` outside the kernel lane, docs, scripts), keeps the
 * strict / companion / overrun rules.
 */
const REVIEWER_PIN_RES: readonly RegExp[] = [
  /^tests\/parity\/corpus\/[^/]+\.json$/,
  /^tests\/parity\/pin-signatures\/[^/]+\.json$/,
]
const isReviewerPinPath = (file: string) =>
  APPEND_ONLY_REGISTRY_FILES.has(file) || REVIEWER_PIN_RES.some(re => re.test(file))

export interface ReviewerAdmissionInput {
  readonly stream: string
  readonly outOfLease: readonly string[]
  /** Files touched only by validated R3-05 reviewer commits (never by a worker commit). */
  readonly reviewerOnly: ReadonlySet<string>
  readonly siblings: readonly SiblingLease[] | null
  readonly observedByOthers: ReadonlySet<string>
  /** Kernel-lane files among `outOfLease`, or null when the kernel manifest could not be read. */
  readonly kernelFiles: readonly string[] | null
  readonly added: ReadonlySet<string>
  readonly appendOnly: ReadonlySet<string>
  readonly inLease: (file: string, lease: readonly string[]) => boolean
}

export interface ReviewerAdmission {
  /** Reviewer-only files admitted outside the lease. */
  readonly admitted: readonly string[]
  /** Every other out-of-lease file (keeps the companion / overrun / strict rules). */
  readonly rest: readonly string[]
}

/** Split an out-of-lease set into admitted R3-05 reviewer output and the rest (see REVIEWER_PIN_RES doc). */
export function classifyReviewerAdmission(input: ReviewerAdmissionInput): ReviewerAdmission {
  const { stream, outOfLease, reviewerOnly, siblings, observedByOthers, kernelFiles } = input
  const { added, appendOnly, inLease } = input
  const kernel = kernelFiles === null ? null : new Set(kernelFiles)
  const others = (siblings ?? []).filter(s => s.stream !== stream)
  const admitted: string[] = []
  const rest: string[] = []
  for (const file of outOfLease) {
    const pin = isReviewerPinPath(file)
    const reviewed = kernel !== null && (file === KERNEL_MANIFEST_PATH || kernel.has(file))
    if (!reviewerOnly.has(file) || !(pin || reviewed)) {
      rest.push(file)
      continue
    }
    const mergeable =
      appendOnly.has(file) || (pin && added.has(file) && !observedByOthers.has(file))
    const claimed =
      siblings === null ||
      observedByOthers.has(file) ||
      others.some(s => siblingLeaseClaims(file, s.lease, added, inLease))
    if (mergeable || !claimed) admitted.push(file)
    else rest.push(file)
  }
  return { admitted, rest }
}
