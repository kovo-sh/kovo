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
  const claims = (f: string, lease: readonly string[]) =>
    added.has(f) && isPerIdSidecarPath(f)
      ? lease.some(g => isLiteralGlob(g) && g === f)
      : inLease(f, lease)
  const collides = (f: string) => seen.has(f) || others.some(s => claims(f, s.lease))
  if (outOfLease.some(collides)) reasons.push(LEASE_OVERRUN_REASON.sibling)
  return reasons.length ? { ok: false, reasons } : { ok: true, files: [...outOfLease] }
}
